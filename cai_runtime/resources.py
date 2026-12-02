"""Fail-closed static resource envelopes and read-only host probes."""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

MIB = 1024**2

EXPECTED_POLICY = {
    "single_execution_unit": True,
    "cpu_and_gpu_share_slot": True,
    "static_profiles_are_capacity_envelopes_not_peak_measurements": True,
    "live_peak_measurement_required_before_production": True,
    "fail_closed_on_probe_error": True,
    "fail_closed_on_insufficient_free_ram": False,
    "fail_closed_on_insufficient_free_vram": False,
    "threads_must_be_explicit_positive": True,
    "startup_deadline_must_be_explicit": True,
    "job_memory_limit_required": True,
}

PROFILE_KEYS = {
    "profile_version",
    "basis",
    "measurement_status",
    "execution_unit",
    "declared_component_bytes",
    "cpu_threads",
    "max_cpu_threads",
    "startup_deadline_seconds",
    "execution_timeout_seconds",
    "ram_budget_bytes",
    "minimum_free_ram_bytes",
    "job_memory_limit_bytes",
    "gpu_required",
    "vram_budget_bytes",
    "minimum_free_vram_bytes",
    "ram_enforcement",
    "vram_enforcement",
    "live_peak_measurement_required",
    "production_activation_allowed",
}

PROFILE_OPTIONAL_KEYS = {
    "profile_revision",
    "minimum_free_ram_enforcement",
}
PROFILE_ALLOWED_KEYS = PROFILE_KEYS | PROFILE_OPTIONAL_KEYS
RAM_ADMISSION_POLICIES = {
    "telemetry_only",
    "queue_until_minimum_free_ram",
}


class ResourceError(RuntimeError):
    pass


@dataclass(frozen=True)
class ResourceSnapshot:
    logical_processors: int
    total_ram_bytes: int
    available_ram_bytes: int
    gpu_name: str | None
    total_vram_bytes: int | None
    free_vram_bytes: int | None
    ram_probe_status: str = "passed"
    gpu_probe_status: str = "passed"
    gpu_probe_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _positive_int(value: Any, code: str) -> int:
    if type(value) is not int or value < 1:
        raise ResourceError(code)
    return value


def _nonnegative_int(value: Any, code: str) -> int:
    if type(value) is not int or value < 0:
        raise ResourceError(code)
    return value


def declared_component_bytes(model: Mapping[str, Any]) -> int:
    records: list[Mapping[str, Any]] = []
    for key in ("artifact", "runtime_binary", "worker_script"):
        value = model.get(key)
        if isinstance(value, Mapping):
            records.append(value)
    artifacts = model.get("artifacts", [])
    if isinstance(artifacts, list):
        records.extend(item for item in artifacts if isinstance(item, Mapping))
    total = 0
    seen: set[str] = set()
    for record in records:
        path = str(record.get("path", "")).casefold()
        size = record.get("bytes")
        if path and path not in seen and type(size) is int and size > 0:
            seen.add(path)
            total += size
    return total


def validate_resource_governance(governance: Any) -> dict[str, Any]:
    if not isinstance(governance, dict):
        raise ResourceError("resource_governance_required")
    if governance.get("profile_version") != "1.0.0":
        raise ResourceError("resource_profile_version_invalid")
    evidence = governance.get("baseline_evidence")
    if (
        not isinstance(evidence, dict)
        or not isinstance(evidence.get("path"), str)
        or not evidence["path"]
        or not re.fullmatch("[0-9a-f]{64}", str(evidence.get("sha256", "")))
        or not isinstance(evidence.get("captured_at"), str)
        or not evidence["captured_at"]
    ):
        raise ResourceError("resource_baseline_evidence_invalid")
    host = governance.get("host_capacity")
    if not isinstance(host, dict):
        raise ResourceError("resource_host_capacity_required")
    _positive_int(host.get("logical_processors"), "resource_host_cpu_invalid")
    _positive_int(host.get("total_ram_bytes"), "resource_host_ram_invalid")
    _positive_int(host.get("total_vram_bytes"), "resource_host_vram_invalid")
    if not isinstance(host.get("gpu_name"), str) or not host["gpu_name"]:
        raise ResourceError("resource_host_gpu_invalid")
    if governance.get("policy") != EXPECTED_POLICY:
        raise ResourceError("resource_governance_policy_invalid")
    return governance


def validate_model_resource_profile(
    model: Mapping[str, Any], governance: Mapping[str, Any]
) -> dict[str, Any]:
    validate_resource_governance(governance)
    profile = model.get("resource_profile")
    if not isinstance(profile, dict):
        raise ResourceError("resource_profile_missing_or_shape_invalid")
    profile_keys = set(profile)
    if not PROFILE_KEYS.issubset(profile_keys) or not profile_keys.issubset(
        PROFILE_ALLOWED_KEYS
    ):
        raise ResourceError("resource_profile_missing_or_shape_invalid")
    if profile.get("profile_version") != governance["profile_version"]:
        raise ResourceError("resource_profile_version_mismatch")
    revision = profile.get("profile_revision", profile["profile_version"])
    if not isinstance(revision, str) or re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+", revision
    ) is None:
        raise ResourceError("resource_profile_revision_invalid")
    ram_admission = profile.get(
        "minimum_free_ram_enforcement", "telemetry_only"
    )
    if ram_admission not in RAM_ADMISSION_POLICIES:
        raise ResourceError("resource_minimum_free_ram_enforcement_invalid")
    if (
        ram_admission == "queue_until_minimum_free_ram"
        and "profile_revision" not in profile
    ):
        raise ResourceError("resource_profile_revision_required_for_ram_gate")
    if profile.get("basis") != "operator_declared_capacity_envelope":
        raise ResourceError("resource_profile_basis_invalid")
    if profile.get("measurement_status") not in {"unmeasured", "measured"}:
        raise ResourceError("resource_profile_measurement_status_invalid")
    operations = model.get("operations")
    if not isinstance(operations, list) or not operations:
        raise ResourceError("resource_profile_operations_invalid")
    expected_unit = (
        f"{model.get('model_id')}:{'+'.join(str(item) for item in operations)}"
    )
    if profile.get("execution_unit") != expected_unit:
        raise ResourceError("resource_execution_unit_invalid")
    declared = declared_component_bytes(model)
    if declared < 1 or profile.get("declared_component_bytes") != declared:
        raise ResourceError("resource_declared_component_bytes_invalid")
    host = governance["host_capacity"]
    threads = _positive_int(profile.get("cpu_threads"), "resource_cpu_threads_invalid")
    max_threads = _positive_int(
        profile.get("max_cpu_threads"), "resource_max_cpu_threads_invalid"
    )
    if threads > max_threads or max_threads > host["logical_processors"]:
        raise ResourceError("resource_cpu_thread_policy_invalid")
    if model.get("threads") != threads:
        raise ResourceError("resource_model_threads_mismatch")
    startup = _positive_int(
        profile.get("startup_deadline_seconds"),
        "resource_startup_deadline_invalid",
    )
    if not 5 <= startup <= 600:
        raise ResourceError("resource_startup_deadline_invalid")
    timeout = _positive_int(
        profile.get("execution_timeout_seconds"),
        "resource_execution_timeout_invalid",
    )
    if timeout != model.get("timeout_seconds"):
        raise ResourceError("resource_execution_timeout_mismatch")
    ram_budget = _positive_int(
        profile.get("ram_budget_bytes"), "resource_ram_budget_invalid"
    )
    min_ram = _positive_int(
        profile.get("minimum_free_ram_bytes"), "resource_minimum_free_ram_invalid"
    )
    job_limit = _positive_int(
        profile.get("job_memory_limit_bytes"), "resource_job_memory_limit_invalid"
    )
    if job_limit != ram_budget or min_ram < ram_budget:
        raise ResourceError("resource_ram_policy_invalid")
    if ram_budget > host["total_ram_bytes"] or min_ram > host["total_ram_bytes"]:
        raise ResourceError("resource_ram_exceeds_host_capacity")
    gpu_required = profile.get("gpu_required")
    if type(gpu_required) is not bool or gpu_required != (
        model.get("device") == "cuda"
    ):
        raise ResourceError("resource_gpu_requirement_invalid")
    vram_budget = _nonnegative_int(
        profile.get("vram_budget_bytes"), "resource_vram_budget_invalid"
    )
    min_vram = _nonnegative_int(
        profile.get("minimum_free_vram_bytes"),
        "resource_minimum_free_vram_invalid",
    )
    if gpu_required:
        if vram_budget < 1 or min_vram < vram_budget:
            raise ResourceError("resource_vram_policy_invalid")
        if (
            vram_budget > host["total_vram_bytes"]
            or min_vram > host["total_vram_bytes"]
        ):
            raise ResourceError("resource_vram_exceeds_host_capacity")
    elif vram_budget != 0 or min_vram != 0:
        raise ResourceError("resource_cpu_model_vram_must_be_zero")
    if profile.get("ram_enforcement") != "windows_job_object_hard_limit":
        raise ResourceError("resource_ram_enforcement_invalid")
    vram_enforcement = profile.get("vram_enforcement")
    if vram_enforcement not in {
        "preflight_total_capacity_gate_only",
        "queue_until_minimum_free_vram",
    }:
        raise ResourceError("resource_vram_enforcement_invalid")
    if vram_enforcement == "queue_until_minimum_free_vram" and not gpu_required:
        raise ResourceError("resource_vram_enforcement_requires_gpu")
    if profile.get("live_peak_measurement_required") is not True:
        raise ResourceError("resource_live_measurement_requirement_invalid")
    if profile.get("production_activation_allowed") is not False:
        raise ResourceError("resource_production_permission_invalid")
    return profile


def thread_environment(profile: Mapping[str, Any]) -> dict[str, str]:
    threads = _positive_int(
        profile.get("max_cpu_threads"), "resource_max_cpu_threads_invalid"
    )
    value = str(threads)
    return {
        "OMP_NUM_THREADS": value,
        "MKL_NUM_THREADS": value,
        "OPENBLAS_NUM_THREADS": value,
        "NUMEXPR_NUM_THREADS": value,
    }


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_uint32),
        ("memory_load", ctypes.c_uint32),
        ("total_phys", ctypes.c_uint64),
        ("avail_phys", ctypes.c_uint64),
        ("total_page_file", ctypes.c_uint64),
        ("avail_page_file", ctypes.c_uint64),
        ("total_virtual", ctypes.c_uint64),
        ("avail_virtual", ctypes.c_uint64),
        ("avail_extended_virtual", ctypes.c_uint64),
    ]


def _probe_ram() -> tuple[int, int]:
    if os.name != "nt":
        raise ResourceError("ram_probe_unsupported_platform")
    status = _MemoryStatusEx()
    status.length = ctypes.sizeof(_MemoryStatusEx)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    function = kernel32.GlobalMemoryStatusEx
    function.argtypes = [ctypes.POINTER(_MemoryStatusEx)]
    function.restype = ctypes.c_int
    if not function(ctypes.byref(status)):
        raise ResourceError("ram_probe_failed")
    return int(status.total_phys), int(status.avail_phys)


def _nvidia_smi_path() -> Path | None:
    located = shutil.which("nvidia-smi")
    if located:
        return Path(located)
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    candidate = windir / "System32" / "nvidia-smi.exe"
    return candidate if candidate.is_file() else None


def _probe_gpu() -> tuple[str | None, int | None, int | None, str, str | None]:
    executable = _nvidia_smi_path()
    if executable is None:
        return None, None, None, "unavailable", "nvidia_smi_missing"
    try:
        completed = subprocess.run(
            [
                str(executable),
                "--query-gpu=name,memory.total,memory.free",
                "--format=csv,noheader,nounits",
            ],
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, None, None, "failed", type(exc).__name__
    if completed.returncode != 0:
        return None, None, None, "failed", "nvidia_smi_nonzero_exit"
    line = next(
        (item.strip() for item in completed.stdout.splitlines() if item.strip()), ""
    )
    parts = [item.strip() for item in line.rsplit(",", 2)]
    if len(parts) != 3:
        return None, None, None, "failed", "nvidia_smi_output_invalid"
    try:
        total = int(parts[1]) * MIB
        free = int(parts[2]) * MIB
    except ValueError:
        return None, None, None, "failed", "nvidia_smi_output_invalid"
    return parts[0], total, free, "passed", None


def probe_resource_snapshot() -> ResourceSnapshot:
    total_ram, available_ram = _probe_ram()
    gpu_name, total_vram, free_vram, gpu_status, gpu_error = _probe_gpu()
    return ResourceSnapshot(
        logical_processors=int(os.cpu_count() or 0),
        total_ram_bytes=total_ram,
        available_ram_bytes=available_ram,
        gpu_name=gpu_name,
        total_vram_bytes=total_vram,
        free_vram_bytes=free_vram,
        gpu_probe_status=gpu_status,
        gpu_probe_error=gpu_error,
    )


def check_resource_availability(
    model: Mapping[str, Any],
    governance: Mapping[str, Any],
    snapshot: ResourceSnapshot,
) -> dict[str, Any]:
    profile = validate_model_resource_profile(model, governance)
    if snapshot.ram_probe_status != "passed":
        raise ResourceError("ram_probe_unavailable")
    if snapshot.logical_processors < profile["max_cpu_threads"]:
        raise ResourceError("insufficient_logical_processors")
    if snapshot.total_ram_bytes < profile["ram_budget_bytes"]:
        raise ResourceError("host_ram_below_resource_profile")
    if profile["gpu_required"]:
        if (
            snapshot.gpu_probe_status != "passed"
            or snapshot.total_vram_bytes is None
        ):
            raise ResourceError("gpu_probe_unavailable")
        if snapshot.total_vram_bytes < profile["vram_budget_bytes"]:
            raise ResourceError("host_vram_below_resource_profile")
    ram_admission = profile.get(
        "minimum_free_ram_enforcement", "telemetry_only"
    )
    ram_queue_gate = ram_admission == "queue_until_minimum_free_ram"
    return {
        "status": "passed",
        "model_id": model.get("model_id"),
        "execution_unit": profile["execution_unit"],
        "profile": dict(profile),
        "snapshot": snapshot.to_dict(),
        "model_loaded_by_check": False,
        "admission_policy": {
            "single_execution_unit": True,
            "free_ram_is_telemetry_only": not ram_queue_gate,
            "minimum_free_ram_queue_gate_enabled": ram_queue_gate,
            "minimum_free_ram_bytes": profile["minimum_free_ram_bytes"],
            "free_vram_is_telemetry_only": (
                profile["vram_enforcement"]
                != "queue_until_minimum_free_vram"
            ),
            "minimum_free_vram_queue_gate_enabled": (
                profile["vram_enforcement"]
                == "queue_until_minimum_free_vram"
            ),
            "total_ram_capacity_enforced": True,
            "total_vram_capacity_enforced": bool(profile["gpu_required"]),
        },
    }

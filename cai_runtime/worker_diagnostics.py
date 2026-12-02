"""Bounded structured worker diagnostics without retaining private request content."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

FRAME_PREFIX = "LAA_DIAGNOSTIC_V1:"
FRAME_SCHEMA = "local-ai-arbiter-worker-diagnostic-frame-v1"
FINAL_SCHEMA = "local-ai-arbiter-worker-diagnostic-v1"
CONTEXT_SCHEMA = "local-ai-arbiter-worker-diagnostic-context-v1"
MAX_FRAME_BYTES = 4096
MAX_DIAGNOSTIC_BYTES = 16384
MAX_FRAMES = 64
STAGES = (
    "bootstrap_imports",
    "cuda_preflight",
    "load_xvc",
    "load_pair_as_tensors",
    "run_offline",
    "to_numpy_audio",
    "write_output",
    "cleanup",
)
_STAGE_INDEX = {name: index for index, name in enumerate(STAGES)}
_SAFE_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_.]{0,95}\Z")
_SAFE_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}\Z")
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_CODE_PREFIXES = (
    "xvc_",
    "worker_",
    "cuda_",
    "torch_",
    "memory_",
    "job_",
    "runtime_",
    "adapter_",
    "artifact_",
    "source_",
    "output_",
    "input_",
    "cleanup_",
    "preflight_",
    "invalid_",
)
_ALLOWED_ALLOCATORS = {"native", "cudaMallocAsync", "custom"}
_ALLOWED_DEVICE_CLASSES = {"cuda", "cuda:0", "host", "cpu", "unknown"}
_ALLOWED_WORKER_FAILURE_CATEGORIES = {
    "cuda_out_of_memory",
    "host_memory_error",
    "non_memory_failure",
    "unknown_failure",
}
_ALLOWED_FINAL_FAILURE_CATEGORIES = _ALLOWED_WORKER_FAILURE_CATEGORIES | {
    "job_object_memory_limit",
}
_ALLOWED_SUPERVISOR_PHASES = {
    "worker_start",
    "worker_io_stdin",
    "worker_io_stdout",
    "worker_io_stderr",
    "worker_cleanup",
    "runtime_dispatch",
    "diagnostic_builder",
}
_TRUSTED_ALLOCATION_ATTRIBUTES = (
    "requested_allocation_bytes",
    "requested_bytes",
    "allocation_bytes",
    "num_bytes",
)
_KNOWN_NON_MEMORY_TERMINAL_REASONS = {
    "client_cancelled",
    "execution_timeout",
    "force_ejected_by_owner",
    "invalid_worker_result",
    "process_cleanup_failed",
    "worker_io_failed",
    "worker_io_incomplete",
    "worker_output_limit",
    "worker_start_failed",
}
_ALLOWED_FIELD_STATUSES = {"observed", "unavailable", "withheld", "invalid"}
_FORBIDDEN_KEYS = {
    "payload",
    "request_payload",
    "audio",
    "audio_bytes",
    "base64",
    "credential",
    "credentials",
    "secret",
    "secrets",
    "token",
    "tokens",
    "tensor",
    "tensors",
    "prompt",
    "traceback",
    "raw_exception",
    "raw_message",
    "raw_stderr",
    "stderr_text",
}
CONTRACT_POLICY_SCHEMA = "local-ai-arbiter-worker-diagnostic-policy-v1"
CONTRACT_SCHEMA_RELATIVE_PATH = "schemas/local_ai_arbiter_worker_diagnostic.schema.json"


def diagnostic_contract_policy(schema_sha256: str) -> dict[str, Any]:
    return {
        "schema_version": CONTRACT_POLICY_SCHEMA,
        "enabled": True,
        "diagnostic_schema": FINAL_SCHEMA,
        "schema_relative_path": CONTRACT_SCHEMA_RELATIVE_PATH,
        "schema_sha256": schema_sha256,
        "max_frame_bytes": MAX_FRAME_BYTES,
        "max_diagnostic_bytes": MAX_DIAGNOSTIC_BYTES,
        "max_frames": MAX_FRAMES,
        "stage_ids": list(STAGES),
        "raw_exception_text_retained": False,
        "arbitrary_stderr_retained": False,
        "request_payload_retained": False,
        "audio_tensor_credentials_retained": False,
        "safe_evidence_forwarded_to_authenticated_request_owner": True,
        "unknown_failure_requires_capture_reasons": True,
        "diagnostic_capture_failure_preserves_terminal_classification": True,
        "inference_state_requires_run_offline_stage_evidence": True,
    }


def validate_contract_policy(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("worker_diagnostic_policy_required")
    if set(value) != set(diagnostic_contract_policy("0" * 64)):
        raise ValueError("worker_diagnostic_policy_shape_invalid")
    digest = value.get("schema_sha256")
    if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
        raise ValueError("worker_diagnostic_schema_identity_invalid")
    expected = diagnostic_contract_policy(digest)
    if value != expected:
        raise ValueError("worker_diagnostic_policy_invalid")
    return dict(value)

MODEL_DIAGNOSTIC_CAPTURE_POLICY_SCHEMA = "local-ai-arbiter-worker-diagnostic-capture-policy-v1"


def validate_model_diagnostic_capture_policy(model: Any) -> dict[str, Any] | None:
    if not isinstance(model, dict):
        raise ValueError("model_diagnostic_capture_policy_invalid")
    value = model.get("worker_diagnostic_capture")
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"schema_version", "operations"}:
        raise ValueError("model_diagnostic_capture_policy_invalid")
    operations = value.get("operations")
    declared = model.get("operations")
    if (
        value.get("schema_version") != MODEL_DIAGNOSTIC_CAPTURE_POLICY_SCHEMA
        or not isinstance(operations, list)
        or not operations
        or any(not isinstance(item, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", item) is None for item in operations)
        or len(set(operations)) != len(operations)
        or not isinstance(declared, list)
        or any(item not in declared for item in operations)
    ):
        raise ValueError("model_diagnostic_capture_policy_invalid")
    return {"schema_version": MODEL_DIAGNOSTIC_CAPTURE_POLICY_SCHEMA, "operations": list(operations)}


def diagnostic_capture_enabled(model: Any, operation: Any) -> bool:
    policy = validate_model_diagnostic_capture_policy(model)
    return policy is not None and isinstance(operation, str) and operation in policy["operations"]


_STATE: dict[str, Any] = {
    "enabled": False,
    "sequence": 0,
    "current_stage": None,
    "last_completed_stage": None,
    "failure_emitted": False,
}


def _field(
    value: Any,
    *,
    status: str = "observed",
    reason: str | None = None,
    provenance: str,
) -> dict[str, Any]:
    return {
        "value": value,
        "status": status,
        "reason": reason,
        "provenance": provenance,
    }


def unavailable(reason: str, provenance: str) -> dict[str, Any]:
    return _field(None, status="unavailable", reason=reason, provenance=provenance)


def withheld(reason: str, provenance: str) -> dict[str, Any]:
    return _field(None, status="withheld", reason=reason, provenance=provenance)


def reset(*, enabled: bool = True) -> None:
    _STATE.update(
        enabled=bool(enabled),
        sequence=0,
        current_stage=None,
        last_completed_stage=None,
        failure_emitted=False,
    )


def _next_sequence() -> int:
    _STATE["sequence"] = int(_STATE["sequence"]) + 1
    return int(_STATE["sequence"])


def _emit(frame: dict[str, Any]) -> bool:
    if _STATE.get("enabled") is not True:
        return False
    try:
        raw = json.dumps(
            frame,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        if len(raw) > MAX_FRAME_BYTES or b"\n" in raw or b"\r" in raw:
            return False
        print(FRAME_PREFIX + raw.decode("ascii"), file=sys.stderr, flush=True)
        return True
    except Exception:
        return False


def enter_stage(stage: str) -> bool:
    if stage not in _STAGE_INDEX:
        return False
    current = _STATE.get("current_stage")
    last = _STATE.get("last_completed_stage")
    if current is not None:
        return False
    if stage == "cleanup":
        allowed = bool(_STATE.get("failure_emitted")) or last == "write_output"
    else:
        expected = 0 if last is None else _STAGE_INDEX[str(last)] + 1
        allowed = expected < len(STAGES) and _STAGE_INDEX[stage] == expected
    if not allowed:
        return False
    _STATE["current_stage"] = stage
    return _emit(
        {
            "schema_version": FRAME_SCHEMA,
            "kind": "stage",
            "sequence": _next_sequence(),
            "stage": stage,
            "transition": "entered",
        }
    )


def complete_stage(stage: str) -> bool:
    if stage not in _STAGE_INDEX or _STATE.get("current_stage") != stage:
        return False
    emitted = _emit(
        {
            "schema_version": FRAME_SCHEMA,
            "kind": "stage",
            "sequence": _next_sequence(),
            "stage": stage,
            "transition": "completed",
        }
    )
    _STATE["current_stage"] = None
    _STATE["last_completed_stage"] = stage
    return emitted


def _plain_dict(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    try:
        return dict(value)
    except Exception:
        return {}


def _safe_identifier(value: Any, *, fallback: str | None = None) -> str | None:
    if isinstance(value, str) and _SAFE_IDENTIFIER.fullmatch(value):
        return value
    return fallback


def _safe_code_from_message(message: str) -> tuple[str | None, str]:
    if not _SAFE_CODE.fullmatch(message):
        return None, "exception_text_not_safe_code"
    if not message.startswith(_SAFE_CODE_PREFIXES):
        return None, "exception_code_prefix_not_allowlisted"
    if re.search(r"[0-9a-fA-F]{32,}", message):
        return None, "exception_code_high_entropy_rejected"
    return message, "safe_code_allowlist"


def _message_evidence(exc: BaseException) -> dict[str, Any]:
    try:
        message = str(exc)
    except Exception:
        message = ""
        conversion_reason = "exception_string_conversion_failed"
    else:
        conversion_reason = "unrestricted_exception_text_forbidden"
    raw = message.encode("utf-8", errors="replace")
    safe_code, safe_reason = _safe_code_from_message(message)
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "utf8_bytes": len(raw),
        "line_count": 0 if not message else message.count("\n") + 1,
        "content_retained": False,
        "content_reason": conversion_reason,
        "safe_code": safe_code,
        "safe_code_reason": safe_reason,
    }


def _bounded_int(value: Any) -> int | None:
    if type(value) is not int:
        return None
    if not -(2**63) <= value <= 2**63 - 1:
        return None
    return int(value)


def trusted_requested_allocation_observation(
    exc: BaseException,
) -> tuple[int | None, str]:
    observations: list[tuple[str, int]] = []
    for name in _TRUSTED_ALLOCATION_ATTRIBUTES:
        try:
            value = getattr(exc, name, None)
        except Exception:
            continue
        bounded = _bounded_int(value)
        if bounded is not None and bounded >= 0:
            observations.append((name, bounded))
    if not observations:
        return None, "trusted_numeric_allocation_size_unavailable"
    values = {value for _, value in observations}
    if len(values) != 1:
        return None, "competing_trusted_numeric_allocation_attributes"
    names = sorted({name for name, _ in observations})
    return observations[0][1], "exception_attribute:" + "+".join(names)


def _system_attributes(exc: BaseException) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name in ("errno", "winerror", "returncode"):
        value = _bounded_int(getattr(exc, name, None))
        result[name] = (
            _field(value, provenance=f"exception_attribute:{name}")
            if value is not None
            else unavailable(f"{name}_not_available_as_trusted_integer", "exception_attribute")
        )
    return result


def _cause_chain(exc: BaseException) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    current: BaseException | None = exc
    seen: set[int] = set()
    for _ in range(3):
        if current is None or id(current) in seen:
            break
        seen.add(id(current))
        cls = type(current)
        result.append(
            {
                "exception_class": _safe_identifier(cls.__name__, fallback="Exception"),
                "exception_module": _safe_identifier(cls.__module__, fallback="unknown"),
                "message_evidence": _message_evidence(current),
            }
        )
        current = current.__cause__ or current.__context__
    return result


def _failure_category(exc: BaseException) -> str:
    cls = type(exc)
    module = str(getattr(cls, "__module__", ""))
    name = str(getattr(cls, "__name__", ""))
    if name == "OutOfMemoryError" and (module == "torch" or module.startswith("torch.")):
        return "cuda_out_of_memory"
    if name == "MemoryError" and module == "builtins":
        return "host_memory_error"
    if _safe_identifier(name) is not None and _safe_identifier(module) is not None:
        return "non_memory_failure"
    return "unknown_failure"


def _exception_descriptor(
    exc: BaseException,
    *,
    allocator_class: str | None = None,
    device_class: str | None = None,
    requested_allocation_bytes: int | None = None,
    requested_allocation_reason: str | None = None,
) -> dict[str, Any]:
    cls = type(exc)
    allocator, allocator_reason = _safe_allocator(allocator_class)
    device, device_reason = _safe_device(device_class)
    requested = _bounded_int(requested_allocation_bytes)
    if requested is not None and requested < 0:
        requested = None
    if requested is None:
        requested, observed_reason = trusted_requested_allocation_observation(exc)
        requested_reason = requested_allocation_reason or observed_reason
    else:
        requested_reason = requested_allocation_reason or "trusted_numeric_worker_observation"
    return {
        "category": _failure_category(exc),
        "exception_class": _safe_identifier(cls.__name__, fallback="Exception"),
        "exception_module": _safe_identifier(cls.__module__, fallback="unknown"),
        "message_evidence": _message_evidence(exc),
        "cause_chain": _cause_chain(exc),
        "system_attributes": _system_attributes(exc),
        "allocator_class": allocator,
        "allocator_reason": allocator_reason,
        "device_class": device,
        "device_reason": device_reason,
        "requested_allocation_bytes": requested,
        "requested_allocation_reason": _safe_reason(
            requested_reason, "trusted_numeric_allocation_size_unavailable"
        ),
        "argument_count": len(getattr(exc, "args", ()) or ()),
        "argument_types": [
            _safe_identifier(type(item).__name__, fallback="unknown")
            for item in list(getattr(exc, "args", ()) or ())[:4]
        ],
    }


def _supervisor_failure_records(
    values: list[tuple[str, BaseException]] | None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for phase, exc in list(values or [])[:8]:
        safe_phase = phase if phase in _ALLOWED_SUPERVISOR_PHASES else "runtime_dispatch"
        if not isinstance(exc, BaseException):
            continue
        records.append(
            {
                "source_phase": safe_phase,
                **_exception_descriptor(exc),
            }
        )
    return records


def _safe_allocator(value: Any) -> tuple[str | None, str]:
    if isinstance(value, str) and value in _ALLOWED_ALLOCATORS:
        return value, "trusted_runtime_api"
    return None, "allocator_not_available_from_trusted_runtime_api"


def _safe_device(value: Any) -> tuple[str | None, str]:
    if isinstance(value, str) and value in _ALLOWED_DEVICE_CLASSES:
        return value, "trusted_runtime_api"
    return None, "device_class_not_available_from_trusted_runtime_api"


def torch_allocator_class(torch_module: Any) -> str | None:
    try:
        value = torch_module.cuda.memory.get_allocator_backend()
    except Exception:
        return None
    return value if isinstance(value, str) and value in _ALLOWED_ALLOCATORS else None


def record_failure(
    exc: BaseException,
    *,
    allocator_class: str | None = None,
    device_class: str | None = None,
    requested_allocation_bytes: int | None = None,
    requested_allocation_reason: str | None = None,
) -> bool:
    if _STATE.get("failure_emitted") is True:
        return False
    _STATE["failure_emitted"] = True
    failure_stage = _STATE.get("current_stage")
    _STATE["current_stage"] = None
    return _emit(
        {
            "schema_version": FRAME_SCHEMA,
            "kind": "failure",
            "sequence": _next_sequence(),
            "stage": failure_stage,
            "descriptor": _exception_descriptor(
                exc,
                allocator_class=allocator_class,
                device_class=device_class,
                requested_allocation_bytes=requested_allocation_bytes,
                requested_allocation_reason=requested_allocation_reason,
            ),
        }
    )

def record_auxiliary_failure(exc: BaseException, *, stage: str) -> bool:
    cls = type(exc)
    return _emit(
        {
            "schema_version": FRAME_SCHEMA,
            "kind": "auxiliary_failure",
            "sequence": _next_sequence(),
            "stage": stage if stage in _STAGE_INDEX else None,
            "descriptor": {
                "exception_class": _safe_identifier(cls.__name__, fallback="Exception"),
                "exception_module": _safe_identifier(cls.__module__, fallback="unknown"),
                "message_evidence": _message_evidence(exc),
            },
        }
    )


def _frame_fingerprint(raw: bytes) -> dict[str, Any]:
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "utf8_bytes": len(raw),
        "content_retained": False,
        "content_reason": "malformed_or_untrusted_diagnostic_frame_withheld",
    }


def parse_frames(stderr: bytes) -> dict[str, Any]:
    raw = bytes(stderr)
    frames: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    for line in raw.splitlines():
        if not line.startswith(FRAME_PREFIX.encode("ascii")):
            continue
        payload = line[len(FRAME_PREFIX) :]
        if len(payload) > MAX_FRAME_BYTES:
            invalid.append({"reason": "diagnostic_frame_too_large", **_frame_fingerprint(payload)})
            continue
        try:
            value = json.loads(payload.decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            invalid.append({"reason": "diagnostic_frame_invalid_json", **_frame_fingerprint(payload)})
            continue
        if not isinstance(value, dict) or value.get("schema_version") != FRAME_SCHEMA:
            invalid.append({"reason": "diagnostic_frame_schema_invalid", **_frame_fingerprint(payload)})
            continue
        if len(frames) >= MAX_FRAMES:
            invalid.append({"reason": "diagnostic_frame_count_limit", **_frame_fingerprint(payload)})
            continue
        frames.append(value)
    return {
        "frames": frames,
        "invalid": invalid,
        "stderr_evidence": {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "captured_bytes": len(raw),
            "line_count": len(raw.splitlines()),
            "content_retained": False,
            "content_reason": "arbitrary_worker_stderr_forbidden",
        },
    }


def _safe_reason(value: Any, fallback: str) -> str:
    return value if isinstance(value, str) and _SAFE_CODE.fullmatch(value) else fallback


def _safe_provenance(value: Any, fallback: str) -> str:
    return value if isinstance(value, str) and _SAFE_CODE.fullmatch(value) else fallback


def _sanitize_message_evidence(value: Any) -> tuple[dict[str, Any], list[str]]:
    reasons: list[str] = []
    source = _plain_dict(value)
    if not isinstance(value, dict):
        reasons.append("message_evidence_invalid")
    digest = source.get("sha256")
    if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
        digest = None
        reasons.append("message_evidence_sha256_invalid")
    size = _bounded_int(source.get("utf8_bytes"))
    if size is None or size < 0:
        size = None
        reasons.append("message_evidence_size_invalid")
    line_count = _bounded_int(source.get("line_count"))
    if line_count is None or line_count < 0:
        line_count = None
        reasons.append("message_evidence_line_count_invalid")
    if source.get("content_retained") is not False:
        reasons.append("message_evidence_content_retention_rejected")
    content_reason = _safe_reason(
        source.get("content_reason"), "message_content_withheld_by_policy"
    )
    safe_code = source.get("safe_code")
    if isinstance(safe_code, str):
        validated, _ = _safe_code_from_message(safe_code)
        if validated != safe_code:
            safe_code = None
            reasons.append("message_safe_code_invalid")
    elif safe_code is not None:
        safe_code = None
        reasons.append("message_safe_code_invalid")
    safe_code_reason = _safe_reason(
        source.get("safe_code_reason"), "message_safe_code_unavailable"
    )
    return (
        {
            "sha256": digest,
            "utf8_bytes": size,
            "line_count": line_count,
            "content_retained": False,
            "content_reason": content_reason,
            "safe_code": safe_code,
            "safe_code_reason": safe_code_reason,
        },
        reasons,
    )


def _sanitize_numeric_field(value: Any, name: str) -> tuple[dict[str, Any], list[str]]:
    reasons: list[str] = []
    if value is None:
        return (
            unavailable(
                f"{name}_not_available_as_trusted_integer",
                "exception_attribute",
            ),
            reasons,
        )
    if not isinstance(value, dict):
        return (
            unavailable(
                f"{name}_field_invalid",
                "exception_attribute",
            ),
            [f"{name}_field_invalid"],
        )
    source = dict(value)
    status = source.get("status")
    number = _bounded_int(source.get("value"))
    provenance = _safe_provenance(
        source.get("provenance"), f"{name}_provenance_unavailable"
    )
    raw_reason = source.get("reason")
    reason = (
        None
        if raw_reason is None
        else _safe_reason(raw_reason, f"{name}_reason_invalid")
    )
    if status not in _ALLOWED_FIELD_STATUSES:
        reasons.append(f"{name}_status_invalid")
        return (
            _field(
                None,
                status="invalid",
                reason=f"{name}_status_invalid",
                provenance=provenance,
            ),
            reasons,
        )
    if status == "observed":
        if number is None:
            reasons.append(f"{name}_observed_value_missing")
            return (
                _field(
                    None,
                    status="invalid",
                    reason=f"{name}_observed_value_missing",
                    provenance=provenance,
                ),
                reasons,
            )
        return _field(number, provenance=provenance), reasons
    if source.get("value") is not None:
        reasons.append(f"{name}_unavailable_value_present")
        return (
            _field(
                None,
                status="invalid",
                reason=f"{name}_unavailable_value_present",
                provenance=provenance,
            ),
            reasons,
        )
    if not isinstance(reason, str) or not reason:
        reason = f"{name}_reason_unavailable"
        reasons.append(reason)
    return (
        _field(None, status=status, reason=reason, provenance=provenance),
        reasons,
    )

def _sanitize_cause_chain(value: Any) -> tuple[list[dict[str, Any]], list[str]]:
    reasons: list[str] = []
    result: list[dict[str, Any]] = []
    if not isinstance(value, list):
        return [], ["cause_chain_invalid"] if value is not None else []
    if len(value) > 3:
        reasons.append("cause_chain_truncated")
    for item in value[:3]:
        if not isinstance(item, dict):
            reasons.append("cause_chain_entry_invalid")
            continue
        exception_class = _safe_identifier(item.get("exception_class"))
        exception_module = _safe_identifier(item.get("exception_module"))
        evidence, evidence_reasons = _sanitize_message_evidence(
            item.get("message_evidence")
        )
        reasons.extend(evidence_reasons)
        if exception_class is None or exception_module is None:
            reasons.append("cause_chain_identity_invalid")
            continue
        result.append(
            {
                "exception_class": exception_class,
                "exception_module": exception_module,
                "message_evidence": evidence,
            }
        )
    return result, reasons


def _sanitize_system_attributes(value: Any) -> tuple[dict[str, Any], list[str]]:
    reasons: list[str] = []
    source = _plain_dict(value)
    if not isinstance(value, dict):
        reasons.append("system_attributes_invalid")
    result: dict[str, Any] = {}
    for name in ("errno", "winerror", "returncode"):
        field, field_reasons = _sanitize_numeric_field(source.get(name), name)
        result[name] = field
        reasons.extend(field_reasons)
    return result, reasons


def _sanitize_failure_descriptor(
    value: Any,
) -> tuple[dict[str, Any] | None, list[str]]:
    if not isinstance(value, dict):
        return None, ["failure_descriptor_invalid"]
    reasons: list[str] = []
    category = value.get("category")
    if category not in _ALLOWED_WORKER_FAILURE_CATEGORIES:
        category = "unknown_failure"
        reasons.append("failure_category_invalid")
    exception_class = _safe_identifier(value.get("exception_class"))
    exception_module = _safe_identifier(value.get("exception_module"))
    if exception_class is None:
        exception_class = "Exception"
        reasons.append("exception_class_invalid")
    if exception_module is None:
        exception_module = "unknown"
        reasons.append("exception_module_invalid")
    message_evidence, message_reasons = _sanitize_message_evidence(
        value.get("message_evidence")
    )
    reasons.extend(message_reasons)
    cause_chain, cause_reasons = _sanitize_cause_chain(value.get("cause_chain"))
    reasons.extend(cause_reasons)
    system_attributes, system_reasons = _sanitize_system_attributes(
        value.get("system_attributes")
    )
    reasons.extend(system_reasons)
    allocator = value.get("allocator_class")
    if allocator not in _ALLOWED_ALLOCATORS:
        allocator = None
        if value.get("allocator_class") is not None:
            reasons.append("allocator_class_invalid")
    device = value.get("device_class")
    if device not in _ALLOWED_DEVICE_CLASSES:
        device = None
        if value.get("device_class") is not None:
            reasons.append("device_class_invalid")
    requested = _bounded_int(value.get("requested_allocation_bytes"))
    if requested is not None and requested < 0:
        requested = None
        reasons.append("requested_allocation_bytes_invalid")
    elif value.get("requested_allocation_bytes") is not None and requested is None:
        reasons.append("requested_allocation_bytes_invalid")
    argument_count = _bounded_int(value.get("argument_count"))
    if argument_count is None or argument_count < 0:
        argument_count = None
        reasons.append("argument_count_invalid")
    argument_types: list[str] = []
    raw_types = value.get("argument_types")
    if isinstance(raw_types, list):
        for item in raw_types[:4]:
            safe = _safe_identifier(item)
            if safe is None:
                reasons.append("argument_type_invalid")
            else:
                argument_types.append(safe)
        if len(raw_types) > 4:
            reasons.append("argument_types_truncated")
    else:
        reasons.append("argument_types_invalid")
    return (
        {
            "category": category,
            "exception_class": exception_class,
            "exception_module": exception_module,
            "message_evidence": message_evidence,
            "cause_chain": cause_chain,
            "system_attributes": system_attributes,
            "allocator_class": allocator,
            "allocator_reason": _safe_reason(
                value.get("allocator_reason"),
                "allocator_not_available_from_trusted_runtime_api",
            ),
            "device_class": device,
            "device_reason": _safe_reason(
                value.get("device_reason"),
                "device_class_not_available_from_trusted_runtime_api",
            ),
            "requested_allocation_bytes": requested,
            "requested_allocation_reason": _safe_reason(
                value.get("requested_allocation_reason"),
                "trusted_numeric_allocation_size_unavailable",
            ),
            "argument_count": argument_count,
            "argument_types": argument_types,
        },
        reasons,
    )


def _sanitize_auxiliary_descriptor(
    value: Any,
) -> tuple[dict[str, Any] | None, list[str]]:
    if not isinstance(value, dict):
        return None, ["auxiliary_failure_descriptor_invalid"]
    exception_class = _safe_identifier(value.get("exception_class"))
    exception_module = _safe_identifier(value.get("exception_module"))
    evidence, reasons = _sanitize_message_evidence(value.get("message_evidence"))
    if exception_class is None or exception_module is None:
        reasons.append("auxiliary_failure_identity_invalid")
        return None, reasons
    return (
        {
            "exception_class": exception_class,
            "exception_module": exception_module,
            "message_evidence": evidence,
        },
        reasons,
    )


def _reconcile_frames(frames: list[dict[str, Any]]) -> dict[str, Any]:
    reasons: list[str] = []
    entered: list[str] = []
    completed: list[str] = []
    current: str | None = None
    last_completed: str | None = None
    failure: dict[str, Any] | None = None
    failure_stage: str | None = None
    auxiliary: list[dict[str, Any]] = []
    expected_sequence = 1
    for frame in frames:
        sequence = frame.get("sequence")
        if type(sequence) is not int or sequence != expected_sequence:
            reasons.append("diagnostic_sequence_invalid")
            expected_sequence = sequence + 1 if type(sequence) is int and sequence >= 0 else expected_sequence + 1
        else:
            expected_sequence += 1
        kind = frame.get("kind")
        stage = frame.get("stage")
        if stage is not None and stage not in _STAGE_INDEX:
            reasons.append("diagnostic_stage_invalid")
            stage = None
        if kind == "stage":
            transition = frame.get("transition")
            if transition == "entered":
                if current is not None or stage is None:
                    reasons.append("diagnostic_stage_competing_entry")
                    continue
                if stage == "cleanup":
                    allowed = failure is not None or last_completed == "write_output"
                else:
                    expected_index = 0 if last_completed is None else _STAGE_INDEX[last_completed] + 1
                    allowed = expected_index < len(STAGES) and _STAGE_INDEX[stage] == expected_index
                if not allowed:
                    reasons.append("diagnostic_stage_order_invalid")
                    continue
                current = stage
                entered.append(stage)
            elif transition == "completed":
                if stage is None or current != stage:
                    reasons.append("diagnostic_stage_completion_without_entry")
                    continue
                completed.append(stage)
                last_completed = stage
                current = None
            else:
                reasons.append("diagnostic_transition_invalid")
        elif kind == "failure":
            descriptor, descriptor_reasons = _sanitize_failure_descriptor(
                frame.get("descriptor")
            )
            reasons.extend(descriptor_reasons)
            if failure is not None:
                reasons.append("competing_failure_records")
            elif descriptor is None:
                reasons.append("failure_descriptor_invalid")
            else:
                failure = descriptor
                failure_stage = stage or current
                current = None
        elif kind == "auxiliary_failure":
            descriptor, descriptor_reasons = _sanitize_auxiliary_descriptor(
                frame.get("descriptor")
            )
            reasons.extend(descriptor_reasons)
            if descriptor is not None:
                auxiliary.append({"stage": stage, "descriptor": descriptor})
            else:
                reasons.append("auxiliary_failure_descriptor_invalid")
        else:
            reasons.append("diagnostic_frame_kind_invalid")
    return {
        "entered_stages": entered,
        "completed_stages": completed,
        "last_completed_stage": last_completed,
        "failure_stage": failure_stage,
        "failure": failure,
        "auxiliary_failures": auxiliary[:4],
        "reasons": sorted(set(reasons)),
    }


def _context_value(context: dict[str, Any], key: str, *, sha: bool = False) -> dict[str, Any]:
    value = context.get(key)
    valid = isinstance(value, str) and ((_SHA256.fullmatch(value) is not None) if sha else (_SAFE_ID.fullmatch(value) is not None))
    return (
        _field(value, provenance=f"runtime_context:{key}")
        if valid
        else unavailable(f"{key}_missing_or_invalid", "runtime_context")
    )


def _identity_field(value: Any, reason: str, provenance: str) -> dict[str, Any]:
    source = _plain_dict(value)
    if not source:
        return unavailable(reason, provenance)
    allowed = {"pid", "creation_time_100ns", "image_path"}
    if set(source) != allowed:
        return unavailable(reason, provenance)
    if (
        type(source.get("pid")) is not int
        or source["pid"] < 1
        or type(source.get("creation_time_100ns")) is not int
        or source["creation_time_100ns"] < 1
        or not isinstance(source.get("image_path"), str)
        or not source["image_path"]
        or len(source["image_path"]) > 512
        or "\n" in source["image_path"]
        or "\r" in source["image_path"]
    ):
        return unavailable(reason, provenance)
    return _field(source, provenance=provenance)


def _integer_field(value: Any, reason: str, provenance: str) -> dict[str, Any]:
    bounded = _bounded_int(value)
    return (
        _field(bounded, provenance=provenance)
        if bounded is not None
        else unavailable(reason, provenance)
    )


def _classification(
    descriptor: dict[str, Any] | None,
    supervisor_records: list[dict[str, Any]],
    job_observation: dict[str, Any],
    terminal_reason: str,
) -> tuple[str, str]:
    if job_observation.get("job_memory_limit_message") is True:
        return "job_object_memory_limit", "windows_job_completion_port_message"
    if isinstance(descriptor, dict):
        category = descriptor.get("category")
        if category in _ALLOWED_WORKER_FAILURE_CATEGORIES:
            return str(category), "structured_worker_failure_frame"
    if supervisor_records:
        category = supervisor_records[0].get("category")
        if category in _ALLOWED_WORKER_FAILURE_CATEGORIES:
            return str(category), "runtime_supervisor_exception"
    if terminal_reason in _KNOWN_NON_MEMORY_TERMINAL_REASONS:
        return "non_memory_failure", "runtime_terminal_classification"
    return "unknown_failure", "structured_failure_classification_unavailable"


def _sanitize_job_observation(value: Any) -> dict[str, Any]:
    source = _plain_dict(value)
    reasons: list[str] = []
    status = source.get("status")
    if status not in {"complete", "partial", "unavailable"}:
        status = "unavailable"
        reasons.append("job_observation_status_invalid")
    query_reason = _safe_reason(
        source.get("query_reason"), "job_query_reason_unavailable"
    )
    limit_reason = source.get("job_memory_limit_reason")
    if not isinstance(limit_reason, str) or not limit_reason or len(limit_reason) > 256:
        limit_reason = "job_memory_limit_reason_unavailable"
        reasons.append("job_memory_limit_reason_invalid")
    messages: list[dict[str, int]] = []
    raw_messages = source.get("completion_messages")
    if isinstance(raw_messages, list):
        for item in raw_messages[:16]:
            if not isinstance(item, dict):
                reasons.append("job_completion_message_invalid")
                continue
            code = _bounded_int(item.get("code"))
            pid = _bounded_int(item.get("pid"))
            if code is None or code < 0 or pid is None or pid < 0:
                reasons.append("job_completion_message_invalid")
                continue
            messages.append({"code": code, "pid": pid})
        if len(raw_messages) > 16:
            reasons.append("job_completion_messages_truncated")
    elif raw_messages is not None:
        reasons.append("job_completion_messages_invalid")
    return {
        "status": status,
        "query_reason": query_reason,
        "applied_job_memory_limit_bytes": _bounded_int(
            source.get("applied_job_memory_limit_bytes")
        ),
        "peak_process_memory_bytes": _bounded_int(
            source.get("peak_process_memory_bytes")
        ),
        "peak_job_memory_bytes": _bounded_int(source.get("peak_job_memory_bytes")),
        "job_memory_limit_message": source.get("job_memory_limit_message") is True,
        "job_memory_limit_reason": limit_reason,
        "completion_messages": messages,
        "reasons": sorted(set(reasons)),
    }


def _consumer_actions(category: str, failure_stage: str | None, capture_status: str) -> list[str]:
    actions = ["relay_structured_diagnostic_to_request_owner"]
    mapping = {
        "cuda_out_of_memory": "inspect_cuda_allocator_capacity_and_failure_stage",
        "host_memory_error": "inspect_host_commit_and_applied_job_limit",
        "job_object_memory_limit": "inspect_job_object_memory_budget_and_peak_observation",
        "non_memory_failure": "inspect_exception_identity_and_failure_stage",
        "unknown_failure": "inspect_safe_evidence_fingerprints_and_capture_reasons",
    }
    actions.append(mapping[category])
    if failure_stage is None:
        actions.append("recover_missing_failure_stage_before_retry")
    if capture_status != "complete":
        actions.append("repair_diagnostic_capture_before_blind_retry")
    return actions


def build_final_diagnostic(
    *,
    stderr: bytes,
    context: dict[str, Any] | None,
    worker_identity: dict[str, Any] | None,
    parent_identity: dict[str, Any] | None,
    native_exit_code: int | None,
    native_exit_provenance: str,
    applied_job_memory_limit_bytes: int | None,
    job_observation: dict[str, Any] | None,
    terminal_reason: str,
    stderr_capture_truncated: bool = False,
    stdout_capture_truncated: bool = False,
    supervisor_failures: list[tuple[str, BaseException]] | None = None,
) -> dict[str, Any]:
    try:
        parsed = parse_frames(stderr)
        reconciled = _reconcile_frames(parsed["frames"])
        reasons = list(reconciled["reasons"])
        reasons.extend(item["reason"] for item in parsed["invalid"])
        context_value = _plain_dict(context)
        if context_value.get("schema_version") != CONTEXT_SCHEMA:
            reasons.append("diagnostic_context_missing_or_invalid")
        descriptor = reconciled["failure"] if isinstance(reconciled["failure"], dict) else None
        supervisor_records = _supervisor_failure_records(supervisor_failures)
        observation = _sanitize_job_observation(job_observation)
        reasons.extend(observation["reasons"])
        category, category_provenance = _classification(
            descriptor, supervisor_records, observation, terminal_reason
        )
        evidence_descriptor = descriptor or (
            supervisor_records[0] if supervisor_records else None
        )
        evidence_source = (
            "structured_worker_failure_frame"
            if descriptor is not None
            else (
                "runtime_supervisor_exception"
                if supervisor_records
                else "structured_failure_evidence_unavailable"
            )
        )
        failure_stage = reconciled["failure_stage"]
        entered = reconciled["entered_stages"]
        completed = reconciled["completed_stages"]
        if "run_offline" in completed:
            inference_state = _field("completed", provenance="run_offline_stage_completed")
        elif "run_offline" in entered:
            inference_state = _field("started", provenance="run_offline_stage_entered")
        else:
            inference_state = unavailable(
                "run_offline_stage_not_observed;absence_is_not_proof_of_non_start",
                "structured_stage_frames",
            )
        if descriptor is None:
            reasons.append("structured_failure_frame_missing")
        if stderr_capture_truncated:
            reasons.append("stderr_capture_truncated")
        if stdout_capture_truncated:
            reasons.append("stdout_capture_truncated")
        configured_limit = _bounded_int(applied_job_memory_limit_bytes)
        observed_limit = observation.get("applied_job_memory_limit_bytes")
        if (
            configured_limit is not None
            and observed_limit is not None
            and configured_limit != observed_limit
        ):
            reasons.append("job_memory_limit_configuration_observation_mismatch")
        effective_limit = (
            observed_limit if observed_limit is not None else configured_limit
        )
        effective_limit_provenance = (
            "QueryInformationJobObject:extended_limit_information"
            if observed_limit is not None
            else "windows_job_configuration"
        )
        if parsed["invalid"]:
            reasons.append("invalid_diagnostic_frames_present")
        unique_reasons = sorted(set(reasons))
        if not parsed["frames"]:
            capture_status = "unavailable"
        elif unique_reasons:
            capture_status = "partial"
        else:
            capture_status = "complete"
        generation = context_value.get("runtime_generation")
        generation = generation if isinstance(generation, dict) else {}
        exception_class = evidence_descriptor.get("exception_class") if evidence_descriptor else None
        exception_module = evidence_descriptor.get("exception_module") if evidence_descriptor else None
        allocator = evidence_descriptor.get("allocator_class") if evidence_descriptor else None
        device = evidence_descriptor.get("device_class") if evidence_descriptor else None
        requested = evidence_descriptor.get("requested_allocation_bytes") if evidence_descriptor else None
        safe_code = None
        message_evidence = None
        cause_chain: list[dict[str, Any]] = []
        system_attributes: dict[str, Any] = {}
        if evidence_descriptor:
            message_evidence = evidence_descriptor.get("message_evidence") if isinstance(evidence_descriptor.get("message_evidence"), dict) else None
            safe_code = message_evidence.get("safe_code") if message_evidence else None
            cause_chain = evidence_descriptor.get("cause_chain") if isinstance(evidence_descriptor.get("cause_chain"), list) else []
            system_attributes = evidence_descriptor.get("system_attributes") if isinstance(evidence_descriptor.get("system_attributes"), dict) else {}
        diagnostic = {
            "schema_version": FINAL_SCHEMA,
            "capture": {
                "status": capture_status,
                "reasons": unique_reasons,
                "valid_frame_count": len(parsed["frames"]),
                "invalid_frame_count": len(parsed["invalid"]),
                "invalid_frame_evidence": parsed["invalid"][:8],
                "stderr_evidence": parsed["stderr_evidence"],
                "stderr_capture_truncated": bool(stderr_capture_truncated),
                "stdout_capture_truncated": bool(stdout_capture_truncated),
            },
            "correlation": {
                "request_id": _context_value(context_value, "request_id"),
                "ticket": _context_value(context_value, "ticket"),
                "operation_id": _context_value(context_value, "operation_id"),
                "model_id": _context_value(context_value, "model_id"),
                "operation": _context_value(context_value, "operation"),
                "runtime_generation": {
                    "generation_id": _context_value(generation, "generation_id"),
                    "manifest_sha256": _context_value(generation, "manifest_sha256", sha=True),
                    "package_tree_sha256": _context_value(generation, "package_tree_sha256", sha=True),
                },
            },
            "worker": {
                "pid": _integer_field(
                    worker_identity.get("pid") if isinstance(worker_identity, dict) else None,
                    "worker_pid_unavailable",
                    "native_process_identity",
                ),
                "native_process_identity": _identity_field(
                    worker_identity,
                    "worker_native_identity_unavailable",
                    "native_process_identity",
                ),
                "parent_identity": _identity_field(
                    parent_identity,
                    "worker_parent_identity_unavailable",
                    "runtime_parent_identity",
                ),
            },
            "execution": {
                "entered_stages": entered,
                "completed_stages": completed,
                "stage_entered": (
                    _field(entered[-1], provenance="structured_stage_frames")
                    if entered
                    else unavailable("no_stage_entered_frame", "structured_stage_frames")
                ),
                "last_completed_stage": (
                    _field(reconciled["last_completed_stage"], provenance="structured_stage_frames")
                    if reconciled["last_completed_stage"] is not None
                    else unavailable("no_stage_completed_frame", "structured_stage_frames")
                ),
                "failure_stage": (
                    _field(failure_stage, provenance="structured_failure_frame")
                    if failure_stage is not None
                    else unavailable("failure_stage_unavailable", "structured_failure_frame")
                ),
                "inference_state": inference_state,
            },
            "failure": {
                "category": _field(category, provenance=category_provenance),
                "evidence_source": _field(
                    evidence_source, provenance="diagnostic_reconciliation"
                ),
                "exception_class": (
                    _field(exception_class, provenance=evidence_source)
                    if _safe_identifier(exception_class) is not None
                    else unavailable("exception_class_unavailable", evidence_source)
                ),
                "exception_module": (
                    _field(exception_module, provenance=evidence_source)
                    if _safe_identifier(exception_module) is not None
                    else unavailable("exception_module_unavailable", evidence_source)
                ),
                "safe_code": (
                    _field(safe_code, provenance="allowlisted_exception_code")
                    if isinstance(safe_code, str)
                    else unavailable("safe_exception_code_unavailable", "exception_message_sanitizer")
                ),
                "message_evidence": message_evidence or {
                    "sha256": None,
                    "utf8_bytes": None,
                    "line_count": None,
                    "content_retained": False,
                    "content_reason": "structured_failure_frame_missing",
                    "safe_code": None,
                    "safe_code_reason": "structured_failure_frame_missing",
                },
                "cause_chain": cause_chain[:3],
                "system_attributes": system_attributes,
                "argument_count": _integer_field(
                    evidence_descriptor.get("argument_count") if evidence_descriptor else None,
                    "argument_count_unavailable",
                    evidence_source,
                ),
                "argument_types": (
                    evidence_descriptor.get("argument_types", []) if evidence_descriptor else []
                ),
                "allocator_class": (
                    _field(allocator, provenance="trusted_worker_runtime_api")
                    if allocator in _ALLOWED_ALLOCATORS
                    else unavailable(
                        evidence_descriptor.get("allocator_reason", "allocator_unavailable") if evidence_descriptor else "allocator_unavailable",
                        "trusted_worker_runtime_api",
                    )
                ),
                "device_class": (
                    _field(device, provenance="trusted_worker_runtime_api")
                    if device in _ALLOWED_DEVICE_CLASSES
                    else unavailable(
                        evidence_descriptor.get("device_reason", "device_class_unavailable") if evidence_descriptor else "device_class_unavailable",
                        "trusted_worker_runtime_api",
                    )
                ),
                "requested_allocation_bytes": (
                    _integer_field(
                        requested,
                        evidence_descriptor.get("requested_allocation_reason", "trusted_numeric_allocation_size_unavailable") if evidence_descriptor else "trusted_numeric_allocation_size_unavailable",
                        (
                            evidence_descriptor.get(
                                "requested_allocation_reason",
                                "trusted_worker_numeric_observation",
                            )
                            if evidence_descriptor
                            else "trusted_worker_numeric_observation"
                        ),
                    )
                ),
                "native_exit_code": {
                    "signed": _integer_field(
                        native_exit_code,
                        "native_exit_code_unavailable",
                        native_exit_provenance,
                    ),
                    "hex32": (
                        _field(
                            f"0x{(int(native_exit_code) & 0xFFFFFFFF):08x}",
                            provenance=native_exit_provenance,
                        )
                        if type(native_exit_code) is int
                        else unavailable("native_exit_code_unavailable", native_exit_provenance)
                    ),
                },
                "terminal_reason": (
                    _field(terminal_reason, provenance="runtime_terminal_classification")
                    if isinstance(terminal_reason, str) and re.fullmatch(r"[a-z0-9_]{1,96}", terminal_reason)
                    else unavailable("terminal_reason_invalid", "runtime_terminal_classification")
                ),
            },
            "limits": {
                "configured_job_memory_limit_bytes": _integer_field(
                    configured_limit,
                    "configured_job_memory_limit_unavailable",
                    "windows_job_configuration",
                ),
                "applied_job_memory_limit_bytes": _integer_field(
                    effective_limit,
                    "applied_job_memory_limit_unavailable",
                    effective_limit_provenance,
                ),
                "job_observation_status": _field(
                    observation["status"], provenance="windows_job_observation"
                ),
                "job_query_reason": _field(
                    observation["query_reason"], provenance="windows_job_observation"
                ),
                "job_memory_limit_message": (
                    _field(True, provenance="windows_job_completion_port_message")
                    if observation.get("job_memory_limit_message") is True
                    else unavailable(
                        observation.get("job_memory_limit_reason", "job_memory_limit_message_not_observed"),
                        "windows_job_completion_port",
                    )
                ),
                "job_memory_limit_reason": _field(
                    observation["job_memory_limit_reason"],
                    provenance="windows_job_completion_port",
                ),
                "completion_messages": observation["completion_messages"],
            },
            "measurements": {
                "peak_process_memory_bytes": _integer_field(
                    observation.get("peak_process_memory_bytes"),
                    "peak_process_memory_not_observed",
                    "QueryInformationJobObject:extended_limit_information",
                ),
                "peak_job_memory_bytes": _integer_field(
                    observation.get("peak_job_memory_bytes"),
                    "peak_job_memory_not_observed",
                    "QueryInformationJobObject:extended_limit_information",
                ),
            },
            "auxiliary_failures": reconciled["auxiliary_failures"],
            "supervisor_failures": supervisor_records,
            "evidence_forwarding": {
                "summary_code": f"{category}_with_bounded_evidence",
                "consumer_action_codes": _consumer_actions(category, failure_stage, capture_status),
                "safe_evidence_forwarded": True,
                "unrestricted_content_retained": False,
                "withheld_content_classes": [
                    "exception_text",
                    "arbitrary_stderr",
                    "request_body",
                    "audio_content",
                    "encoded_content",
                    "tensor_content",
                    "credentials_and_secrets",
                ],
                "withholding_policy": "retain_bounded_identity_numeric_and_fingerprint_evidence_only",
            },
            "cleanup": {
                "status": (
                    _field("completed", provenance="cleanup_stage_completed")
                    if "cleanup" in completed
                    else unavailable("cleanup_completion_not_observed", "structured_stage_frames")
                ),
                "auxiliary_failure_count": len(reconciled["auxiliary_failures"]),
            },
        }
        validate_final_diagnostic(diagnostic)
        return diagnostic
    except Exception as exc:
        return minimal_diagnostic(
            reason="diagnostic_builder_failed",
            terminal_reason=terminal_reason,
            stderr=stderr,
            builder_error=exc,
            context=context,
            worker_identity=worker_identity,
            parent_identity=parent_identity,
            native_exit_code=native_exit_code,
            native_exit_provenance=native_exit_provenance,
            applied_job_memory_limit_bytes=applied_job_memory_limit_bytes,
            job_observation=job_observation,
            stderr_capture_truncated=stderr_capture_truncated,
            stdout_capture_truncated=stdout_capture_truncated,
            supervisor_failures=supervisor_failures,
        )


def minimal_diagnostic(
    *,
    reason: str,
    terminal_reason: str,
    stderr: bytes,
    builder_error: BaseException | None = None,
    context: dict[str, Any] | None = None,
    worker_identity: dict[str, Any] | None = None,
    parent_identity: dict[str, Any] | None = None,
    native_exit_code: int | None = None,
    native_exit_provenance: str = "native_exit_code_unavailable",
    applied_job_memory_limit_bytes: int | None = None,
    job_observation: dict[str, Any] | None = None,
    stderr_capture_truncated: bool = False,
    stdout_capture_truncated: bool = False,
    supervisor_failures: list[tuple[str, BaseException]] | None = None,
) -> dict[str, Any]:
    raw = bytes(stderr)
    context_value = _plain_dict(context)
    generation = _plain_dict(context_value.get("runtime_generation"))
    observation = _sanitize_job_observation(job_observation)
    supervisor_records = _supervisor_failure_records(supervisor_failures)
    if builder_error is not None:
        supervisor_records.append(
            {
                "source_phase": "diagnostic_builder",
                **_exception_descriptor(builder_error),
            }
        )
    try:
        fallback_category, fallback_category_provenance = _classification(
            None, supervisor_records, observation, terminal_reason
        )
    except Exception:
        fallback_category = "unknown_failure"
        fallback_category_provenance = "diagnostic_builder_fallback"
    primary_supervisor = supervisor_records[0] if supervisor_records else None
    primary_message = (
        primary_supervisor.get("message_evidence")
        if isinstance(primary_supervisor, dict)
        and isinstance(primary_supervisor.get("message_evidence"), dict)
        else None
    )
    safe_reason = _safe_reason(reason, "diagnostic_capture_invalid")
    provenance = _safe_provenance(
        native_exit_provenance, "native_exit_code_unavailable"
    )
    capture_reasons = sorted(set([safe_reason, *observation["reasons"]]))
    return {
        "schema_version": FINAL_SCHEMA,
        "capture": {
            "status": "invalid",
            "reasons": capture_reasons,
            "valid_frame_count": 0,
            "invalid_frame_count": 0,
            "invalid_frame_evidence": [],
            "stderr_evidence": {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "captured_bytes": len(raw),
                "line_count": len(raw.splitlines()),
                "content_retained": False,
                "content_reason": "arbitrary_worker_stderr_forbidden",
            },
            "stderr_capture_truncated": bool(stderr_capture_truncated),
            "stdout_capture_truncated": bool(stdout_capture_truncated),
        },
        "correlation": {
            "request_id": _context_value(context_value, "request_id"),
            "ticket": _context_value(context_value, "ticket"),
            "operation_id": _context_value(context_value, "operation_id"),
            "model_id": _context_value(context_value, "model_id"),
            "operation": _context_value(context_value, "operation"),
            "runtime_generation": {
                "generation_id": _context_value(generation, "generation_id"),
                "manifest_sha256": _context_value(
                    generation, "manifest_sha256", sha=True
                ),
                "package_tree_sha256": _context_value(
                    generation, "package_tree_sha256", sha=True
                ),
            },
        },
        "worker": {
            "pid": _integer_field(
                worker_identity.get("pid")
                if isinstance(worker_identity, dict)
                else None,
                "worker_pid_unavailable",
                "native_process_identity",
            ),
            "native_process_identity": _identity_field(
                worker_identity,
                "worker_native_identity_unavailable",
                "native_process_identity",
            ),
            "parent_identity": _identity_field(
                parent_identity,
                "worker_parent_identity_unavailable",
                "runtime_parent_identity",
            ),
        },
        "execution": {
            "entered_stages": [],
            "completed_stages": [],
            "stage_entered": unavailable(
                "diagnostic_builder_failed", "diagnostic_builder"
            ),
            "last_completed_stage": unavailable(
                "diagnostic_builder_failed", "diagnostic_builder"
            ),
            "failure_stage": unavailable(
                "diagnostic_builder_failed", "diagnostic_builder"
            ),
            "inference_state": unavailable(
                "diagnostic_builder_failed;absence_is_not_proof_of_non_start",
                "diagnostic_builder",
            ),
        },
        "failure": {
            "category": _field(
                fallback_category, provenance=fallback_category_provenance
            ),
            "evidence_source": _field(
                "runtime_supervisor_exception"
                if primary_supervisor is not None
                else "diagnostic_builder_fallback",
                provenance="diagnostic_reconciliation",
            ),
            "exception_class": (
                _field(
                    primary_supervisor.get("exception_class"),
                    provenance="runtime_supervisor_exception",
                )
                if primary_supervisor is not None
                else unavailable(
                    "supervisor_exception_unavailable", "diagnostic_builder"
                )
            ),
            "exception_module": (
                _field(
                    primary_supervisor.get("exception_module"),
                    provenance="runtime_supervisor_exception",
                )
                if primary_supervisor is not None
                else unavailable(
                    "supervisor_exception_unavailable", "diagnostic_builder"
                )
            ),
            "safe_code": (
                _field(
                    primary_message.get("safe_code"),
                    provenance="allowlisted_exception_code",
                )
                if primary_message is not None
                and isinstance(primary_message.get("safe_code"), str)
                else unavailable(
                    "safe_exception_code_unavailable", "exception_message_sanitizer"
                )
            ),
            "message_evidence": (
                primary_message
                if primary_message is not None
                else {
                    "sha256": None,
                    "utf8_bytes": None,
                    "line_count": None,
                    "content_retained": False,
                    "content_reason": "diagnostic_builder_failed",
                    "safe_code": None,
                    "safe_code_reason": "diagnostic_builder_failed",
                }
            ),
            "cause_chain": (
                primary_supervisor.get("cause_chain", [])
                if primary_supervisor is not None
                else []
            ),
            "system_attributes": (
                primary_supervisor.get("system_attributes", {})
                if primary_supervisor is not None
                else {}
            ),
            "argument_count": (
                _integer_field(
                    primary_supervisor.get("argument_count"),
                    "argument_count_unavailable",
                    "runtime_supervisor_exception",
                )
                if primary_supervisor is not None
                else unavailable(
                    "argument_count_unavailable", "diagnostic_builder"
                )
            ),
            "argument_types": (
                primary_supervisor.get("argument_types", [])
                if primary_supervisor is not None
                else []
            ),
            "allocator_class": (
                _field(
                    primary_supervisor.get("allocator_class"),
                    provenance="trusted_supervisor_runtime_api",
                )
                if primary_supervisor is not None
                and primary_supervisor.get("allocator_class") in _ALLOWED_ALLOCATORS
                else unavailable(
                    primary_supervisor.get(
                        "allocator_reason", "allocator_unavailable"
                    )
                    if primary_supervisor is not None
                    else "allocator_unavailable",
                    "trusted_supervisor_runtime_api",
                )
            ),
            "device_class": (
                _field(
                    primary_supervisor.get("device_class"),
                    provenance="trusted_supervisor_runtime_api",
                )
                if primary_supervisor is not None
                and primary_supervisor.get("device_class") in _ALLOWED_DEVICE_CLASSES
                else unavailable(
                    primary_supervisor.get(
                        "device_reason", "device_class_unavailable"
                    )
                    if primary_supervisor is not None
                    else "device_class_unavailable",
                    "trusted_supervisor_runtime_api",
                )
            ),
            "requested_allocation_bytes": (
                _integer_field(
                    primary_supervisor.get("requested_allocation_bytes"),
                    primary_supervisor.get(
                        "requested_allocation_reason",
                        "trusted_numeric_allocation_size_unavailable",
                    ),
                    primary_supervisor.get(
                        "requested_allocation_reason",
                        "trusted_supervisor_numeric_observation",
                    ),
                )
                if primary_supervisor is not None
                else unavailable(
                    "trusted_numeric_allocation_size_unavailable",
                    "diagnostic_builder",
                )
            ),
            "native_exit_code": {
                "signed": _integer_field(
                    native_exit_code,
                    "native_exit_code_unavailable",
                    provenance,
                ),
                "hex32": (
                    _field(
                        f"0x{(int(native_exit_code) & 0xFFFFFFFF):08x}",
                        provenance=provenance,
                    )
                    if type(native_exit_code) is int
                    else unavailable("native_exit_code_unavailable", provenance)
                ),
            },
            "terminal_reason": (
                _field(
                    terminal_reason,
                    provenance="runtime_terminal_classification",
                )
                if isinstance(terminal_reason, str)
                and re.fullmatch(r"[a-z0-9_]{1,96}", terminal_reason)
                else unavailable(
                    "terminal_reason_invalid", "runtime_terminal_classification"
                )
            ),
        },
        "limits": {
            "configured_job_memory_limit_bytes": _integer_field(
                applied_job_memory_limit_bytes,
                "configured_job_memory_limit_unavailable",
                "windows_job_configuration",
            ),
            "applied_job_memory_limit_bytes": _integer_field(
                observation.get("applied_job_memory_limit_bytes")
                if observation.get("applied_job_memory_limit_bytes") is not None
                else applied_job_memory_limit_bytes,
                "applied_job_memory_limit_unavailable",
                (
                    "QueryInformationJobObject:extended_limit_information"
                    if observation.get("applied_job_memory_limit_bytes") is not None
                    else "windows_job_configuration"
                ),
            ),
            "job_observation_status": _field(
                observation["status"], provenance="windows_job_observation"
            ),
            "job_query_reason": _field(
                observation["query_reason"], provenance="windows_job_observation"
            ),
            "job_memory_limit_message": (
                _field(
                    True, provenance="windows_job_completion_port_message"
                )
                if observation.get("job_memory_limit_message") is True
                else unavailable(
                    _safe_reason(
                        observation.get("job_memory_limit_reason"),
                        "job_memory_limit_message_not_observed",
                    ),
                    "windows_job_completion_port",
                )
            ),
            "job_memory_limit_reason": _field(
                observation["job_memory_limit_reason"],
                provenance="windows_job_completion_port",
            ),
            "completion_messages": observation["completion_messages"],
        },
        "measurements": {
            "peak_process_memory_bytes": _integer_field(
                observation.get("peak_process_memory_bytes"),
                "peak_process_memory_not_observed",
                "QueryInformationJobObject:extended_limit_information",
            ),
            "peak_job_memory_bytes": _integer_field(
                observation.get("peak_job_memory_bytes"),
                "peak_job_memory_not_observed",
                "QueryInformationJobObject:extended_limit_information",
            ),
        },
        "auxiliary_failures": [],
        "supervisor_failures": supervisor_records,
        "evidence_forwarding": {
            "summary_code": f"{fallback_category}_with_bounded_evidence",
            "consumer_action_codes": _consumer_actions(
                fallback_category, None, "invalid"
            ),
            "safe_evidence_forwarded": True,
            "unrestricted_content_retained": False,
            "withheld_content_classes": [
                "exception_text",
                "arbitrary_stderr",
                "request_body",
                "audio_content",
                "encoded_content",
                "tensor_content",
                "credentials_and_secrets",
            ],
            "withholding_policy": (
                "retain_bounded_identity_numeric_and_fingerprint_evidence_only"
            ),
        },
        "cleanup": {
            "status": unavailable(
                "diagnostic_builder_failed", "diagnostic_builder"
            ),
            "auxiliary_failure_count": 0,
        },
    }


def validate_final_diagnostic(value: dict[str, Any]) -> bytes:
    if not isinstance(value, dict) or value.get("schema_version") != FINAL_SCHEMA:
        raise ValueError("diagnostic_schema_invalid")

    def reject_forbidden_keys(item: Any) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str) and key.lower() in _FORBIDDEN_KEYS:
                    raise ValueError("diagnostic_sensitive_key_forbidden")
                reject_forbidden_keys(child)
        elif isinstance(item, list):
            for child in item:
                reject_forbidden_keys(child)

    reject_forbidden_keys(value)

    def exact_keys(item: Any, expected: set[str], label: str) -> dict[str, Any]:
        if not isinstance(item, dict) or set(item) != expected:
            raise ValueError(f"diagnostic_{label}_shape_invalid")
        return item

    def validate_field(item: Any, label: str) -> dict[str, Any]:
        field = exact_keys(
            item, {"value", "status", "reason", "provenance"}, label
        )
        status = field.get("status")
        if status not in _ALLOWED_FIELD_STATUSES:
            raise ValueError(f"diagnostic_{label}_status_invalid")
        reason = field.get("reason")
        provenance = field.get("provenance")
        if (
            not isinstance(provenance, str)
            or not provenance
            or len(provenance) > 160
            or "\n" in provenance
            or "\r" in provenance
        ):
            raise ValueError(f"diagnostic_{label}_provenance_invalid")
        if status == "observed":
            if field.get("value") is None or reason is not None:
                raise ValueError(f"diagnostic_{label}_observed_invalid")
        else:
            if field.get("value") is not None or not isinstance(reason, str) or not reason:
                raise ValueError(f"diagnostic_{label}_unavailable_invalid")
        return field

    def validate_message_evidence(item: Any, label: str) -> dict[str, Any]:
        evidence = exact_keys(
            item,
            {
                "sha256",
                "utf8_bytes",
                "line_count",
                "content_retained",
                "content_reason",
                "safe_code",
                "safe_code_reason",
            },
            label,
        )
        digest = evidence.get("sha256")
        if digest is not None and (
            not isinstance(digest, str) or _SHA256.fullmatch(digest) is None
        ):
            raise ValueError(f"diagnostic_{label}_sha256_invalid")
        for key in ("utf8_bytes", "line_count"):
            number = evidence.get(key)
            if number is not None and (type(number) is not int or number < 0):
                raise ValueError(f"diagnostic_{label}_{key}_invalid")
        if evidence.get("content_retained") is not False:
            raise ValueError(f"diagnostic_{label}_content_retention_invalid")
        for key in ("content_reason", "safe_code_reason"):
            item_value = evidence.get(key)
            if not isinstance(item_value, str) or not item_value:
                raise ValueError(f"diagnostic_{label}_{key}_invalid")
        safe_code = evidence.get("safe_code")
        if safe_code is not None:
            validated, _ = _safe_code_from_message(safe_code)
            if validated != safe_code:
                raise ValueError(f"diagnostic_{label}_safe_code_invalid")
        return evidence

    def validate_cause_chain(item: Any, label: str) -> None:
        if not isinstance(item, list) or len(item) > 3:
            raise ValueError(f"diagnostic_{label}_invalid")
        for index, record in enumerate(item):
            record = exact_keys(
                record,
                {"exception_class", "exception_module", "message_evidence"},
                f"{label}_{index}",
            )
            if _safe_identifier(record.get("exception_class")) is None:
                raise ValueError(f"diagnostic_{label}_exception_class_invalid")
            if _safe_identifier(record.get("exception_module")) is None:
                raise ValueError(f"diagnostic_{label}_exception_module_invalid")
            validate_message_evidence(
                record.get("message_evidence"), f"{label}_{index}_message"
            )

    def validate_system_attributes(item: Any, label: str) -> None:
        if item == {}:
            return
        attrs = exact_keys(item, {"errno", "winerror", "returncode"}, label)
        for key in ("errno", "winerror", "returncode"):
            validate_field(attrs.get(key), f"{label}_{key}")

    def validate_failure_descriptor(item: Any, label: str) -> None:
        descriptor = exact_keys(
            item,
            {
                "category",
                "exception_class",
                "exception_module",
                "message_evidence",
                "cause_chain",
                "system_attributes",
                "allocator_class",
                "allocator_reason",
                "device_class",
                "device_reason",
                "requested_allocation_bytes",
                "requested_allocation_reason",
                "argument_count",
                "argument_types",
            },
            label,
        )
        if descriptor.get("category") not in _ALLOWED_WORKER_FAILURE_CATEGORIES:
            raise ValueError(f"diagnostic_{label}_category_invalid")
        if _safe_identifier(descriptor.get("exception_class")) is None:
            raise ValueError(f"diagnostic_{label}_exception_class_invalid")
        if _safe_identifier(descriptor.get("exception_module")) is None:
            raise ValueError(f"diagnostic_{label}_exception_module_invalid")
        validate_message_evidence(
            descriptor.get("message_evidence"), f"{label}_message"
        )
        validate_cause_chain(descriptor.get("cause_chain"), f"{label}_causes")
        validate_system_attributes(
            descriptor.get("system_attributes"), f"{label}_system"
        )
        allocator = descriptor.get("allocator_class")
        if allocator is not None and allocator not in _ALLOWED_ALLOCATORS:
            raise ValueError(f"diagnostic_{label}_allocator_invalid")
        device = descriptor.get("device_class")
        if device is not None and device not in _ALLOWED_DEVICE_CLASSES:
            raise ValueError(f"diagnostic_{label}_device_invalid")
        requested = descriptor.get("requested_allocation_bytes")
        if requested is not None and (type(requested) is not int or requested < 0):
            raise ValueError(f"diagnostic_{label}_allocation_invalid")
        count = descriptor.get("argument_count")
        if count is not None and (type(count) is not int or count < 0):
            raise ValueError(f"diagnostic_{label}_argument_count_invalid")
        types = descriptor.get("argument_types")
        if not isinstance(types, list) or len(types) > 4 or any(
            _safe_identifier(item_value) is None for item_value in types
        ):
            raise ValueError(f"diagnostic_{label}_argument_types_invalid")
        for key in (
            "allocator_reason",
            "device_reason",
            "requested_allocation_reason",
        ):
            reason_value = descriptor.get(key)
            if (
                not isinstance(reason_value, str)
                or not reason_value
                or len(reason_value) > 160
                or "\n" in reason_value
                or "\r" in reason_value
            ):
                raise ValueError(f"diagnostic_{label}_{key}_invalid")

    top = exact_keys(
        value,
        {
            "schema_version",
            "capture",
            "correlation",
            "worker",
            "execution",
            "failure",
            "limits",
            "measurements",
            "auxiliary_failures",
            "supervisor_failures",
            "evidence_forwarding",
            "cleanup",
        },
        "top_level",
    )
    capture = exact_keys(
        top["capture"],
        {
            "status",
            "reasons",
            "valid_frame_count",
            "invalid_frame_count",
            "invalid_frame_evidence",
            "stderr_evidence",
            "stderr_capture_truncated",
            "stdout_capture_truncated",
        },
        "capture",
    )
    if capture["status"] not in {"complete", "partial", "unavailable", "invalid"}:
        raise ValueError("diagnostic_capture_status_invalid")
    if not isinstance(capture["reasons"], list) or len(capture["reasons"]) > 64:
        raise ValueError("diagnostic_capture_reasons_invalid")
    if any(
        not isinstance(item, str) or not item or len(item) > 160
        for item in capture["reasons"]
    ):
        raise ValueError("diagnostic_capture_reason_invalid")
    for key in ("valid_frame_count", "invalid_frame_count"):
        if type(capture[key]) is not int or capture[key] < 0:
            raise ValueError(f"diagnostic_capture_{key}_invalid")
    if not isinstance(capture["invalid_frame_evidence"], list) or len(
        capture["invalid_frame_evidence"]
    ) > 8:
        raise ValueError("diagnostic_invalid_frame_evidence_invalid")
    for index, record in enumerate(capture["invalid_frame_evidence"]):
        record = exact_keys(
            record,
            {"reason", "sha256", "utf8_bytes", "content_retained", "content_reason"},
            f"invalid_frame_{index}",
        )
        if (
            not isinstance(record["reason"], str)
            or not isinstance(record["sha256"], str)
            or _SHA256.fullmatch(record["sha256"]) is None
            or type(record["utf8_bytes"]) is not int
            or record["utf8_bytes"] < 0
            or record["content_retained"] is not False
            or not isinstance(record["content_reason"], str)
        ):
            raise ValueError("diagnostic_invalid_frame_record_invalid")
    stderr_evidence = exact_keys(
        capture["stderr_evidence"],
        {"sha256", "captured_bytes", "line_count", "content_retained", "content_reason"},
        "stderr_evidence",
    )
    if (
        not isinstance(stderr_evidence["sha256"], str)
        or _SHA256.fullmatch(stderr_evidence["sha256"]) is None
        or type(stderr_evidence["captured_bytes"]) is not int
        or stderr_evidence["captured_bytes"] < 0
        or type(stderr_evidence["line_count"]) is not int
        or stderr_evidence["line_count"] < 0
        or stderr_evidence["content_retained"] is not False
        or not isinstance(stderr_evidence["content_reason"], str)
    ):
        raise ValueError("diagnostic_stderr_evidence_invalid")
    if type(capture["stderr_capture_truncated"]) is not bool or type(
        capture["stdout_capture_truncated"]
    ) is not bool:
        raise ValueError("diagnostic_capture_truncation_invalid")

    correlation = exact_keys(
        top["correlation"],
        {"request_id", "ticket", "operation_id", "model_id", "operation", "runtime_generation"},
        "correlation",
    )
    for key in ("request_id", "ticket", "operation_id", "model_id", "operation"):
        validate_field(correlation[key], f"correlation_{key}")
    generation = exact_keys(
        correlation["runtime_generation"],
        {"generation_id", "manifest_sha256", "package_tree_sha256"},
        "runtime_generation",
    )
    for key in generation:
        validate_field(generation[key], f"runtime_generation_{key}")

    worker = exact_keys(
        top["worker"],
        {"pid", "native_process_identity", "parent_identity"},
        "worker",
    )
    validate_field(worker["pid"], "worker_pid")
    for key in ("native_process_identity", "parent_identity"):
        identity_field = validate_field(worker[key], f"worker_{key}")
        if identity_field["status"] == "observed":
            identity = exact_keys(
                identity_field["value"],
                {"pid", "creation_time_100ns", "image_path"},
                f"worker_{key}_value",
            )
            if (
                type(identity["pid"]) is not int
                or identity["pid"] < 1
                or type(identity["creation_time_100ns"]) is not int
                or identity["creation_time_100ns"] < 1
                or not isinstance(identity["image_path"], str)
                or not identity["image_path"]
            ):
                raise ValueError(f"diagnostic_worker_{key}_value_invalid")

    execution = exact_keys(
        top["execution"],
        {"entered_stages", "completed_stages", "stage_entered", "last_completed_stage", "failure_stage", "inference_state"},
        "execution",
    )
    for key in ("entered_stages", "completed_stages"):
        stages = execution[key]
        if (
            not isinstance(stages, list)
            or len(stages) != len(set(stages))
            or any(stage not in STAGES for stage in stages)
        ):
            raise ValueError(f"diagnostic_execution_{key}_invalid")
    for key in ("stage_entered", "last_completed_stage", "failure_stage"):
        stage_field = validate_field(execution[key], f"execution_{key}")
        if stage_field["status"] == "observed" and stage_field["value"] not in STAGES:
            raise ValueError(f"diagnostic_execution_{key}_value_invalid")
    inference_field = validate_field(execution["inference_state"], "inference_state")
    if inference_field["status"] == "observed" and inference_field["value"] not in {
        "started",
        "completed",
    }:
        raise ValueError("diagnostic_inference_state_value_invalid")

    failure = exact_keys(
        top["failure"],
        {
            "category",
            "evidence_source",
            "exception_class",
            "exception_module",
            "safe_code",
            "message_evidence",
            "cause_chain",
            "system_attributes",
            "argument_count",
            "argument_types",
            "allocator_class",
            "device_class",
            "requested_allocation_bytes",
            "native_exit_code",
            "terminal_reason",
        },
        "failure",
    )
    for key in (
        "category",
        "evidence_source",
        "exception_class",
        "exception_module",
        "safe_code",
        "argument_count",
        "allocator_class",
        "device_class",
        "requested_allocation_bytes",
        "terminal_reason",
    ):
        validate_field(failure[key], f"failure_{key}")
    category_value = failure["category"].get("value")
    if failure["category"]["status"] == "observed" and category_value not in _ALLOWED_FINAL_FAILURE_CATEGORIES:
        raise ValueError("diagnostic_failure_category_invalid")
    validate_message_evidence(failure["message_evidence"], "failure_message")
    validate_cause_chain(failure["cause_chain"], "failure_causes")
    validate_system_attributes(failure["system_attributes"], "failure_system")
    if not isinstance(failure["argument_types"], list) or len(failure["argument_types"]) > 4:
        raise ValueError("diagnostic_failure_argument_types_invalid")
    native_exit = exact_keys(
        failure["native_exit_code"], {"signed", "hex32"}, "native_exit_code"
    )
    validate_field(native_exit["signed"], "native_exit_signed")
    validate_field(native_exit["hex32"], "native_exit_hex32")

    limits = exact_keys(
        top["limits"],
        {
            "configured_job_memory_limit_bytes",
            "applied_job_memory_limit_bytes",
            "job_observation_status",
            "job_query_reason",
            "job_memory_limit_message",
            "job_memory_limit_reason",
            "completion_messages",
        },
        "limits",
    )
    for key in (
        "configured_job_memory_limit_bytes",
        "applied_job_memory_limit_bytes",
        "job_observation_status",
        "job_query_reason",
        "job_memory_limit_message",
        "job_memory_limit_reason",
    ):
        validate_field(limits[key], f"limits_{key}")
    if not isinstance(limits["completion_messages"], list) or len(
        limits["completion_messages"]
    ) > 16:
        raise ValueError("diagnostic_completion_messages_invalid")
    for index, message in enumerate(limits["completion_messages"]):
        message = exact_keys(message, {"code", "pid"}, f"completion_message_{index}")
        if (
            type(message["code"]) is not int
            or message["code"] < 0
            or type(message["pid"]) is not int
            or message["pid"] < 0
        ):
            raise ValueError("diagnostic_completion_message_invalid")

    measurements = exact_keys(
        top["measurements"],
        {"peak_process_memory_bytes", "peak_job_memory_bytes"},
        "measurements",
    )
    for key in measurements:
        validate_field(measurements[key], f"measurements_{key}")

    auxiliary = top["auxiliary_failures"]
    if not isinstance(auxiliary, list) or len(auxiliary) > 4:
        raise ValueError("diagnostic_auxiliary_failures_invalid")
    for index, record in enumerate(auxiliary):
        record = exact_keys(record, {"stage", "descriptor"}, f"auxiliary_{index}")
        if record["stage"] is not None and record["stage"] not in STAGES:
            raise ValueError("diagnostic_auxiliary_stage_invalid")
        descriptor = exact_keys(
            record["descriptor"],
            {"exception_class", "exception_module", "message_evidence"},
            f"auxiliary_descriptor_{index}",
        )
        if _safe_identifier(descriptor["exception_class"]) is None or _safe_identifier(
            descriptor["exception_module"]
        ) is None:
            raise ValueError("diagnostic_auxiliary_identity_invalid")
        validate_message_evidence(
            descriptor["message_evidence"], f"auxiliary_message_{index}"
        )

    supervisors = top["supervisor_failures"]
    if not isinstance(supervisors, list) or len(supervisors) > 8:
        raise ValueError("diagnostic_supervisor_failures_invalid")
    for index, record in enumerate(supervisors):
        if not isinstance(record, dict) or record.get("source_phase") not in _ALLOWED_SUPERVISOR_PHASES:
            raise ValueError("diagnostic_supervisor_phase_invalid")
        descriptor = dict(record)
        descriptor.pop("source_phase", None)
        validate_failure_descriptor(descriptor, f"supervisor_{index}")

    forwarding = exact_keys(
        top["evidence_forwarding"],
        {"summary_code", "consumer_action_codes", "safe_evidence_forwarded", "unrestricted_content_retained", "withheld_content_classes", "withholding_policy"},
        "evidence_forwarding",
    )
    if (
        not isinstance(forwarding["summary_code"], str)
        or not forwarding["summary_code"]
        or not isinstance(forwarding["consumer_action_codes"], list)
        or not 1 <= len(forwarding["consumer_action_codes"]) <= 16
        or any(
            not isinstance(code, str) or not code or len(code) > 160
            for code in forwarding["consumer_action_codes"]
        )
        or forwarding["safe_evidence_forwarded"] is not True
        or forwarding["unrestricted_content_retained"] is not False
        or not isinstance(forwarding["withheld_content_classes"], list)
        or len(forwarding["withheld_content_classes"]) > 16
        or forwarding["withholding_policy"]
        != "retain_bounded_identity_numeric_and_fingerprint_evidence_only"
    ):
        raise ValueError("diagnostic_evidence_forwarding_invalid")

    cleanup = exact_keys(
        top["cleanup"], {"status", "auxiliary_failure_count"}, "cleanup"
    )
    validate_field(cleanup["status"], "cleanup_status")
    if type(cleanup["auxiliary_failure_count"]) is not int or cleanup[
        "auxiliary_failure_count"
    ] < 0:
        raise ValueError("diagnostic_cleanup_count_invalid")

    def inspect(item: Any, path: tuple[str, ...] = ()) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str) or not key or len(key) > 96:
                    raise ValueError("diagnostic_key_invalid")
                if key.casefold() in _FORBIDDEN_KEYS:
                    raise ValueError("diagnostic_sensitive_key_forbidden")
                inspect(child, path + (key,))
        elif isinstance(item, list):
            if len(item) > 64:
                raise ValueError("diagnostic_list_too_large")
            for child in item:
                inspect(child, path)
        elif isinstance(item, str):
            if len(item) > 512 or "\n" in item or "\r" in item:
                raise ValueError("diagnostic_string_invalid")
        elif item is not None and not isinstance(item, (int, float, bool)):
            raise ValueError("diagnostic_value_invalid")

    inspect(value)
    raw = json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    if len(raw) > MAX_DIAGNOSTIC_BYTES:
        raise ValueError("diagnostic_size_limit")
    return raw


def diagnostic_sha256(value: dict[str, Any]) -> str:
    return hashlib.sha256(validate_final_diagnostic(value)).hexdigest()


def load_runtime_generation_identity(package_root: Path) -> dict[str, Any]:
    package_root = Path(package_root)
    generation_id = package_root.name
    manifest_path = package_root / "C4_PACKAGE_MANIFEST.json"
    try:
        manifest_raw = manifest_path.read_bytes()
        manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
    except OSError:
        manifest_sha = None
    selector_path = Path(r"C:\AI\runtime-v2.active.json")
    try:
        selector = json.loads(selector_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        selector = {}
    if selector.get("generation_id") != generation_id:
        selector = {}
    return {
        "generation_id": generation_id if _SAFE_ID.fullmatch(generation_id) else None,
        "manifest_sha256": manifest_sha if isinstance(manifest_sha, str) and _SHA256.fullmatch(manifest_sha) else None,
        "package_tree_sha256": (
            selector.get("package_tree_sha256")
            if isinstance(selector.get("package_tree_sha256"), str)
            and _SHA256.fullmatch(selector["package_tree_sha256"])
            else None
        ),
    }

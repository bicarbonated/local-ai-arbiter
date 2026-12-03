"""Installation configuration, local credentials, and bounded model registration."""
from __future__ import annotations

import copy
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .fs_identity import FileIdentityError, stream_file_evidence
from .paths import AppPaths
from .resources import (
    EXPECTED_POLICY,
    ResourceSnapshot,
    declared_component_bytes,
    probe_resource_snapshot,
    validate_model_resource_profile,
)

CONFIG_SCHEMA = "local-ai-arbiter-config-v1"
SECRETS_SCHEMA = "local-ai-arbiter-secrets-v1"
CREDENTIAL_SCHEMA = "local-ai-arbiter-client-credential-v1"
ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z")
OPERATION = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
HEX_TOKEN = re.compile(r"[0-9a-f]{64}\Z")
TRANSACTION_SCHEMA = "local-ai-arbiter-configuration-transaction-v1"


class ConfigurationError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _resolve_existing_non_reparse(path: Path, code: str) -> Path:
    candidate = Path(os.path.abspath(path.expanduser()))
    current = Path(candidate.anchor) if candidate.anchor else Path()
    parts = candidate.parts[1:] if candidate.anchor else candidate.parts
    for part in parts:
        current /= part
        try:
            info = os.lstat(current)
        except OSError:
            raise ConfigurationError(code) from None
        attributes = int(getattr(info, "st_file_attributes", 0))
        if stat.S_ISLNK(info.st_mode) or attributes & _REPARSE_POINT:
            raise ConfigurationError(code)
    try:
        return candidate.resolve(strict=True)
    except OSError:
        raise ConfigurationError(code) from None


def file_record(path: Path, *, role: str | None = None) -> dict[str, Any]:
    resolved = _resolve_existing_non_reparse(path, "artifact_path_invalid")
    if not resolved.is_file():
        raise ConfigurationError("artifact_path_invalid")
    try:
        evidence = stream_file_evidence(resolved)
    except FileIdentityError as exc:
        raise ConfigurationError(exc.code) from None
    record: dict[str, Any] = {
        "path": str(resolved),
        "bytes": evidence["bytes"],
        "sha256": evidence["sha256"],
    }
    if role is not None:
        if not OPERATION.fullmatch(role):
            raise ConfigurationError("artifact_role_invalid")
        record["role"] = role
    return record


def _atomic_write(path: Path, value: object, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = canonical_json(value)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if private:
            harden_private_file(temp_path)
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def _replace_transaction_file(source: Path, target: Path) -> None:
    os.replace(source, target)


def _transaction_journal(paths: AppPaths) -> Path:
    return paths.state / "configuration-transaction.json"


def _transaction_root(paths: AppPaths) -> Path:
    return paths.state / "configuration-transactions"


def _path_within(root: Path, value: Path) -> bool:
    try:
        return os.path.commonpath((str(root.resolve()), str(value.resolve()))) == str(root.resolve())
    except (OSError, ValueError):
        return False


def _transaction_entries(paths: AppPaths, value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, dict) or value.get("schema") != TRANSACTION_SCHEMA:
        raise ConfigurationError("configuration_transaction_journal_invalid")
    transaction_id = value.get("transaction_id")
    entries = value.get("entries")
    if not isinstance(transaction_id, str) or re.fullmatch(r"[0-9a-f]{32}", transaction_id) is None or not isinstance(entries, list) or not entries:
        raise ConfigurationError("configuration_transaction_journal_invalid")
    transaction_directory = _transaction_root(paths) / transaction_id
    normalized: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"target", "stage", "backup", "existed", "private"}:
            raise ConfigurationError("configuration_transaction_journal_invalid")
        target = Path(entry["target"])
        stage = Path(entry["stage"])
        backup = Path(entry["backup"])
        if (
            not target.is_absolute()
            or not stage.is_absolute()
            or not backup.is_absolute()
            or not _path_within(paths.home, target)
            or not _path_within(transaction_directory, stage)
            or not _path_within(transaction_directory, backup)
            or type(entry["existed"]) is not bool
            or type(entry["private"]) is not bool
        ):
            raise ConfigurationError("configuration_transaction_journal_invalid")
        normalized.append({**entry, "target": target, "stage": stage, "backup": backup})
    return normalized


def _cleanup_transaction_files(paths: AppPaths, entries: list[dict[str, Any]], journal: Path) -> None:
    directories: set[Path] = set()
    journal.unlink(missing_ok=True)
    for entry in entries:
        entry["stage"].unlink(missing_ok=True)
        entry["backup"].unlink(missing_ok=True)
        directories.add(entry["stage"].parent)
    for directory in directories:
        shutil.rmtree(directory, ignore_errors=True)
    root = _transaction_root(paths)
    try:
        root.rmdir()
    except OSError:
        pass


def _restore_transaction_backup(
    backup: Path, target: Path, *, private: bool
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".rollback.tmp", dir=target.parent
    )
    temp_path = Path(temporary)
    try:
        with backup.open("rb") as source, os.fdopen(fd, "wb") as destination:
            shutil.copyfileobj(source, destination, length=1024 * 1024)
            destination.flush()
            os.fsync(destination.fileno())
        if private:
            harden_private_file(temp_path)
        _replace_transaction_file(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def _rollback_configuration_transaction(paths: AppPaths, value: dict[str, Any]) -> None:
    journal = _transaction_journal(paths)
    entries = _transaction_entries(paths, value)
    failures: list[str] = []
    for entry in reversed(entries):
        target = entry["target"]
        backup = entry["backup"]
        try:
            if entry["existed"]:
                if not backup.is_file():
                    raise OSError("transaction_backup_missing")
                _restore_transaction_backup(
                    backup, target, private=bool(entry["private"])
                )
            else:
                target.unlink(missing_ok=True)
        except (OSError, ConfigurationError) as exc:
            failures.append(type(exc).__name__)
    if failures:
        raise ConfigurationError("configuration_transaction_rollback_failed")
    _cleanup_transaction_files(paths, entries, journal)


def _recover_configuration_transaction(paths: AppPaths) -> None:
    journal = _transaction_journal(paths)
    if not journal.exists():
        root = _transaction_root(paths)
        if root.exists():
            shutil.rmtree(root, ignore_errors=True)
        return
    try:
        value = json.loads(journal.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise ConfigurationError("configuration_transaction_journal_invalid") from None
    entries = _transaction_entries(paths, value)
    if value.get("phase") == "committed":
        _cleanup_transaction_files(paths, entries, journal)
        return
    if value.get("phase") != "prepared":
        raise ConfigurationError("configuration_transaction_journal_invalid")
    _rollback_configuration_transaction(paths, value)


def _transactional_write(paths: AppPaths, writes: list[tuple[Path, object, bool]]) -> None:
    _recover_configuration_transaction(paths)
    if not writes:
        return
    targets = [Path(target).resolve() for target, _, _ in writes]
    if len(targets) != len(set(targets)) or any(not _path_within(paths.home, target) for target in targets):
        raise ConfigurationError("configuration_transaction_target_invalid")
    transaction_id = uuid.uuid4().hex
    directory = _transaction_root(paths) / transaction_id
    directory.mkdir(parents=True, exist_ok=False)
    harden_private_directory(_transaction_root(paths))
    harden_private_directory(directory)
    entries: list[dict[str, Any]] = []
    journal = _transaction_journal(paths)
    journal_value: dict[str, Any] | None = None
    try:
        for index, (target_value, value, private) in enumerate(writes):
            target = Path(target_value).resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            stage = directory / f"{index}.stage"
            backup = directory / f"{index}.backup"
            existed = target.is_file()
            _atomic_write(stage, value, private=private)
            if existed:
                with target.open("rb") as source, backup.open("wb") as destination:
                    shutil.copyfileobj(source, destination, length=1024 * 1024)
                    destination.flush()
                    os.fsync(destination.fileno())
                if private:
                    harden_private_file(backup)
            entries.append({"target": str(target), "stage": str(stage), "backup": str(backup), "existed": existed, "private": private})
        journal_value = {
            "schema": TRANSACTION_SCHEMA,
            "transaction_id": transaction_id,
            "phase": "prepared",
            "entries": entries,
        }
        _atomic_write(journal, journal_value, private=True)
        for entry in _transaction_entries(paths, journal_value):
            _replace_transaction_file(entry["stage"], entry["target"])
        journal_value["phase"] = "committed"
        _atomic_write(journal, journal_value, private=True)
        _cleanup_transaction_files(paths, _transaction_entries(paths, journal_value), journal)
    except Exception as exc:
        try:
            if journal_value is not None and journal.exists():
                _rollback_configuration_transaction(paths, journal_value)
            else:
                shutil.rmtree(directory, ignore_errors=True)
        except ConfigurationError:
            raise
        if isinstance(exc, ConfigurationError):
            raise
        raise ConfigurationError("configuration_transaction_failed") from None


def _system_executable(name: str) -> Path:
    if os.name != "nt":
        return Path(name)
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    function = api.GetSystemDirectoryW
    function.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    function.restype = ctypes.c_uint32
    buffer = ctypes.create_unicode_buffer(32768)
    length = int(function(buffer, len(buffer)))
    if length <= 0 or length >= len(buffer):
        raise ConfigurationError("system_directory_unavailable")
    candidate = Path(buffer.value) / name
    if not candidate.is_file():
        raise ConfigurationError("system_executable_unavailable")
    return candidate


def _current_user_sid() -> str:
    if os.name != "nt":
        raise ConfigurationError("windows_sid_unavailable")
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    token = wintypes.HANDLE()
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise ConfigurationError("windows_sid_unavailable")
    try:
        required = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(required))
        if required.value <= 0:
            raise ConfigurationError("windows_sid_unavailable")
        raw = ctypes.create_string_buffer(required.value)
        if not advapi32.GetTokenInformation(token, 1, raw, required, ctypes.byref(required)):
            raise ConfigurationError("windows_sid_unavailable")

        class SidAndAttributes(ctypes.Structure):
            _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]

        class TokenUser(ctypes.Structure):
            _fields_ = [("user", SidAndAttributes)]

        token_user = ctypes.cast(raw, ctypes.POINTER(TokenUser)).contents
        convert = advapi32.ConvertSidToStringSidW
        convert.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
        convert.restype = wintypes.BOOL
        sid_text = ctypes.c_wchar_p()
        if not convert(token_user.user.sid, ctypes.byref(sid_text)):
            raise ConfigurationError("windows_sid_unavailable")
        try:
            value = str(sid_text.value or "")
        finally:
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p
            kernel32.LocalFree(sid_text)
        if re.fullmatch(r"S-1-[0-9-]+", value) is None:
            raise ConfigurationError("windows_sid_unavailable")
        return value
    finally:
        kernel32.CloseHandle(token)


def _harden_private_path(path: Path, *, directory: bool) -> None:
    if os.name != "nt":
        path.chmod(0o700 if directory else 0o600)
        return
    sid = _current_user_sid()
    access = f"*{sid}:(OI)(CI)F" if directory else f"*{sid}:F"
    system_access = "*S-1-5-18:(OI)(CI)F" if directory else "*S-1-5-18:F"
    completed = subprocess.run(
        [str(_system_executable("icacls.exe")), str(path), "/inheritance:r", "/grant:r", access, "/grant:r", system_access],
        capture_output=True,
        text=True,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if completed.returncode != 0:
        raise ConfigurationError("private_acl_hardening_failed")


def harden_private_file(path: Path) -> None:
    _harden_private_path(path, directory=False)


def harden_private_directory(path: Path) -> None:
    _harden_private_path(path, directory=True)


def default_config() -> dict[str, Any]:
    return {
        "schema_version": CONFIG_SCHEMA,
        "api": {"host": "127.0.0.1", "public_port": 43113, "owner_port": 43110},
        "queue": {
            "max_pending": 32,
            "max_pending_per_client": 4,
            "max_wait_seconds": 1800,
            "approval_timeout_seconds": 120,
            "result_ttl_seconds": 600,
            "max_cached_results": 32,
        },
        "approval": {"mode": "manual"},
        "models": {},
        "clients": {},
    }


def default_secrets() -> dict[str, Any]:
    return {
        "schema_version": SECRETS_SCHEMA,
        "owner_token": secrets.token_hex(32),
        "client_credentials": {},
    }


def governance_for_snapshot(snapshot: ResourceSnapshot | None = None) -> dict[str, Any]:
    observed = snapshot or probe_resource_snapshot()
    total_vram = observed.total_vram_bytes if isinstance(observed.total_vram_bytes, int) and observed.total_vram_bytes > 0 else 1
    gpu_name = observed.gpu_name if isinstance(observed.gpu_name, str) and observed.gpu_name else "not-detected"
    return {
        "profile_version": "1.0.0",
        "baseline_evidence": {
            "path": "runtime-probe",
            "sha256": "0" * 64,
            "captured_at": utc_now(),
        },
        "host_capacity": {
            "logical_processors": max(1, int(observed.logical_processors or 1)),
            "total_ram_bytes": max(1, int(observed.total_ram_bytes or 1)),
            "total_vram_bytes": total_vram,
            "gpu_name": gpu_name,
        },
        "policy": EXPECTED_POLICY,
    }


def _bounded_int(value: Any, minimum: int, maximum: int, code: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ConfigurationError(code)
    return value


def _identity(value: Any, code: str) -> str:
    if not isinstance(value, str) or ID.fullmatch(value) is None:
        raise ConfigurationError(code)
    return value


def _file_identity(
    record: Any,
    *,
    role_required: bool = False,
    verify_content: bool = False,
) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ConfigurationError("artifact_record_invalid")
    expected = {"path", "bytes", "sha256", "role"} if role_required else {"path", "bytes", "sha256"}
    if set(record) != expected:
        raise ConfigurationError("artifact_record_invalid")
    path = Path(record["path"])
    if not path.is_absolute():
        raise ConfigurationError("artifact_path_invalid")
    path = _resolve_existing_non_reparse(path, "artifact_path_invalid")
    if not path.is_file():
        raise ConfigurationError("artifact_path_invalid")
    if type(record["bytes"]) is not int or record["bytes"] < 1 or SHA256.fullmatch(str(record["sha256"])) is None:
        raise ConfigurationError("artifact_identity_invalid")
    try:
        observed_size = path.stat().st_size
    except OSError:
        raise ConfigurationError("artifact_path_invalid") from None
    if observed_size != record["bytes"]:
        raise ConfigurationError("artifact_identity_changed")
    if verify_content:
        verify_artifact_record(record, role_required=role_required)
    if role_required and (not isinstance(record["role"], str) or OPERATION.fullmatch(record["role"]) is None):
        raise ConfigurationError("artifact_role_invalid")
    return record


def verify_artifact_record(
    record: Any, *, role_required: bool = False
) -> dict[str, Any]:
    _file_identity(record, role_required=role_required, verify_content=False)
    resolved = _resolve_existing_non_reparse(
        Path(record["path"]), "artifact_path_invalid"
    )
    try:
        evidence = stream_file_evidence(resolved)
    except FileIdentityError as exc:
        raise ConfigurationError(exc.code) from None
    if (
        evidence["bytes"] != record["bytes"]
        or evidence["sha256"] != record["sha256"]
    ):
        raise ConfigurationError("artifact_identity_changed")
    result = copy.deepcopy(record)
    result["_verified_stat"] = copy.deepcopy(evidence["identity"])
    return result


def preflight_model(model: Any) -> dict[str, Any]:
    if not isinstance(model, dict):
        raise ConfigurationError("model_record_invalid")
    snapshot = copy.deepcopy(model)
    cache: dict[tuple[str, int, str], dict[str, Any]] = {}

    def enrich(record: Any, *, role_required: bool = False) -> dict[str, Any]:
        _file_identity(record, role_required=role_required, verify_content=False)
        key = (
            str(Path(record["path"])).casefold(),
            int(record["bytes"]),
            str(record["sha256"]),
        )
        identity = cache.get(key)
        if identity is None:
            verified = verify_artifact_record(
                record, role_required=role_required
            )
            identity = copy.deepcopy(verified["_verified_stat"])
            cache[key] = identity
        result = copy.deepcopy(record)
        result["_verified_stat"] = copy.deepcopy(identity)
        return result

    snapshot["worker_script"] = enrich(snapshot.get("worker_script"))
    artifacts = snapshot.get("artifacts")
    if not isinstance(artifacts, list):
        raise ConfigurationError("model_artifacts_invalid")
    snapshot["artifacts"] = [
        enrich(record, role_required=True) for record in artifacts
    ]
    markers = snapshot.get("runtime_package_markers")
    if not isinstance(markers, list):
        raise ConfigurationError("runtime_markers_invalid")
    snapshot["runtime_package_markers"] = [
        enrich(record) for record in markers
    ]
    return snapshot


def validate_config(
    value: Any,
    *,
    snapshot: ResourceSnapshot | None = None,
    verify_artifacts: bool = False,
) -> dict[str, Any]:
    if type(verify_artifacts) is not bool:
        raise ConfigurationError("artifact_verification_mode_invalid")
    if not isinstance(value, dict) or set(value) != {"schema_version", "api", "queue", "approval", "models", "clients"}:
        raise ConfigurationError("config_shape_invalid")
    if value["schema_version"] != CONFIG_SCHEMA:
        raise ConfigurationError("config_schema_invalid")
    api = value["api"]
    if not isinstance(api, dict) or set(api) != {"host", "public_port", "owner_port"} or api["host"] != "127.0.0.1":
        raise ConfigurationError("api_config_invalid")
    for field in ("public_port", "owner_port"):
        _bounded_int(api[field], 1024, 65535, "api_port_invalid")
    if api["public_port"] == api["owner_port"]:
        raise ConfigurationError("api_ports_must_differ")
    queue = value["queue"]
    expected_queue = {"max_pending", "max_pending_per_client", "max_wait_seconds", "approval_timeout_seconds", "result_ttl_seconds", "max_cached_results"}
    if not isinstance(queue, dict) or set(queue) != expected_queue:
        raise ConfigurationError("queue_config_invalid")
    maximum = _bounded_int(queue["max_pending"], 1, 1024, "queue_limit_invalid")
    per_client = _bounded_int(queue["max_pending_per_client"], 1, maximum, "queue_limit_invalid")
    if per_client > maximum:
        raise ConfigurationError("queue_limit_invalid")
    _bounded_int(queue["max_wait_seconds"], 1, 86400, "queue_timeout_invalid")
    _bounded_int(queue["approval_timeout_seconds"], 1, 600, "approval_timeout_invalid")
    _bounded_int(queue["result_ttl_seconds"], 1, 86400, "result_ttl_invalid")
    _bounded_int(queue["max_cached_results"], 1, 1024, "result_cache_limit_invalid")
    approval = value["approval"]
    if not isinstance(approval, dict) or set(approval) != {"mode"} or approval["mode"] not in {"manual", "automatic"}:
        raise ConfigurationError("approval_config_invalid")
    models = value["models"]
    clients = value["clients"]
    if not isinstance(models, dict) or len(models) > 256 or not isinstance(clients, dict) or len(clients) > 256:
        raise ConfigurationError("catalog_invalid")
    governance = governance_for_snapshot(snapshot)
    for model_id, model in models.items():
        _identity(model_id, "model_id_invalid")
        if not isinstance(model, dict) or model.get("model_id") != model_id:
            raise ConfigurationError("model_record_invalid")
        required = {"model_id", "display_name", "adapter", "device", "python", "operations", "threads", "timeout_seconds", "worker_script", "artifacts", "runtime_package_markers", "resource_profile"}
        allowed = required | {"runtime_site_packages"}
        if not required.issubset(model) or not set(model).issubset(allowed):
            raise ConfigurationError("model_record_invalid")
        if not isinstance(model["display_name"], str) or not model["display_name"].strip() or len(model["display_name"]) > 128:
            raise ConfigurationError("model_display_name_invalid")
        if model["adapter"] != "registered_python" or model["device"] not in {"cpu", "cuda"}:
            raise ConfigurationError("model_runtime_invalid")
        python = Path(model["python"])
        if not python.is_absolute() or not python.is_file():
            raise ConfigurationError("model_python_invalid")
        operations = model["operations"]
        if not isinstance(operations, list) or not 1 <= len(operations) <= 16 or len(set(operations)) != len(operations) or any(not isinstance(x, str) or OPERATION.fullmatch(x) is None for x in operations):
            raise ConfigurationError("model_operations_invalid")
        _file_identity(model["worker_script"])
        artifacts = model["artifacts"]
        if not isinstance(artifacts, list) or not artifacts or len(artifacts) > 32:
            raise ConfigurationError("model_artifacts_invalid")
        roles: set[str] = set()
        for artifact in artifacts:
            _file_identity(artifact, role_required=True)
            if artifact["role"] in roles:
                raise ConfigurationError("model_artifact_role_duplicate")
            roles.add(artifact["role"])
        markers = model["runtime_package_markers"]
        if not isinstance(markers, list) or len(markers) > 64:
            raise ConfigurationError("runtime_markers_invalid")
        for marker in markers:
            _file_identity(marker)
        packages = model.get("runtime_site_packages")
        if packages is not None and (not isinstance(packages, str) or not Path(packages).is_absolute() or not Path(packages).is_dir()):
            raise ConfigurationError("runtime_site_packages_invalid")
        try:
            validate_model_resource_profile(model, governance)
        except Exception as exc:
            raise ConfigurationError(str(exc)) from None
    for client_id, client in clients.items():
        _identity(client_id, "client_id_invalid")
        if not isinstance(client, dict) or set(client) != {"display_name", "credential_ref", "allowed_models", "allowed_operations", "active"}:
            raise ConfigurationError("client_record_invalid")
        if not isinstance(client["display_name"], str) or not client["display_name"].strip() or len(client["display_name"]) > 128:
            raise ConfigurationError("client_display_name_invalid")
        if not isinstance(client["credential_ref"], str) or not client["credential_ref"].startswith("local-ai-arbiter-client-v1:"):
            raise ConfigurationError("client_credential_ref_invalid")
        if type(client["active"]) is not bool:
            raise ConfigurationError("client_active_invalid")
        allowed_models = client["allowed_models"]
        allowed_operations = client["allowed_operations"]
        if not isinstance(allowed_models, list) or not allowed_models or len(set(allowed_models)) != len(allowed_models) or any(x not in models for x in allowed_models):
            raise ConfigurationError("client_model_scope_invalid")
        available_operations = {op for model_id in allowed_models for op in models[model_id]["operations"]}
        if not isinstance(allowed_operations, list) or not allowed_operations or len(set(allowed_operations)) != len(allowed_operations) or any(op not in available_operations for op in allowed_operations):
            raise ConfigurationError("client_operation_scope_invalid")
    if verify_artifacts:
        for model in models.values():
            preflight_model(model)
    return value


def validate_secrets(value: Any, config: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"schema_version", "owner_token", "client_credentials"} or value.get("schema_version") != SECRETS_SCHEMA:
        raise ConfigurationError("secrets_shape_invalid")
    owner = value["owner_token"]
    records = value["client_credentials"]
    if not isinstance(owner, str) or HEX_TOKEN.fullmatch(owner) is None or not isinstance(records, dict):
        raise ConfigurationError("secrets_invalid")
    active_refs = {record["credential_ref"]: client_id for client_id, record in config["clients"].items() if record["active"]}
    if set(records) != set(active_refs):
        raise ConfigurationError("credential_set_mismatch")
    tokens = []
    for reference, record in records.items():
        if not isinstance(record, dict) or set(record) != {"client_id", "token"} or record["client_id"] != active_refs[reference] or not isinstance(record["token"], str) or HEX_TOKEN.fullmatch(record["token"]) is None:
            raise ConfigurationError("credential_record_invalid")
        tokens.append(record["token"])
    if len(tokens) != len(set(tokens)) or owner in tokens:
        raise ConfigurationError("credential_collision")
    return value


def _read_installation_files(paths: AppPaths) -> tuple[dict[str, Any], dict[str, Any]]:
    _recover_configuration_transaction(paths)
    try:
        config = json.loads(paths.config.read_text(encoding="utf-8-sig"))
        secrets_value = json.loads(paths.secrets.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise ConfigurationError("installation_not_initialized") from None
    if not isinstance(config, dict) or not isinstance(secrets_value, dict):
        raise ConfigurationError("installation_not_initialized")
    return config, secrets_value


def load_owner_control_context(paths: AppPaths) -> dict[str, Any]:
    config, secrets_value = _read_installation_files(paths)
    if config.get("schema_version") != CONFIG_SCHEMA:
        raise ConfigurationError("config_schema_invalid")
    api = config.get("api")
    if (
        not isinstance(api, dict)
        or set(api) != {"host", "public_port", "owner_port"}
        or api.get("host") != "127.0.0.1"
    ):
        raise ConfigurationError("api_config_invalid")
    owner_port = _bounded_int(api.get("owner_port"), 1024, 65535, "api_port_invalid")
    public_port = _bounded_int(api.get("public_port"), 1024, 65535, "api_port_invalid")
    if owner_port == public_port:
        raise ConfigurationError("api_ports_must_differ")
    if secrets_value.get("schema_version") != SECRETS_SCHEMA:
        raise ConfigurationError("secrets_shape_invalid")
    owner_token = secrets_value.get("owner_token")
    if not isinstance(owner_token, str) or HEX_TOKEN.fullmatch(owner_token) is None:
        raise ConfigurationError("secrets_invalid")
    return {
        "host": "127.0.0.1",
        "owner_port": owner_port,
        "owner_token": owner_token,
    }


def load_installation(
    paths: AppPaths, *, verify_artifacts: bool = False
) -> tuple[dict[str, Any], dict[str, Any]]:
    config, secrets_value = _read_installation_files(paths)
    validate_config(config, verify_artifacts=verify_artifacts)
    validate_secrets(secrets_value, config)
    return config, secrets_value


def initialize(paths: AppPaths) -> dict[str, Any]:
    if paths.home.exists() and any(paths.home.iterdir()):
        raise ConfigurationError("installation_already_exists")
    paths.ensure_directories()
    for directory in (paths.home, paths.config.parent, paths.state, paths.credentials):
        harden_private_directory(directory)
    config = default_config()
    secrets_value = default_secrets()
    _atomic_write(paths.config, config)
    _atomic_write(paths.secrets, secrets_value, private=True)
    installation = {
        "schema_version": "local-ai-arbiter-installation-v1",
        "created_at_utc": utc_now(),
        "config": str(paths.config),
        "state": str(paths.state),
        "credentials": str(paths.credentials),
        "catalog_empty": True,
    }
    _atomic_write(paths.home / "installation.json", installation)
    return installation


def _resolve_declaration_path(base: Path, value: Any, code: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ConfigurationError(code)
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = base / candidate
    return _resolve_existing_non_reparse(candidate, code)


def add_model(paths: AppPaths, declaration_path: Path) -> dict[str, Any]:
    config, secrets_value = load_installation(paths)
    declaration_path = _resolve_existing_non_reparse(declaration_path, "model_declaration_invalid")
    declaration = json.loads(declaration_path.read_text(encoding="utf-8-sig"))
    if not isinstance(declaration, dict):
        raise ConfigurationError("model_declaration_invalid")
    model_id = _identity(declaration.get("model_id"), "model_id_invalid")
    if model_id in config["models"]:
        raise ConfigurationError("model_already_exists")
    operations = declaration.get("operations")
    if not isinstance(operations, list) or not operations:
        raise ConfigurationError("model_operations_invalid")
    worker_path = _resolve_declaration_path(declaration_path.parent, declaration.get("worker_script"), "worker_script_invalid")
    worker = file_record(worker_path)
    artifacts: list[dict[str, Any]] = []
    source_artifacts = declaration.get("artifacts", [{"path": str(worker_path), "role": "worker"}])
    if not isinstance(source_artifacts, list):
        raise ConfigurationError("model_artifacts_invalid")
    for item in source_artifacts:
        if not isinstance(item, dict):
            raise ConfigurationError("model_artifacts_invalid")
        artifacts.append(file_record(_resolve_declaration_path(declaration_path.parent, item.get("path"), "artifact_path_invalid"), role=item.get("role")))
    markers: list[dict[str, Any]] = []
    for value in declaration.get("runtime_package_markers", []):
        markers.append(file_record(_resolve_declaration_path(declaration_path.parent, value, "runtime_marker_invalid")))
    device = declaration.get("device", "cpu")
    python_value = declaration.get("python", sys.executable)
    python_path = _resolve_declaration_path(declaration_path.parent, python_value, "model_python_invalid")
    profile = dict(declaration.get("resource_profile") or {})
    profile.setdefault("profile_version", "1.0.0")
    profile.setdefault("profile_revision", "1.0.0")
    profile.setdefault("execution_unit", f"{model_id}:{'+'.join(str(item) for item in operations)}")
    profile.setdefault("basis", "operator_declared_capacity_envelope")
    profile.setdefault("measurement_status", "unmeasured")
    profile.setdefault("cpu_threads", 1)
    profile.setdefault("max_cpu_threads", 1)
    profile.setdefault("startup_deadline_seconds", 30)
    profile.setdefault("execution_timeout_seconds", 300)
    profile.setdefault("ram_budget_bytes", 1024 * 1024 * 1024)
    profile.setdefault("job_memory_limit_bytes", profile["ram_budget_bytes"])
    profile.setdefault("minimum_free_ram_bytes", 2 * 1024 * 1024 * 1024)
    profile.setdefault("minimum_free_ram_enforcement", "queue_until_minimum_free_ram")
    profile.setdefault("gpu_required", device == "cuda")
    profile.setdefault("vram_budget_bytes", 1024 * 1024 * 1024 if device == "cuda" else 0)
    profile.setdefault("minimum_free_vram_bytes", profile["vram_budget_bytes"] if device == "cuda" else 0)
    profile.setdefault("ram_enforcement", "windows_job_object_hard_limit")
    profile.setdefault("vram_enforcement", "queue_until_minimum_free_vram" if device == "cuda" else "preflight_total_capacity_gate_only")
    profile.setdefault("live_peak_measurement_required", True)
    profile.setdefault("production_activation_allowed", False)
    model = {
        "model_id": model_id,
        "display_name": declaration.get("display_name", model_id),
        "adapter": "registered_python",
        "device": device,
        "python": str(python_path),
        "operations": operations,
        "threads": profile["cpu_threads"],
        "timeout_seconds": profile["execution_timeout_seconds"],
        "worker_script": worker,
        "artifacts": artifacts,
        "runtime_package_markers": markers,
        "resource_profile": profile,
    }
    packages = declaration.get("runtime_site_packages")
    if packages is not None:
        model["runtime_site_packages"] = str(_resolve_declaration_path(declaration_path.parent, packages, "runtime_site_packages_invalid"))
    profile["declared_component_bytes"] = declared_component_bytes(model)
    config["models"][model_id] = model
    validate_config(config)
    validate_secrets(secrets_value, config)
    _atomic_write(paths.config, config)
    return model


def add_client(paths: AppPaths, *, client_id: str, display_name: str, model_id: str, operation: str) -> dict[str, Any]:
    config, secrets_value = load_installation(paths)
    client_id = _identity(client_id, "client_id_invalid")
    if client_id in config["clients"]:
        raise ConfigurationError("client_already_exists")
    if model_id not in config["models"] or operation not in config["models"][model_id]["operations"]:
        raise ConfigurationError("client_binding_invalid")
    reference = "local-ai-arbiter-client-v1:" + str(uuid.uuid4())
    token = secrets.token_hex(32)
    config["clients"][client_id] = {
        "display_name": display_name,
        "credential_ref": reference,
        "allowed_models": [model_id],
        "allowed_operations": [operation],
        "active": True,
    }
    secrets_value["client_credentials"][reference] = {"client_id": client_id, "token": token}
    validate_config(config)
    validate_secrets(secrets_value, config)
    credential = {
        "schema_version": CREDENTIAL_SCHEMA,
        "credential_ref": reference,
        "client_id": client_id,
        "token": token,
        "endpoint": f"http://127.0.0.1:{config['api']['public_port']}",
    }
    credential_path = paths.credentials / f"{client_id}.json"
    _transactional_write(
        paths,
        [
            (paths.config, config, False),
            (paths.secrets, secrets_value, True),
            (credential_path, credential, True),
        ],
    )
    return {"client_id": client_id, "credential_ref": reference, "credential_file": str(credential_path)}


def disable_client(paths: AppPaths, client_id: str) -> dict[str, Any]:
    config, secrets_value = load_installation(paths)
    client = config["clients"].get(client_id)
    if not isinstance(client, dict):
        raise ConfigurationError("client_not_found")
    reference = client["credential_ref"]
    client["active"] = False
    secrets_value["client_credentials"].pop(reference, None)
    validate_config(config)
    validate_secrets(secrets_value, config)
    _transactional_write(
        paths,
        [
            (paths.config, config, False),
            (paths.secrets, secrets_value, True),
        ],
    )
    return {"client_id": client_id, "active": False}


def read_credential_file(path: Path) -> dict[str, str]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise ConfigurationError("credential_file_unavailable") from None
    if not isinstance(value, dict) or value.get("schema_version") != CREDENTIAL_SCHEMA:
        raise ConfigurationError("credential_file_invalid")
    if not isinstance(value.get("client_id"), str) or not isinstance(value.get("token"), str) or not isinstance(value.get("credential_ref"), str):
        raise ConfigurationError("credential_file_invalid")
    result = {"client_id": value["client_id"], "token": value["token"]}
    if isinstance(value.get("endpoint"), str):
        result["endpoint"] = value["endpoint"]
    return result

"""Contained adapter for operator-registered Python workers."""

from __future__ import annotations

import ctypes
import hashlib
import os
import stat
import types
from pathlib import Path
from typing import Any

_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _resolve_existing_non_reparse(path: Path) -> Path:
    candidate = Path(os.path.abspath(path.expanduser()))
    current = Path(candidate.anchor) if candidate.anchor else Path()
    parts = candidate.parts[1:] if candidate.anchor else candidate.parts
    for part in parts:
        current /= part
        try:
            info = os.lstat(current)
        except OSError:
            raise ValueError("artifact_path_invalid") from None
        attributes = int(getattr(info, "st_file_attributes", 0))
        if stat.S_ISLNK(info.st_mode) or attributes & _REPARSE_POINT:
            raise ValueError("artifact_reparse_forbidden")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        raise ValueError("artifact_path_invalid") from None
    if not resolved.is_file():
        raise ValueError("artifact_path_invalid")
    return resolved


def _windows_native_file_identity(stream) -> dict[str, Any] | None:
    if os.name != "nt":
        return None
    import msvcrt
    from ctypes import wintypes

    class FILE_BASIC_INFO(ctypes.Structure):
        _fields_ = [
            ("CreationTime", ctypes.c_longlong),
            ("LastAccessTime", ctypes.c_longlong),
            ("LastWriteTime", ctypes.c_longlong),
            ("ChangeTime", ctypes.c_longlong),
            ("FileAttributes", wintypes.DWORD),
        ]

    class FILE_ID_128(ctypes.Structure):
        _fields_ = [("Identifier", ctypes.c_ubyte * 16)]

    class FILE_ID_INFO(ctypes.Structure):
        _fields_ = [
            ("VolumeSerialNumber", ctypes.c_ulonglong),
            ("FileId", FILE_ID_128),
        ]

    function = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
    function.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    function.restype = wintypes.BOOL
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
    basic = FILE_BASIC_INFO()
    file_id = FILE_ID_INFO()
    if not function(handle, 0, ctypes.byref(basic), ctypes.sizeof(basic)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not function(handle, 18, ctypes.byref(file_id), ctypes.sizeof(file_id)):
        raise ctypes.WinError(ctypes.get_last_error())
    identifier = bytes(file_id.FileId.Identifier)
    change_time = int(basic.ChangeTime)
    last_write_time = int(basic.LastWriteTime)
    epoch_delta_100ns = 116444736000000000
    return {
        "identity_schema": "windows_file_id_info_v1",
        "size": int(os.fstat(stream.fileno()).st_size),
        "mtime_ns": (last_write_time - epoch_delta_100ns) * 100,
        "ctime_ns": (change_time - epoch_delta_100ns) * 100,
        "ino": int.from_bytes(identifier, "little", signed=False),
        "dev": int(file_id.VolumeSerialNumber),
        "change_time_100ns": change_time,
        "volume_serial_hex": f"{int(file_id.VolumeSerialNumber):016x}",
        "file_id_128_hex": identifier.hex(),
    }


def file_identity_from_stream(stream) -> dict[str, Any]:
    native = _windows_native_file_identity(stream)
    if native is not None:
        return native
    observed = os.fstat(stream.fileno())
    return {
        "identity_schema": "posix_stat_v1",
        "size": int(observed.st_size),
        "mtime_ns": int(observed.st_mtime_ns),
        "ctime_ns": int(observed.st_ctime_ns),
        "ino": int(getattr(observed, "st_ino", 0)),
        "dev": int(getattr(observed, "st_dev", 0)),
        "change_time_100ns": None,
        "volume_serial_hex": None,
        "file_id_128_hex": None,
    }


def verify_file(record: dict[str, Any]) -> Path:
    if not isinstance(record, dict):
        raise TypeError("artifact_record_invalid")
    path_value = record.get("path")
    if not isinstance(path_value, str):
        raise ValueError("artifact_path_invalid")
    path = _resolve_existing_non_reparse(Path(path_value))
    expected_bytes = record.get("bytes")
    expected_sha256 = record.get("sha256")
    if type(expected_bytes) is not int or expected_bytes < 1:
        raise ValueError("artifact_size_invalid")
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
        raise ValueError("artifact_hash_invalid")
    with path.open("rb") as stream:
        before = file_identity_from_stream(stream)
        if before["size"] != expected_bytes:
            raise ValueError("artifact_size_mismatch")
        verified = record.get("_verified_stat")
        if isinstance(verified, dict):
            if before != verified:
                raise ValueError("artifact_changed_after_preflight")
            return path
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        after = file_identity_from_stream(stream)
    if after != before:
        raise ValueError("artifact_changed_during_verification")
    if digest.hexdigest() != expected_sha256:
        raise ValueError("artifact_hash_mismatch")
    return path


def _verified_python_source(record: dict[str, Any]) -> tuple[Path, bytes]:
    if not isinstance(record, dict):
        raise TypeError("worker_script_required")
    path_value = record.get("path")
    expected_bytes = record.get("bytes")
    expected_sha256 = record.get("sha256")
    if not isinstance(path_value, str):
        raise ValueError("artifact_path_invalid")
    if type(expected_bytes) is not int or expected_bytes < 1:
        raise ValueError("artifact_size_invalid")
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
        raise ValueError("artifact_hash_invalid")
    path = _resolve_existing_non_reparse(Path(path_value))
    with path.open("rb") as stream:
        before = file_identity_from_stream(stream)
        verified = record.get("_verified_stat")
        if isinstance(verified, dict) and before != verified:
            raise ValueError("artifact_changed_after_preflight")
        raw = stream.read(expected_bytes + 1)
        after = file_identity_from_stream(stream)
    if after != before:
        raise ValueError("artifact_changed_during_verification")
    if len(raw) != expected_bytes:
        raise ValueError("artifact_size_mismatch")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("artifact_hash_mismatch")
    return path, raw


def _module_from_verified_source(name: str, path: Path, raw: bytes):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    code = compile(raw, str(path), "exec", dont_inherit=True)
    exec(code, module.__dict__)
    return module


def _registered_worker_binding_required(model: dict[str, Any]) -> bool:
    policy = model.get("worker_dispatch_binding")
    if policy is None:
        return False
    if policy != {
        "schema_version": "cai-worker-dispatch-binding-policy-v1",
        "required": True,
    }:
        raise ValueError("worker_dispatch_policy_invalid")
    return True


def _registered_python(
    model: dict[str, Any],
    operation: str,
    payload: dict[str, Any],
    worker_context: dict[str, Any] | None = None,
    worker_start_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    binding_required = _registered_worker_binding_required(model)
    if binding_required:
        if (
            not isinstance(worker_context, dict)
            or worker_context.get("schema_version") != "cai-worker-dispatch-v1"
            or worker_context.get("approval_consumed") is not True
            or not isinstance(worker_start_binding, dict)
            or worker_start_binding.get("schema_version") != "cai-worker-start-binding-v1"
        ):
            raise ValueError("registered_worker_start_binding_required")
    elif worker_context is not None or worker_start_binding is not None:
        raise ValueError("registered_worker_start_binding_not_allowed")
    if operation not in model.get("operations", []):
        raise ValueError("operation_not_registered")
    records = model.get("artifacts")
    if not isinstance(records, list) or not records:
        raise ValueError("registered_worker_artifacts_required")
    roles: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise TypeError("invalid_artifact_record")
        verify_file(record)
        role = record.get("role")
        if not isinstance(role, str) or not role or role in roles:
            raise ValueError("invalid_or_duplicate_artifact_role")
        roles.add(role)
    worker_record = model.get("worker_script")
    if not isinstance(worker_record, dict):
        raise TypeError("worker_script_required")
    worker_path, worker_source = _verified_python_source(worker_record)
    module = _module_from_verified_source(
        "local_ai_arbiter_worker_" + model["model_id"].replace("-", "_"),
        worker_path,
        worker_source,
    )
    worker = getattr(module, "run", None)
    if not callable(worker):
        raise TypeError("worker_run_callable_missing")
    if binding_required:
        result = worker(
            model,
            operation,
            payload,
            worker_context=worker_context,
            worker_start_binding=worker_start_binding,
        )
    else:
        result = worker(model, payload)
    if not isinstance(result, dict):
        raise TypeError("worker_result_not_object")
    return result


def run(
    model: dict[str, Any],
    operation: str,
    payload: dict[str, Any],
    worker_context: dict[str, Any] | None = None,
    worker_start_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if model.get("adapter") != "registered_python":
        raise ValueError("adapter_not_integrated")
    return _registered_python(
        model,
        operation,
        payload,
        worker_context=worker_context,
        worker_start_binding=worker_start_binding,
    )

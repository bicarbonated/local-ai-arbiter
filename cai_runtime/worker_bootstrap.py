"""Reads the go-envelope before importing any model-specific module."""
from __future__ import annotations

import ctypes
import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

_DIAGNOSTICS = None


def _load_sibling_module(alias: str, filename: str):
    path = Path(__file__).resolve().parent / filename
    if not path.is_file():
        raise RuntimeError(f"{alias}_file_missing")
    spec = importlib.util.spec_from_file_location(alias, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"{alias}_loader_unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(alias, None)
        raise
    return module


def _load_diagnostics():
    return _load_sibling_module(
        "local_ai_arbiter_worker_diagnostics", "worker_diagnostics.py"
    )


def _load_worker_auth():
    return _load_sibling_module("local_ai_arbiter_worker_auth", "worker_auth.py")


def _load_request_capacity():
    try:
        return _load_sibling_module(
            "local_ai_arbiter_request_capacity", "request_capacity.py"
        )
    except Exception as exc:
        raise RuntimeError("request_capacity_loader_unavailable") from exc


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
    stat = os.fstat(stream.fileno())
    return {
        "identity_schema": "posix_stat_v1",
        "size": int(stat.st_size),
        "mtime_ns": int(stat.st_mtime_ns),
        "ctime_ns": int(stat.st_ctime_ns),
        "ino": int(getattr(stat, "st_ino", 0)),
        "dev": int(getattr(stat, "st_dev", 0)),
        "change_time_100ns": None,
        "volume_serial_hex": None,
        "file_id_128_hex": None,
    }

def file_identity(path: str | Path) -> dict[str, Any]:
    with Path(path).open("rb") as stream:
        return file_identity_from_stream(stream)


_SAFE_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_SAFE_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,160}")


def _safe_error_record(exc: Exception) -> dict[str, str]:
    type_name = type(exc).__name__
    if _SAFE_TYPE.fullmatch(type_name) is None:
        type_name = "Exception"
    message = str(exc)
    code = message if _SAFE_CODE.fullmatch(message) is not None else "unclassified"
    return {"type": type_name, "code": code}


def main() -> int:
    global _DIAGNOSTICS
    raw = sys.stdin.buffer.read(3 * 1024 * 1024 + 1)
    if not raw or len(raw) > 3 * 1024 * 1024:
        return 2
    envelope = json.loads(raw)
    model = envelope['model']
    try:
        worker_auth = _load_worker_auth()
        binding_required = worker_auth.worker_dispatch_binding_required(model)
        binding_material_present = (
            envelope.get("worker_context") is not None
            or envelope.get("worker_start_binding") is not None
        )
        if binding_required:
            worker_auth.validate_worker_start_binding(
                model,
                envelope.get("operation"),
                envelope.get("payload"),
                envelope.get("worker_context"),
                envelope.get("worker_start_binding"),
            )
        elif binding_material_present:
            return 8
    except Exception:
        return 8
    diagnostic_context = envelope.get("diagnostic_context")
    if (
        isinstance(diagnostic_context, dict)
        and diagnostic_context.get("enabled") is True
    ):
        try:
            diagnostics = _load_diagnostics()
            if diagnostics.diagnostic_capture_enabled(
                model, envelope.get("operation")
            ):
                _DIAGNOSTICS = diagnostics
                _DIAGNOSTICS.reset(enabled=True)
                _DIAGNOSTICS.enter_stage("bootstrap_imports")
        except Exception:
            _DIAGNOSTICS = None
    adapter = Path(__file__).resolve().parent / 'adapters.py'
    if hashlib.sha256(adapter.read_bytes()).hexdigest() != envelope['adapter_sha256']:
        return 3
    markers = model.get('runtime_package_markers', [])
    if not isinstance(markers, list):
        return 6
    for marker in markers:
        if not isinstance(marker, dict):
            return 6
        path_value = marker.get('path')
        verified = marker.get('_verified_stat')
        if not isinstance(path_value, str) or not path_value or not isinstance(verified, dict):
            return 6
        try:
            path = Path(path_value).resolve(strict=True)
            if not path.is_file():
                return 6
            if file_identity(path) != verified:
                return 7
        except (OSError, RuntimeError, ValueError):
            return 6
    if (
        model.get("request_limits") is not None
        or model.get("request_capacity_policy") is not None
    ):
        _load_request_capacity()
    packages_value = model.get('runtime_site_packages')
    if packages_value is not None:
        packages = Path(packages_value).resolve(strict=True)
        if not packages.is_dir():
            return 5
        import site
        site.addsitedir(str(packages))
    spec = importlib.util.spec_from_file_location('local_ai_arbiter_worker_adapters', adapter)
    module = importlib.util.module_from_spec(spec)
    if spec.loader is None:
        return 4
    spec.loader.exec_module(module)
    result = module.run(
        model,
        envelope['operation'],
        envelope['payload'],
        worker_context=envelope.get("worker_context"),
        worker_start_binding=envelope.get("worker_start_binding"),
    )
    print('LAA_RESULT_V1:' + json.dumps(result, ensure_ascii=False, allow_nan=False), flush=True)
    return 0
if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as exc:
        if _DIAGNOSTICS is not None:
            try:
                _DIAGNOSTICS.record_failure(exc)
            except Exception:
                pass
        print(
            'LAA_ERROR_V1:'
            + json.dumps(_safe_error_record(exc), sort_keys=True, separators=(',', ':')),
            file=sys.stderr,
        )
        raise SystemExit(1)

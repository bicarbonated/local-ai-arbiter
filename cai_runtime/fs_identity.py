"""Stable streaming file identity for registration and execution preflight."""
from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
from typing import Any, BinaryIO

CHUNK_BYTES = 1024 * 1024


class FileIdentityError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _windows_native_file_identity(stream: BinaryIO) -> dict[str, Any] | None:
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

    function = ctypes.WinDLL(
        "kernel32", use_last_error=True
    ).GetFileInformationByHandleEx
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


def file_identity_from_stream(stream: BinaryIO) -> dict[str, Any]:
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


def stream_file_evidence(path: str | Path) -> dict[str, Any]:
    candidate = Path(path)
    try:
        with candidate.open("rb") as stream:
            before = file_identity_from_stream(stream)
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
                digest.update(chunk)
            after = file_identity_from_stream(stream)
    except OSError:
        raise FileIdentityError("artifact_path_invalid") from None
    if after != before:
        raise FileIdentityError("artifact_changed_during_verification")
    return {
        "bytes": int(before["size"]),
        "sha256": digest.hexdigest(),
        "identity": before,
    }

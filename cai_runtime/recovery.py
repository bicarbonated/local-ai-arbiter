"""Read-only, fail-closed reconciliation evidence after a manager restart."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Protocol


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    creation_time_100ns: int
    image_path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "creation_time_100ns": self.creation_time_100ns,
            "image_path": self.image_path,
        }

    @classmethod
    def from_value(cls, value: Any) -> ProcessIdentity | None:
        if not isinstance(value, dict):
            return None
        pid = value.get("pid")
        created = value.get("creation_time_100ns")
        image = value.get("image_path")
        if (
            type(pid) is not int
            or pid <= 0
            or type(created) is not int
            or created <= 0
            or not isinstance(image, str)
            or not image
        ):
            return None
        return cls(pid, created, image)


def _canonical_tokens_sha256(tokens: tuple[str, ...]) -> str:
    raw = json.dumps(list(tokens), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ExpectedWorkerSpec:
    parent_identity: ProcessIdentity
    executable_path: str
    command_tokens: tuple[str, ...]
    command_tokens_sha256: str
    minimum_creation_time_100ns: int

    @classmethod
    def create(
        cls,
        parent_identity: ProcessIdentity,
        executable_path: str,
        command_tokens: tuple[str, ...],
    ) -> ExpectedWorkerSpec:
        tokens = tuple(command_tokens)
        candidate = cls(
            parent_identity=parent_identity,
            executable_path=str(executable_path),
            command_tokens=tokens,
            command_tokens_sha256=_canonical_tokens_sha256(tokens),
            minimum_creation_time_100ns=parent_identity.creation_time_100ns,
        )
        if cls.from_value(candidate.to_dict()) is None:
            raise ValueError("expected_worker_spec_invalid")
        return candidate

    @classmethod
    def from_value(cls, value: Any) -> ExpectedWorkerSpec | None:
        if not isinstance(value, dict):
            return None
        parent = ProcessIdentity.from_value(value.get("parent_identity"))
        executable = value.get("executable_path")
        tokens_value = value.get("command_tokens")
        digest = value.get("command_tokens_sha256")
        minimum = value.get("minimum_creation_time_100ns")
        if (
            parent is None
            or not isinstance(executable, str)
            or not PureWindowsPath(executable).is_absolute()
            or not isinstance(tokens_value, list)
            or not tokens_value
            or any(not isinstance(item, str) or not item for item in tokens_value)
            or len(tokens_value) != len(set(tokens_value))
            or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or type(minimum) is not int
            or minimum <= 0
        ):
            return None
        tokens = tuple(tokens_value)
        if _canonical_tokens_sha256(tokens) != digest:
            return None
        if minimum != parent.creation_time_100ns:
            return None
        return cls(parent, executable, tokens, digest, minimum)

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_identity": self.parent_identity.to_dict(),
            "executable_path": self.executable_path,
            "command_tokens": list(self.command_tokens),
            "command_tokens_sha256": self.command_tokens_sha256,
            "minimum_creation_time_100ns": self.minimum_creation_time_100ns,
        }


@dataclass(frozen=True)
class WorkerSearchObservation:
    state: str
    reason_code: str
    candidate_count: int = 0
    matching_process_ids: tuple[int, ...] = ()
    ambiguous_process_ids: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.state not in {"empty", "active", "unknown"}:
            raise ValueError("invalid_worker_search_observation_state")

    @property
    def tree_empty_verified(self) -> bool:
        return self.state == "empty"

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "reason_code": self.reason_code,
            "tree_empty_verified": self.tree_empty_verified,
            "candidate_count": self.candidate_count,
            "matching_process_ids": list(self.matching_process_ids),
            "ambiguous_process_ids": list(self.ambiguous_process_ids),
        }


@dataclass(frozen=True)
class RecoveryObservation:
    state: str
    reason_code: str
    job_active_processes: int | None = None
    process_identity_matches: bool | None = None

    def __post_init__(self) -> None:
        if self.state not in {"empty", "active", "unknown"}:
            raise ValueError("invalid_recovery_observation_state")

    @property
    def tree_empty_verified(self) -> bool:
        return self.state == "empty"

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "reason_code": self.reason_code,
            "tree_empty_verified": self.tree_empty_verified,
            "job_active_processes": self.job_active_processes,
            "process_identity_matches": self.process_identity_matches,
        }


@dataclass(frozen=True)
class RecoveryTermination:
    attempted: bool
    terminated: bool
    target: str | None
    reason_code: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "terminated": self.terminated,
            "target": self.target,
            "reason_code": self.reason_code,
        }


class RecoveryController(Protocol):
    def observe(
        self, job_name: str | None, identity: ProcessIdentity | None
    ) -> RecoveryObservation: ...

    def observe_expected_workers(
        self, spec: ExpectedWorkerSpec
    ) -> WorkerSearchObservation: ...

    def terminate(
        self, job_name: str | None, identity: ProcessIdentity | None
    ) -> RecoveryTermination: ...


class UnavailableRecoveryController:
    def observe(
        self, job_name: str | None, identity: ProcessIdentity | None
    ) -> RecoveryObservation:
        del job_name, identity
        return RecoveryObservation("unknown", "windows_recovery_observer_unavailable")

    def observe_expected_workers(
        self, spec: ExpectedWorkerSpec
    ) -> WorkerSearchObservation:
        del spec
        return WorkerSearchObservation("unknown", "windows_worker_search_unavailable")

    def terminate(
        self, job_name: str | None, identity: ProcessIdentity | None
    ) -> RecoveryTermination:
        del job_name, identity
        return RecoveryTermination(
            False, False, None, "windows_recovery_termination_unavailable"
        )


class WindowsRecoveryObserver:
    JOB_OBJECT_QUERY = 0x0004
    JOB_OBJECT_TERMINATE = 0x0008
    PROCESS_TERMINATE = 0x0001
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    SYNCHRONIZE = 0x00100000
    ERROR_FILE_NOT_FOUND = 2
    ERROR_ACCESS_DENIED = 5
    ERROR_INVALID_PARAMETER = 87
    ERROR_NOT_FOUND = 1168
    WAIT_OBJECT_0 = 0

    class FileTime(ctypes.Structure):
        _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    class Accounting(ctypes.Structure):
        _fields_ = [
            ("user", ctypes.c_int64),
            ("kernel", ctypes.c_int64),
            ("period_user", ctypes.c_int64),
            ("period_kernel", ctypes.c_int64),
            ("faults", ctypes.c_uint32),
            ("total", ctypes.c_uint32),
            ("active", ctypes.c_uint32),
            ("terminated", ctypes.c_uint32),
        ]

    def __init__(self) -> None:
        if os.name != "nt":
            raise RuntimeError("windows_required")
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = ctypes.c_void_p
        dword = ctypes.c_uint32
        pointer = ctypes.c_void_p
        declarations = (
            ("OpenJobObjectW", handle, [dword, ctypes.c_int, ctypes.c_wchar_p]),
            (
                "QueryInformationJobObject",
                ctypes.c_int,
                [handle, ctypes.c_int, pointer, dword, pointer],
            ),
            ("OpenProcess", handle, [dword, ctypes.c_int, dword]),
            (
                "GetProcessTimes",
                ctypes.c_int,
                [
                    handle,
                    ctypes.POINTER(self.FileTime),
                    ctypes.POINTER(self.FileTime),
                    ctypes.POINTER(self.FileTime),
                    ctypes.POINTER(self.FileTime),
                ],
            ),
            (
                "QueryFullProcessImageNameW",
                ctypes.c_int,
                [handle, dword, ctypes.c_wchar_p, ctypes.POINTER(dword)],
            ),
            ("WaitForSingleObject", dword, [handle, dword]),
            ("TerminateJobObject", ctypes.c_int, [handle, dword]),
            ("TerminateProcess", ctypes.c_int, [handle, dword]),
            ("CloseHandle", ctypes.c_int, [handle]),
            (
                "IsProcessInJob",
                ctypes.c_int,
                [handle, handle, ctypes.POINTER(ctypes.c_int)],
            ),
        )
        for name, restype, argtypes in declarations:
            function = getattr(self.api, name)
            function.restype = restype
            function.argtypes = argtypes

    @staticmethod
    def _filetime_value(value: FileTime) -> int:
        return (int(value.high) << 32) | int(value.low)

    @staticmethod
    def _valid_job_name(job_name: Any) -> bool:
        return isinstance(job_name, str) and re.fullmatch(
            r"Local\\LocalAIArbiter-[0-9a-f]{32}", job_name
        ) is not None

    def _open_job_handle(self, job_name: str, access: int):
        if not self._valid_job_name(job_name):
            raise ValueError("invalid_job_identity")
        ctypes.set_last_error(0)
        handle = self.api.OpenJobObjectW(access, False, job_name)
        if handle:
            return handle
        error = ctypes.get_last_error()
        if error == self.ERROR_FILE_NOT_FOUND:
            return None
        raise OSError(error, "open_job_failed")

    def _open_process_handle(self, pid: int, access: int):
        if type(pid) is not int or pid <= 0:
            raise ValueError("invalid_process_identity")
        ctypes.set_last_error(0)
        handle = self.api.OpenProcess(access, False, pid)
        if handle:
            return handle
        error = ctypes.get_last_error()
        if error in {self.ERROR_INVALID_PARAMETER, self.ERROR_NOT_FOUND}:
            return None
        raise OSError(error, "open_process_failed")

    def _close_handle(self, handle: Any) -> None:
        if handle:
            self.api.CloseHandle(handle)

    def _query_job_active_handle(self, handle: Any) -> int:
        info = self.Accounting()
        if not self.api.QueryInformationJobObject(
            handle, 1, ctypes.byref(info), ctypes.sizeof(info), None
        ):
            raise OSError(ctypes.get_last_error(), "job_query_failed")
        return int(info.active)

    def _process_identity_from_handle(
        self, handle: Any, pid: int
    ) -> ProcessIdentity | None:
        if self.api.WaitForSingleObject(handle, 0) == self.WAIT_OBJECT_0:
            return None
        creation = self.FileTime()
        exit_time = self.FileTime()
        kernel = self.FileTime()
        user = self.FileTime()
        if not self.api.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel),
            ctypes.byref(user),
        ):
            raise OSError(ctypes.get_last_error(), "get_process_times_failed")
        length = ctypes.c_uint32(32768)
        buffer = ctypes.create_unicode_buffer(length.value)
        if not self.api.QueryFullProcessImageNameW(
            handle, 0, buffer, ctypes.byref(length)
        ):
            raise OSError(ctypes.get_last_error(), "query_process_image_failed")
        return ProcessIdentity(
            pid=pid,
            creation_time_100ns=self._filetime_value(creation),
            image_path=str(Path(buffer.value)),
        )

    def _process_in_job_handles(self, process: Any, job: Any) -> bool:
        member = ctypes.c_int()
        if not self.api.IsProcessInJob(process, job, ctypes.byref(member)):
            raise OSError(ctypes.get_last_error(), "process_job_query_failed")
        return bool(member.value)

    def _terminate_job_handle(self, handle: Any) -> None:
        if not self.api.TerminateJobObject(handle, 1):
            raise OSError(ctypes.get_last_error(), "job_termination_failed")

    def _terminate_process_handle(self, handle: Any) -> None:
        if not self.api.TerminateProcess(handle, 1):
            raise OSError(ctypes.get_last_error(), "process_termination_failed")

    def _job_active_count(self, job_name: str) -> int | None:
        handle = self._open_job_handle(job_name, self.JOB_OBJECT_QUERY)
        if handle is None:
            return None
        try:
            return self._query_job_active_handle(handle)
        finally:
            self._close_handle(handle)

    def process_in_named_job(self, pid: int, job_name: str) -> bool:
        if os.name != "nt" or type(pid) is not int or pid <= 0:
            return False
        if not isinstance(job_name, str) or not job_name.startswith("Local\\LocalAIArbiter-"):
            return False
        job = self._open_job_handle(job_name, self.JOB_OBJECT_QUERY)
        if job is None:
            return False
        process = None
        try:
            process = self._open_process_handle(
                pid, self.PROCESS_QUERY_LIMITED_INFORMATION
            )
            if process is None:
                return False
            return self._process_in_job_handles(process, job)
        except (OSError, ValueError):
            return False
        finally:
            self._close_handle(process)
            self._close_handle(job)

    def process_identity(self, pid: int) -> ProcessIdentity | None:
        handle = self._open_process_handle(
            pid, self.PROCESS_QUERY_LIMITED_INFORMATION | self.SYNCHRONIZE
        )
        if handle is None:
            return None
        try:
            return self._process_identity_from_handle(handle, pid)
        finally:
            self._close_handle(handle)

    @staticmethod
    def _normalized_windows_path(value: str) -> str:
        return str(PureWindowsPath(value)).casefold()


    def terminate(
        self, job_name: str | None, identity: ProcessIdentity | None
    ) -> RecoveryTermination:
        if job_name is not None and not self._valid_job_name(job_name):
            return RecoveryTermination(False, False, None, "invalid_job_identity")
        job = None
        process = None
        try:
            if job_name is not None:
                job = self._open_job_handle(
                    job_name, self.JOB_OBJECT_QUERY | self.JOB_OBJECT_TERMINATE
                )
            if job is not None:
                active = self._query_job_active_handle(job)
                if active <= 0:
                    return RecoveryTermination(
                        False, False, "job", "job_already_empty"
                    )
                if identity is not None:
                    process = self._open_process_handle(
                        identity.pid,
                        self.PROCESS_QUERY_LIMITED_INFORMATION | self.SYNCHRONIZE,
                    )
                    if process is not None:
                        current = self._process_identity_from_handle(
                            process, identity.pid
                        )
                        if current == identity and not self._process_in_job_handles(
                            process, job
                        ):
                            return RecoveryTermination(
                                False,
                                False,
                                "job",
                                "exact_process_outside_active_job",
                            )
                self._terminate_job_handle(job)
                return RecoveryTermination(
                    True, True, "job", "active_job_descendants_terminated"
                )
            if identity is None:
                return RecoveryTermination(
                    False,
                    False,
                    None,
                    "job_missing_process_identity_unavailable",
                )
            process = self._open_process_handle(
                identity.pid,
                self.PROCESS_QUERY_LIMITED_INFORMATION
                | self.PROCESS_TERMINATE
                | self.SYNCHRONIZE,
            )
            if process is None:
                return RecoveryTermination(
                    False, False, "process", "exact_process_absent"
                )
            current = self._process_identity_from_handle(process, identity.pid)
            if current is None:
                return RecoveryTermination(
                    False, False, "process", "exact_process_absent"
                )
            if current != identity:
                return RecoveryTermination(
                    False, False, "process", "process_identity_reused"
                )
            self._terminate_process_handle(process)
            return RecoveryTermination(
                True, True, "process", "exact_process_terminated"
            )
        except (OSError, ValueError):
            return RecoveryTermination(
                False, False, None, "recovery_termination_failed"
            )
        finally:
            self._close_handle(process)
            self._close_handle(job)

    def observe_expected_workers(
        self, spec: ExpectedWorkerSpec
    ) -> WorkerSearchObservation:
        parent_pid = int(spec.parent_identity.pid)
        script = (
            f"$rows=@(Get-CimInstance Win32_Process -Filter 'ParentProcessId = {parent_pid}' -ErrorAction Stop);"
            "$out=@(foreach($row in $rows){"
            "$created=$null; if($null -ne $row.CreationDate){$created=$row.CreationDate.ToUniversalTime().ToFileTimeUtc()};"
            "[ordered]@{pid=[int]$row.ProcessId;parent_pid=[int]$row.ParentProcessId;"
            "executable_path=$row.ExecutablePath;command_line=$row.CommandLine;creation_time_100ns=$created}});"
            "$out|ConvertTo-Json -Compress -Depth 4"
        )
        system_root = Path(
            os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        )
        powershell = (
            system_root
            / "System32"
            / "WindowsPowerShell"
            / "v1.0"
            / "powershell.exe"
        )
        try:
            completed = subprocess.run(
                [
                    str(powershell),
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    script,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError):
            return WorkerSearchObservation("unknown", "worker_search_dispatch_failed")
        if completed.returncode != 0:
            return WorkerSearchObservation("unknown", "worker_search_query_failed")
        raw = str(completed.stdout or "").strip()
        if not raw:
            rows: list[Any] = []
        else:
            try:
                decoded = json.loads(raw)
            except json.JSONDecodeError:
                return WorkerSearchObservation("unknown", "worker_search_output_invalid")
            rows = decoded if isinstance(decoded, list) else [decoded]
        expected_path = self._normalized_windows_path(spec.executable_path)
        matching: list[int] = []
        ambiguous: list[int] = []
        candidates = 0
        for value in rows:
            if not isinstance(value, dict):
                return WorkerSearchObservation("unknown", "worker_search_row_invalid")
            pid = value.get("pid")
            executable = value.get("executable_path")
            command_line = value.get("command_line")
            created = value.get("creation_time_100ns")
            if type(pid) is not int or pid <= 0:
                return WorkerSearchObservation("unknown", "worker_search_identity_invalid")
            candidates += 1
            if not isinstance(executable, str) or not executable:
                ambiguous.append(pid)
                continue
            if self._normalized_windows_path(executable) != expected_path:
                continue
            if type(created) is not int or created <= 0 or not isinstance(command_line, str):
                ambiguous.append(pid)
                continue
            if created < spec.minimum_creation_time_100ns:
                continue
            if all(token in command_line for token in spec.command_tokens):
                matching.append(pid)
        if matching:
            return WorkerSearchObservation(
                "active",
                "expected_worker_process_active",
                candidate_count=candidates,
                matching_process_ids=tuple(sorted(set(matching))),
                ambiguous_process_ids=tuple(sorted(set(ambiguous))),
            )
        if ambiguous:
            return WorkerSearchObservation(
                "unknown",
                "expected_worker_process_metadata_ambiguous",
                candidate_count=candidates,
                ambiguous_process_ids=tuple(sorted(set(ambiguous))),
            )
        return WorkerSearchObservation(
            "empty",
            "expected_worker_process_absent",
            candidate_count=candidates,
        )

    def observe(
        self, job_name: str | None, identity: ProcessIdentity | None
    ) -> RecoveryObservation:
        try:
            active = self._job_active_count(job_name) if job_name else None
            current = (
                self.process_identity(identity.pid) if identity is not None else None
            )
        except OSError:
            return RecoveryObservation("unknown", "os_recovery_observation_failed")
        identity_matches = None if identity is None else current == identity
        if active is not None and active > 0:
            return RecoveryObservation(
                "active",
                "job_has_active_processes",
                job_active_processes=active,
                process_identity_matches=identity_matches,
            )
        if active == 0:
            if identity is not None and current == identity:
                return RecoveryObservation(
                    "active",
                    "exact_process_active_outside_empty_job",
                    job_active_processes=0,
                    process_identity_matches=True,
                )
            return RecoveryObservation(
                "empty",
                "job_empty_exact_process_absent",
                job_active_processes=0,
                process_identity_matches=identity_matches,
            )
        if identity is None:
            return RecoveryObservation(
                "unknown", "job_missing_process_identity_unavailable"
            )
        if current is None:
            return RecoveryObservation(
                "empty",
                "job_missing_exact_process_absent",
                process_identity_matches=False,
            )
        if current != identity:
            return RecoveryObservation(
                "empty", "job_missing_pid_reused", process_identity_matches=False
            )
        return RecoveryObservation(
            "active",
            "job_missing_exact_process_active",
            process_identity_matches=True,
        )


def default_recovery_controller() -> RecoveryController:
    if os.name != "nt":
        return UnavailableRecoveryController()
    return WindowsRecoveryObserver()


def capture_process_identity(pid: int) -> ProcessIdentity:
    if os.name == "nt":
        identity = WindowsRecoveryObserver().process_identity(pid)
        if identity is None:
            raise RuntimeError("process_identity_unavailable")
        return identity
    stat = Path(f"/proc/{pid}").stat()
    try:
        image = str(Path(f"/proc/{pid}/exe").resolve(strict=True))
    except OSError:
        image = f"pid:{pid}"
    return ProcessIdentity(
        pid=pid,
        creation_time_100ns=max(1, stat.st_ctime_ns // 100),
        image_path=image,
    )

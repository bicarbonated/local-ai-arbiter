"""One bounded child tree. The bootstrap receives input only after containment."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import signal
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .recovery import (
    ProcessIdentity,
    WindowsRecoveryObserver,
    capture_process_identity,
)
from .request_capacity import (
    RequestCapacityError,
    serialize_json,
    validate_worker_envelope_size,
)
from .resources import thread_environment
from .worker_auth import (
    WorkerDispatchBindingError,
    build_worker_start_binding,
    worker_dispatch_binding_required,
)
from .worker_diagnostics import build_final_diagnostic

JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_MSG_JOB_MEMORY_LIMIT = 10
WAIT_TIMEOUT = 258
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_DRAIN_TIMEOUT_SECONDS = 10.0
POST_CLOSE_VERIFICATION_TIMEOUT_SECONDS = 10.0


def _kill_process_group(pid: int, sig: int) -> None:
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        raise ProcessLookupError(pid)
    killpg(pid, sig)


_ERROR_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_ERROR_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,160}")


_WORKER_BOOTSTRAP_EXIT_REASONS = {
    1: "worker_bootstrap_python_exception_unclassified",
    2: "worker_bootstrap_envelope_invalid",
    3: "worker_bootstrap_adapter_hash_mismatch",
    4: "worker_bootstrap_adapter_loader_unavailable",
    5: "worker_bootstrap_runtime_site_packages_missing",
    6: "worker_bootstrap_marker_preflight_identity_invalid",
    7: "worker_bootstrap_marker_identity_changed",
    8: "worker_bootstrap_dispatch_binding_invalid",
}


def _worker_exit_failure_reason(returncode: int | None) -> str:
    """Classify an unframed worker exit without persisting stderr or payload data."""
    if returncode in _WORKER_BOOTSTRAP_EXIT_REASONS:
        return _WORKER_BOOTSTRAP_EXIT_REASONS[returncode]
    if returncode is None:
        return "worker_failed_exit_unknown"
    normalized = int(returncode) & 0xFFFFFFFF
    return f"worker_failed_exit_0x{normalized:08x}"


def _worker_failure_reason(stderr: bytes) -> str | None:
    records: list[tuple[str, str]] = []
    for line in stderr.decode("utf-8", errors="replace").splitlines():
        if not line.startswith("LAA_ERROR_V1:"):
            continue
        try:
            value = json.loads(line[len("LAA_ERROR_V1:") :])
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(value, dict):
            return None
        type_name = value.get("type")
        code = value.get("code")
        if not isinstance(type_name, str) or _ERROR_TYPE.fullmatch(type_name) is None:
            return None
        if not isinstance(code, str) or _ERROR_CODE.fullmatch(code) is None:
            return None
        records.append((type_name, code))
    if len(records) != 1:
        return None
    type_name, code = records[0]
    raw = f"worker_failed_{type_name}_{code}".lower()
    reason = re.sub(r"[^a-z0-9]+", "_", raw).strip("_")
    if len(reason) > 96:
        suffix = hashlib.sha256(reason.encode("ascii")).hexdigest()[:16]
        prefix = reason[: 96 - len(suffix) - 1].rstrip("_")
        reason = f"{prefix}_{suffix}"
    return reason


def _wait_for_verified_windows_job_empty(
    job_name: str,
    identity: ProcessIdentity | None,
    *,
    timeout_seconds: float = POST_CLOSE_VERIFICATION_TIMEOUT_SECONDS,
    observer: Any | None = None,
    now: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """After the final Job handle closes, accept release only from fresh OS evidence."""
    if identity is None or timeout_seconds < 0:
        return False
    controller = observer or WindowsRecoveryObserver()
    deadline = now() + timeout_seconds
    while True:
        observation = controller.observe(job_name, identity)
        if observation.tree_empty_verified:
            return True
        remaining = deadline - now()
        if remaining <= 0:
            return False
        sleep(min(0.05, remaining))


class ContainmentError(RuntimeError):
    pass


class WorkerGoRejected(ContainmentError):
    """A bounded, expected denial at the final contained-worker handoff."""

    def __init__(self, reason: str):
        if not isinstance(reason, str) or re.fullmatch(r"[a-z0-9_]{1,96}", reason) is None:
            reason = "worker_go_rejected"
        self.reason = reason
        super().__init__(reason)


_WORKER_START_PERMIT_SEAL = object()


class _WorkerStartPermit:
    """One-use in-process authorization supplied by the CAI runtime dispatcher."""

    def __init__(self, seal: object, validator: Callable[..., bool]):
        if seal is not _WORKER_START_PERMIT_SEAL or not callable(validator):
            raise TypeError("worker_start_permit_invalid")
        self._validator = validator
        self._used = False
        self._lock = threading.Lock()

    def consume(
        self,
        envelope: dict[str, Any],
        job_name: str,
        worker_identity: ProcessIdentity,
        parent_identity: ProcessIdentity,
    ) -> bool:
        with self._lock:
            if self._used:
                return False
            self._used = True
        try:
            return self._validator(
                envelope, job_name, worker_identity, parent_identity
            ) is True
        except Exception:
            return False


def _issue_worker_start_permit(
    validator: Callable[..., bool],
) -> _WorkerStartPermit:
    """Mint an in-process, single-use start permit for Runtime.tick only."""
    return _WorkerStartPermit(_WORKER_START_PERMIT_SEAL, validator)


class WindowsJob:
    def __init__(self, name: str, *, job_memory_limit_bytes: int | None = None):
        if os.name != "nt":
            raise ContainmentError("windows_required")
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        H, D, P = (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p)
        for name_, restype, argtypes in (
            ("CreateJobObjectW", H, [P, ctypes.c_wchar_p]),
            ("SetInformationJobObject", ctypes.c_int, [H, ctypes.c_int, P, D]),
            ("AssignProcessToJobObject", ctypes.c_int, [H, H]),
            ("OpenProcess", H, [D, ctypes.c_int, D]),
            ("QueryInformationJobObject", ctypes.c_int, [H, ctypes.c_int, P, D, P]),
            ("TerminateJobObject", ctypes.c_int, [H, D]),
            ("CloseHandle", ctypes.c_int, [H]),
        ):
            fn = getattr(self.api, name_)
            fn.restype = restype
            fn.argtypes = argtypes
        self.api.CreateIoCompletionPort.restype = H
        self.api.CreateIoCompletionPort.argtypes = [H, H, ctypes.c_size_t, D]
        self.api.GetQueuedCompletionStatus.restype = ctypes.c_int
        self.api.GetQueuedCompletionStatus.argtypes = [
            H,
            ctypes.POINTER(D),
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(P),
            D,
        ]

        class Basic(ctypes.Structure):
            _fields_ = [
                ("process_time", ctypes.c_int64),
                ("job_time", ctypes.c_int64),
                ("flags", D),
                ("minimum", ctypes.c_size_t),
                ("maximum", ctypes.c_size_t),
                ("active_limit", D),
                ("affinity", ctypes.c_size_t),
                ("priority", D),
                ("scheduling", D),
            ]

        class IO(ctypes.Structure):
            _fields_ = [(f"counter{i}", ctypes.c_uint64) for i in range(6)]

        class Extended(ctypes.Structure):
            _fields_ = [
                ("basic", Basic),
                ("io", IO),
                ("process_memory", ctypes.c_size_t),
                ("job_memory", ctypes.c_size_t),
                ("peak_process", ctypes.c_size_t),
                ("peak_job", ctypes.c_size_t),
            ]

        class Accounting(ctypes.Structure):
            _fields_ = [
                ("user", ctypes.c_int64),
                ("kernel", ctypes.c_int64),
                ("period_user", ctypes.c_int64),
                ("period_kernel", ctypes.c_int64),
                ("faults", D),
                ("total", D),
                ("active", D),
                ("terminated", D),
            ]

        class AssociateCompletionPort(ctypes.Structure):
            _fields_ = [("completion_key", P), ("completion_port", H)]

        self.Accounting = Accounting
        self.Extended = Extended
        self.AssociateCompletionPort = AssociateCompletionPort
        self.handle = None
        self.completion_port = None
        self.completion_setup_reason = "completion_port_not_attempted"
        self.job_memory_limit_bytes = job_memory_limit_bytes
        self.handle = self.api.CreateJobObjectW(None, name)
        if not self.handle:
            raise ContainmentError("job_create_failed")
        if ctypes.get_last_error() == 183:
            self.close()
            raise ContainmentError("job_identity_already_exists")
        info = Extended()
        info.basic.flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if job_memory_limit_bytes is not None:
            if type(job_memory_limit_bytes) is not int or job_memory_limit_bytes < 1:
                self.close()
                raise ContainmentError("job_memory_limit_invalid")
            info.basic.flags |= JOB_OBJECT_LIMIT_JOB_MEMORY
            info.job_memory = job_memory_limit_bytes
        if not self.api.SetInformationJobObject(
            self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)
        ):
            self.close()
            raise ContainmentError("job_policy_failed")
        try:
            invalid_handle = ctypes.c_void_p(-1)
            port = self.api.CreateIoCompletionPort(invalid_handle, None, 0, 1)
            if not port:
                self.completion_setup_reason = "completion_port_create_failed"
            else:
                association = AssociateCompletionPort()
                association.completion_key = ctypes.c_void_p(1)
                association.completion_port = port
                if not self.api.SetInformationJobObject(
                    self.handle,
                    7,
                    ctypes.byref(association),
                    ctypes.sizeof(association),
                ):
                    self.api.CloseHandle(port)
                    self.completion_setup_reason = "completion_port_association_failed"
                else:
                    self.completion_port = port
                    self.completion_setup_reason = "completion_port_associated"
        except Exception:
            self.completion_setup_reason = "completion_port_setup_exception"

    def attach(self, pid: int) -> None:
        process = self.api.OpenProcess(256 | 1 | 4096, False, pid)
        if not process:
            raise ContainmentError("child_open_failed")
        try:
            if not self.api.AssignProcessToJobObject(self.handle, process):
                raise ContainmentError("child_containment_failed")
        finally:
            self.api.CloseHandle(process)

    def active(self) -> int:
        info = self.Accounting()
        if not self.api.QueryInformationJobObject(
            self.handle, 1, ctypes.byref(info), ctypes.sizeof(info), None
        ):
            raise ContainmentError("job_query_failed")
        return int(info.active)

    def active_pids(self) -> list[int]:
        capacity = max(8, self.active() + 4)
        while capacity <= 4096:
            class ProcessIdList(ctypes.Structure):
                _fields_ = [
                    ("assigned", ctypes.c_uint32),
                    ("count", ctypes.c_uint32),
                    ("process_ids", ctypes.c_size_t * capacity),
                ]

            info = ProcessIdList()
            ctypes.set_last_error(0)
            if self.api.QueryInformationJobObject(
                self.handle, 3, ctypes.byref(info), ctypes.sizeof(info), None
            ):
                return sorted(
                    {int(info.process_ids[index]) for index in range(int(info.count))}
                )
            if ctypes.get_last_error() != 234:
                raise ContainmentError("job_process_list_query_failed")
            capacity *= 2
        raise ContainmentError("job_process_list_too_large")

    def _completion_messages(self) -> tuple[list[dict[str, int]], str]:
        if not self.completion_port:
            return [], self.completion_setup_reason
        messages: list[dict[str, int]] = []
        for _ in range(64):
            code = ctypes.c_uint32()
            key = ctypes.c_size_t()
            overlapped = ctypes.c_void_p()
            ctypes.set_last_error(0)
            ok = self.api.GetQueuedCompletionStatus(
                self.completion_port,
                ctypes.byref(code),
                ctypes.byref(key),
                ctypes.byref(overlapped),
                0,
            )
            if not ok:
                error = ctypes.get_last_error()
                if error == WAIT_TIMEOUT:
                    return messages, "completion_port_drained"
                return messages, f"completion_port_query_failed_{error}"
            messages.append(
                {
                    "code": int(code.value),
                    "pid": int(overlapped.value or 0),
                }
            )
        return messages, "completion_port_message_limit"

    def diagnostic_observation(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "status": "partial",
            "query_reason": "extended_limit_query_not_attempted",
            "applied_job_memory_limit_bytes": self.job_memory_limit_bytes,
            "peak_process_memory_bytes": None,
            "peak_job_memory_bytes": None,
            "job_memory_limit_message": False,
            "job_memory_limit_reason": self.completion_setup_reason,
            "completion_messages": [],
        }
        try:
            info = self.Extended()
            if self.api.QueryInformationJobObject(
                self.handle, 9, ctypes.byref(info), ctypes.sizeof(info), None
            ):
                result["peak_process_memory_bytes"] = int(info.peak_process)
                result["peak_job_memory_bytes"] = int(info.peak_job)
                result["applied_job_memory_limit_bytes"] = int(info.job_memory)
                result["query_reason"] = "extended_limit_information_observed"
            else:
                result["query_reason"] = (
                    f"extended_limit_query_failed_{ctypes.get_last_error()}"
                )
        except Exception:
            result["query_reason"] = "extended_limit_query_exception"
        try:
            messages, message_reason = self._completion_messages()
            result["completion_messages"] = messages
            result["job_memory_limit_message"] = any(
                item.get("code") == JOB_OBJECT_MSG_JOB_MEMORY_LIMIT
                for item in messages
            )
            result["job_memory_limit_reason"] = (
                "job_memory_limit_message_observed"
                if result["job_memory_limit_message"]
                else message_reason
                + ";absence_is_not_proof_because_delivery_is_not_guaranteed"
            )
        except Exception:
            result["job_memory_limit_reason"] = "completion_message_capture_exception"
        result["status"] = (
            "complete"
            if result["query_reason"] == "extended_limit_information_observed"
            and self.completion_port
            else "partial"
        )
        return result

    def terminate(self) -> None:
        if not self.api.TerminateJobObject(self.handle, 1):
            raise ContainmentError("job_termination_failed")

    def close(self) -> None:
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None
        if self.completion_port:
            self.api.CloseHandle(self.completion_port)
            self.completion_port = None


@dataclass(frozen=True)
class Outcome:
    returncode: int | None
    result: dict[str, Any] | None
    tree_empty: bool
    reason: str
    diagnostic: dict[str, Any] | None = None


class WorkerTree:
    def __init__(self, bootstrap: Path, *, allow_posix_test: bool = False):
        self.bootstrap = bootstrap.resolve(strict=True)
        self.allow_posix_test = allow_posix_test
        self._guard = threading.RLock()
        self._idle = threading.Condition(self._guard)
        self._active: dict[str, Any] | None = None

    def active(self) -> dict[str, Any] | None:
        with self._guard:
            if self._active is None:
                return None
            return {
                "job_name": self._active["job_name"],
                "pid": self._active["pid"],
                "force_requested": self._active["force_requested"].is_set(),
            }

    def force_eject(self, *, expected_job_name: str | None = None) -> bool:
        """Terminate only the exact currently-contained tree. Slot release is verified elsewhere."""
        with self._guard:
            active = self._active
            if active is None:
                return False
            if (
                expected_job_name is not None
                and active["job_name"] != expected_job_name
            ):
                return False
            active["force_requested"].set()
            job = active["job"]
            proc = active["proc"]
            try:
                if job is not None:
                    job.terminate()
                elif proc.poll() is None:
                    try:
                        _kill_process_group(
                            proc.pid, int(getattr(signal, "SIGKILL", 9))
                        )
                    except ProcessLookupError:
                        pass
            except Exception:
                return False
            return True

    def wait_idle(self, timeout: float) -> bool:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._idle:
            while self._active is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._idle.wait(min(0.1, remaining))
            return True

    def run(
        self,
        *,
        python: str,
        job_name: str,
        envelope: dict[str, Any],
        timeout: float,
        cancel: Callable[[], bool],
        on_bound: Callable[..., None],
        on_created: Callable[..., None] | None = None,
        worker_start_permit: _WorkerStartPermit | None = None,
    ) -> Outcome:
        model_record = envelope.get("model")
        try:
            bound_dispatch = worker_dispatch_binding_required(model_record)
        except WorkerDispatchBindingError as exc:
            raise ContainmentError(exc.code) from None
        if bound_dispatch and not isinstance(worker_start_permit, _WorkerStartPermit):
            raise ContainmentError("worker_dispatch_authorization_required")
        if os.name != "nt" and (not self.allow_posix_test):
            raise ContainmentError("windows_deployment_required")
        profile = envelope.get("model", {}).get("resource_profile")
        if not isinstance(profile, dict):
            raise ContainmentError("resource_profile_missing")
        job_memory_limit = profile.get("job_memory_limit_bytes")
        if type(job_memory_limit) is not int or job_memory_limit < 1:
            raise ContainmentError("job_memory_limit_invalid")
        request_limits = envelope.get("model", {}).get("request_limits")
        try:
            if request_limits is not None:
                validate_worker_envelope_size(
                    envelope,
                    request_limits,
                    api_max_request_body_bytes=request_limits[
                        "maximum_request_body_bytes"
                    ],
                )
            raw = serialize_json(envelope)
        except (RequestCapacityError, KeyError, TypeError) as exc:
            code = getattr(exc, "code", "worker_envelope_too_large")
            raise ContainmentError(code) from None
        if len(raw) > 3 * 1024 * 1024:
            raise ContainmentError("worker_envelope_too_large")
        job = None
        proc = None
        identity: ProcessIdentity | None = None
        try:
            parent_identity = capture_process_identity(os.getpid())
        except Exception:
            parent_identity = None
        if bound_dispatch and (os.name != "nt" or parent_identity is None):
            raise ContainmentError("worker_start_binding_unavailable")
        attached = False
        job_closed = False
        job_observation: dict[str, Any] = {
            "status": "unavailable",
            "query_reason": "windows_job_not_available",
            "applied_job_memory_limit_bytes": job_memory_limit,
            "peak_process_memory_bytes": None,
            "peak_job_memory_bytes": None,
            "job_memory_limit_message": False,
            "job_memory_limit_reason": "windows_job_not_available",
            "completion_messages": [],
        }
        outputs = {"out": bytearray(), "err": bytearray()}
        overflow = threading.Event()
        overflow_streams: set[str] = set()
        overflow_lock = threading.Lock()
        io_failed = threading.Event()
        force_requested = threading.Event()
        reason = "worker_failed"
        empty = False
        result = None
        diagnostic = None
        threads = []
        supervisor_failures: list[tuple[str, BaseException]] = []
        supervisor_failure_lock = threading.Lock()
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {
                "SYSTEMROOT",
                "WINDIR",
                "TEMP",
                "TMP",
                "PATH",
                "COMSPEC",
                "PATHEXT",
                "USERPROFILE",
                "USERNAME",
                "HOMEDRIVE",
                "HOMEPATH",
                "APPDATA",
                "LOCALAPPDATA",
            }
        }
        env.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUNBUFFERED": "1",
                "HF_HUB_OFFLINE": "1",
                "TRANSFORMERS_OFFLINE": "1",
                **thread_environment(profile),
            }
        )
        if envelope["model"].get("device") == "cpu":
            env["CUDA_VISIBLE_DEVICES"] = ""
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)
        try:
            if os.name == "nt":
                job = WindowsJob(
                    job_name, job_memory_limit_bytes=job_memory_limit
                )
            proc = subprocess.Popen(
                [python, "-I", "-S", "-B", str(self.bootstrap)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(self.bootstrap.parent),
                env=env,
                close_fds=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                if os.name == "nt"
                else 0,
                start_new_session=os.name != "nt",
            )
            if on_created is not None or bound_dispatch:
                identity = capture_process_identity(proc.pid)
            if on_created is not None:
                if identity is None:
                    raise ContainmentError("worker_identity_unavailable")
                on_created(proc.pid, job_name, identity.to_dict())
            if job is not None:
                job.attach(proc.pid)
                attached = True
            if bound_dispatch:
                if (
                    identity is None
                    or parent_identity is None
                    or job is None
                    or not attached
                ):
                    raise ContainmentError("worker_start_binding_unavailable")
                if not worker_start_permit.consume(
                    envelope, job_name, identity, parent_identity
                ):
                    raise ContainmentError("worker_dispatch_authorization_invalid")
                bound_envelope = dict(envelope)
                try:
                    bound_envelope["worker_start_binding"] = build_worker_start_binding(
                        envelope,
                        job_name=job_name,
                        worker_identity=identity,
                        parent_identity=parent_identity,
                        job_attached=attached,
                    )
                    if request_limits is not None:
                        validate_worker_envelope_size(
                            bound_envelope,
                            request_limits,
                            api_max_request_body_bytes=request_limits[
                                "maximum_request_body_bytes"
                            ],
                        )
                    raw = serialize_json(bound_envelope)
                except (
                    WorkerDispatchBindingError,
                    RequestCapacityError,
                    KeyError,
                    TypeError,
                    ValueError,
                ):
                    raise ContainmentError("worker_dispatch_binding_invalid") from None
                if len(raw) > 3 * 1024 * 1024:
                    raise ContainmentError("worker_envelope_too_large")
            with self._idle:
                if self._active is not None:
                    raise ContainmentError("worker_tree_already_active")
                self._active = {
                    "job_name": job_name,
                    "pid": proc.pid,
                    "job": job,
                    "proc": proc,
                    "force_requested": force_requested,
                }
            identity_value = None if identity is None else identity.to_dict()
            def read(stream, key, limit):
                try:
                    while chunk := stream.read(65536):
                        remaining = max(0, limit - len(outputs[key]))
                        outputs[key].extend(chunk[:remaining])
                        if len(chunk) > remaining:
                            with overflow_lock:
                                overflow_streams.add(key)
                            overflow.set()
                except (OSError, ValueError) as exc:
                    io_failed.set()
                    phase = "worker_io_stdout" if key == "out" else "worker_io_stderr"
                    with supervisor_failure_lock:
                        supervisor_failures.append((phase, exc))
                finally:
                    stream.close()

            def write():
                try:
                    proc.stdin.write(raw)
                    proc.stdin.close()
                except (OSError, ValueError) as exc:
                    io_failed.set()
                    with supervisor_failure_lock:
                        supervisor_failures.append(("worker_io_stdin", exc))

            for fn, args in (
                (read, (proc.stdout, "out", 4 * 1024 * 1024)),
                (read, (proc.stderr, "err", 128 * 1024)),
            ):
                thread = threading.Thread(target=fn, args=args, daemon=True)
                thread.start()
                threads.append(thread)

            writer_thread = threading.Thread(target=write, daemon=True)
            writer_started = False

            def start_go():
                nonlocal writer_started
                if writer_started:
                    raise ContainmentError("worker_go_already_started")
                writer_started = True
                writer_thread.start()
                threads.append(writer_thread)

            try:
                try:
                    on_bound(proc.pid, job_name, identity_value, start_go)
                except TypeError:
                    try:
                        on_bound(proc.pid, job_name, identity_value)
                    except TypeError:
                        try:
                            on_bound(proc.pid, job_name)
                        except TypeError:
                            on_bound()
                if not writer_started:
                    start_go()
            except WorkerGoRejected:
                raise
            deadline = time.monotonic() + timeout
            while True:
                if force_requested.is_set():
                    reason = "force_ejected_by_owner"
                    break
                if cancel():
                    reason = "client_cancelled"
                    break
                if overflow.is_set():
                    reason = "worker_output_limit"
                    break
                code = proc.poll()
                if code is not None:
                    reason = "completed" if code == 0 else "worker_failed"
                    break
                if time.monotonic() >= deadline:
                    reason = "execution_timeout"
                    break
                time.sleep(0.05)
        except WorkerGoRejected as exc:
            reason = exc.reason
        except Exception as exc:
            reason = "worker_start_failed"
            with supervisor_failure_lock:
                supervisor_failures.append(("worker_start", exc))
        finally:
            if proc is not None:
                try:
                    if job is not None and attached:
                        try:
                            if job.active():
                                job.terminate()
                        except Exception:
                            job.terminate()
                    elif job is not None:
                        if proc.poll() is None:
                            proc.kill()
                    else:
                        try:
                            _kill_process_group(
                                proc.pid, int(getattr(signal, "SIGKILL", 9))
                            )
                        except ProcessLookupError:
                            pass
                    proc.wait(timeout=10)
                    for thread in threads:
                        thread.join(timeout=2)
                    if job is not None and hasattr(job, "diagnostic_observation"):
                        try:
                            job_observation = job.diagnostic_observation()
                        except Exception as exc:
                            job_observation["query_reason"] = (
                                "job_diagnostic_observation_failed"
                            )
                            with supervisor_failure_lock:
                                supervisor_failures.append(("worker_cleanup", exc))
                    deadline = time.monotonic() + JOB_DRAIN_TIMEOUT_SECONDS
                    if job is not None:
                        while job.active() and time.monotonic() < deadline:
                            time.sleep(0.05)
                        empty = job.active() == 0
                        if not empty:
                            job.close()
                            job_closed = True
                            empty = _wait_for_verified_windows_job_empty(
                                job_name,
                                identity,
                            )
                    else:
                        try:
                            _kill_process_group(proc.pid, 0)
                        except ProcessLookupError:
                            empty = True
                    if any(thread.is_alive() for thread in threads):
                        reason = "worker_io_incomplete"
                    if overflow.is_set():
                        reason = "worker_output_limit"
                    if io_failed.is_set() and reason == "completed":
                        reason = "worker_io_failed"
                except Exception as exc:
                    empty = False
                    with supervisor_failure_lock:
                        supervisor_failures.append(("worker_cleanup", exc))
                    if job is not None:
                        try:
                            if hasattr(job, "diagnostic_observation"):
                                job_observation = job.diagnostic_observation()
                        except Exception as exc:
                            job_observation["query_reason"] = (
                                "job_diagnostic_observation_failed"
                            )
                            with supervisor_failure_lock:
                                supervisor_failures.append(("worker_cleanup", exc))
                        try:
                            if not job_closed:
                                job.close()
                                job_closed = True
                            empty = _wait_for_verified_windows_job_empty(
                                job_name,
                                identity,
                            )
                        except Exception:
                            empty = False
                    for thread in threads:
                        thread.join(timeout=2)
                    if any(thread.is_alive() for thread in threads):
                        reason = "worker_io_incomplete"
                    elif overflow.is_set():
                        reason = "worker_output_limit"
                    elif io_failed.is_set() and reason == "completed":
                        reason = "worker_io_failed"
                    elif not empty:
                        reason = "process_cleanup_failed"
            else:
                empty = True
            if proc is not None:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None and (not stream.closed):
                        try:
                            stream.close()
                        except (OSError, ValueError):
                            pass
            with self._idle:
                if (
                    self._active is not None
                    and self._active.get("job_name") == job_name
                ):
                    self._active = None
                    self._idle.notify_all()
            if job is not None and not job_closed:
                job.close()
        if reason == "worker_failed":
            classified = _worker_failure_reason(bytes(outputs["err"]))
            reason = (
                classified
                if classified is not None
                else _worker_exit_failure_reason(
                    proc.returncode if proc is not None else None
                )
            )
        if reason == "completed":
            lines = bytes(outputs["out"]).decode("utf-8", errors="replace").splitlines()
            records = [
                line[len("LAA_RESULT_V1:") :]
                for line in lines
                if line.startswith("LAA_RESULT_V1:")
            ]
            try:
                if len(records) != 1:
                    raise ValueError("bad framing")
                result = json.loads(
                    records[0],
                    parse_constant=lambda _: (_ for _ in ()).throw(
                        ValueError("nonfinite")
                    ),
                )
                if not isinstance(result, dict):
                    raise ValueError("not object")
            except ValueError:
                result = None
                reason = "invalid_worker_result"
        diagnostic_context = envelope.get("diagnostic_context")
        if (
            reason != "completed"
            and isinstance(diagnostic_context, dict)
            and diagnostic_context.get("enabled") is True
        ):
            worker_identity = None if identity is None else identity.to_dict()
            parent_value = (
                None if parent_identity is None else parent_identity.to_dict()
            )
            diagnostic = build_final_diagnostic(
                stderr=bytes(outputs["err"]),
                context=diagnostic_context,
                worker_identity=worker_identity,
                parent_identity=parent_value,
                native_exit_code=proc.returncode if proc is not None else None,
                native_exit_provenance="subprocess_returncode_after_wait",
                applied_job_memory_limit_bytes=job_memory_limit,
                job_observation=job_observation,
                terminal_reason=reason,
                stderr_capture_truncated="err" in overflow_streams,
                stdout_capture_truncated="out" in overflow_streams,
                supervisor_failures=list(supervisor_failures),
            )
        return Outcome(
            proc.returncode if proc is not None else None,
            result,
            empty,
            reason,
            diagnostic,
        )

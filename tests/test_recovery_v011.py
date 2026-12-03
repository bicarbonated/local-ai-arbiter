from __future__ import annotations

import hashlib
import io
import json
import time
import uuid
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest
from conftest import create_installation, credential

from cai_runtime import process as process_module
from cai_runtime import recovery as recovery_module
from cai_runtime.client import OwnerControl
from cai_runtime.coordinator import Coordinator
from cai_runtime.process import Outcome, WorkerTree
from cai_runtime.queue import Queue
from cai_runtime.recovery import (
    ExpectedWorkerSpec,
    ProcessIdentity,
    RecoveryObservation,
    WindowsRecoveryObserver,
    WorkerSearchObservation,
)


def _spec(executable: str | Path, bootstrap: str | Path) -> ExpectedWorkerSpec:
    parent = ProcessIdentity(
        pid=4242,
        creation_time_100ns=123456789,
        image_path=str(Path(executable)),
    )
    tokens = ("-I", "-S", "-B", str(Path(bootstrap)))
    digest = hashlib.sha256(
        json.dumps(list(tokens), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return ExpectedWorkerSpec(
        parent_identity=parent,
        executable_path=str(Path(executable)),
        command_tokens=tokens,
        command_tokens_sha256=digest,
        minimum_creation_time_100ns=parent.creation_time_100ns,
    )


def _enqueue(queue: Queue) -> dict:
    row, _ = queue.enqueue(
        client_id="client-one",
        request_id="recovery-" + uuid.uuid4().hex,
        model_id="echo-model",
        operation="echo",
        payload_digest="a" * 64,
        contract_digest="b" * 64,
        admission_mode="queue",
    )
    return row


def _blocked_request(coordinator: Coordinator, spec: ExpectedWorkerSpec) -> str:
    row = coordinator.submit(
        "client-one",
        {
            "request_id": "blocked-" + uuid.uuid4().hex,
            "model_id": "echo-model",
            "operation": "echo",
            "payload": {"message": "blocked"},
            "admission_mode": "queue",
        },
    )
    ticket = row["ticket"]
    claimed = coordinator.queue.claim_next(
        frozenset({ticket}),
        expected_head_ticket=ticket,
        require_expected_head=True,
    )
    assert claimed is not None
    coordinator.queue.prepare_launch(
        ticket,
        "Local\\LocalAIArbiter-" + ticket,
        expected_worker_spec=spec.to_dict(),
    )
    coordinator.queue.finish(
        ticket,
        state="failed",
        reason="synthetic_cleanup_failure",
        process_tree_empty=False,
    )
    return ticket


class FakeTermination:
    def __init__(
        self,
        *,
        attempted: bool = False,
        terminated: bool = False,
        target: str | None = None,
        reason_code: str = "termination_not_configured",
    ) -> None:
        self.attempted = attempted
        self.terminated = terminated
        self.target = target
        self.reason_code = reason_code

    def to_dict(self):
        return {
            "attempted": self.attempted,
            "terminated": self.terminated,
            "target": self.target,
            "reason_code": self.reason_code,
        }


class FakeRecoveryController:
    def __init__(
        self,
        observation: RecoveryObservation,
        expected: WorkerSearchObservation | None = None,
        termination: FakeTermination | None = None,
    ) -> None:
        self.observation = observation
        self.expected = expected or WorkerSearchObservation(
            "unknown", "expected_worker_observation_not_configured"
        )
        self.termination = termination or FakeTermination()
        self.observe_calls = 0
        self.expected_calls = 0
        self.calls: list[str] = []

    def observe(self, job_name, identity):
        del job_name, identity
        self.observe_calls += 1
        self.calls.append("observe")
        return self.observation

    def observe_expected_workers(self, spec):
        assert isinstance(spec, ExpectedWorkerSpec)
        self.expected_calls += 1
        self.calls.append("observe_expected_workers")
        return self.expected

    def terminate(self, job_name, identity):
        del job_name, identity
        self.calls.append("terminate")
        return self.termination


def test_job_missing_without_identity_is_unknown_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    observer = object.__new__(WindowsRecoveryObserver)
    monkeypatch.setattr(observer, "_job_active_count", lambda _job_name: None)
    monkeypatch.setattr(observer, "process_identity", lambda _pid: None)
    observation = observer.observe("Local\\LocalAIArbiter-" + "a" * 32, None)
    assert observation.state == "unknown"
    assert observation.tree_empty_verified is False
    assert observation.reason_code == "job_missing_process_identity_unavailable"


def test_expected_worker_search_uses_system32_powershell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observer = object.__new__(WindowsRecoveryObserver)
    captured: dict[str, object] = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr(recovery_module.subprocess, "run", fake_run)
    observation = observer.observe_expected_workers(
        _spec(r"C:\Python313\python.exe", r"C:\pkg\worker_bootstrap.py")
    )
    command = captured["command"]
    assert isinstance(command, list)
    assert PureWindowsPath(command[0]) == PureWindowsPath(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    assert observation.state == "empty"


def test_prepare_launch_persists_expected_worker_spec(tmp_path: Path) -> None:
    queue = Queue(tmp_path / "queue.sqlite3")
    row = _enqueue(queue)
    claimed = queue.claim_next(frozenset({row["ticket"]}))
    assert claimed is not None
    spec = _spec(r"C:\Python313\python.exe", r"C:\pkg\worker_bootstrap.py")
    queue.prepare_launch(
        row["ticket"],
        "Local\\LocalAIArbiter-" + row["ticket"],
        expected_worker_spec=spec.to_dict(),
    )
    internal = queue.get_internal(row["ticket"])
    assert internal["expected_worker_spec"] == spec.to_dict()
    assert "expected_worker_spec" not in queue.get(row["ticket"])
    assert "expected_worker_spec" not in queue.lifecycle_holder()["metadata"]


def test_run_active_persists_expected_spec_before_worker_creation(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    submitted = coordinator.submit(
        "client-one",
        {
            "request_id": "pre-popen-" + uuid.uuid4().hex,
            "model_id": "echo-model",
            "operation": "echo",
            "payload": {"message": "pre-popen"},
            "admission_mode": "queue",
        },
    )
    claimed = coordinator.queue.claim_next(frozenset({submitted["ticket"]}))
    assert claimed is not None
    observed: dict[str, object] = {}

    class InspectingWorker:
        bootstrap = coordinator.worker.bootstrap

        def run(self, **kwargs):
            current = coordinator.queue.get_internal(submitted["ticket"])
            observed["expected_worker_spec"] = current.get("expected_worker_spec")
            identity = {
                "pid": 9876,
                "creation_time_100ns": 123456789,
                "image_path": coordinator.config["models"]["echo-model"]["python"],
            }
            kwargs["on_created"](9876, kwargs["job_name"], identity)

            def start_go():
                observed["state_at_go"] = coordinator.queue.get(submitted["ticket"])["state"]

            kwargs["on_bound"](9876, kwargs["job_name"], identity, start_go)
            return Outcome(0, {"ok": True}, True, "completed")

        def wait_idle(self, _timeout):
            return True

        def force_eject(self, **_kwargs):
            return False

    coordinator.worker = InspectingWorker()
    coordinator._run_active(claimed)
    assert ExpectedWorkerSpec.from_value(observed["expected_worker_spec"]) is not None
    assert observed["state_at_go"] == "running"


def test_worker_stdin_starts_only_after_identity_and_job_attach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    model = coordinator.config["models"]["echo-model"]
    events: list[str] = []
    state = {"persisted": False, "attached": False}

    class FakeStdin:
        closed = False

        def write(self, data):
            assert data
            assert state["persisted"] is True
            assert state["attached"] is True
            events.append("stdin_write")
            return len(data)

        def close(self):
            self.closed = True

    class FakeProc:
        pid = 2222
        returncode = 0

        def __init__(self):
            self.stdin = FakeStdin()
            self.stdout = io.BytesIO(b'LAA_RESULT_V1:{"ok":true}\n')
            self.stderr = io.BytesIO(b"")

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            del timeout
            return self.returncode

        def kill(self):
            self.returncode = -9

    class FakeJob:
        def __init__(self, _name, *, job_memory_limit_bytes=None):
            del job_memory_limit_bytes
            events.append("job_created")

        def attach(self, _pid):
            state["attached"] = True
            events.append("job_attached")

        def active(self):
            return 0

        def terminate(self):
            events.append("job_terminated")

        def close(self):
            events.append("job_closed")

        def diagnostic_observation(self):
            return {
                "status": "complete",
                "query_reason": "test",
                "applied_job_memory_limit_bytes": model["resource_profile"][
                    "job_memory_limit_bytes"
                ],
                "peak_process_memory_bytes": 0,
                "peak_job_memory_bytes": 0,
                "job_memory_limit_message": False,
                "job_memory_limit_reason": "test",
                "completion_messages": [],
            }

    monkeypatch.setattr(process_module, "WindowsJob", FakeJob)
    monkeypatch.setattr(process_module.subprocess, "Popen", lambda *_args, **_kwargs: FakeProc())
    monkeypatch.setattr(
        process_module,
        "capture_process_identity",
        lambda pid: ProcessIdentity(pid, 123456789 + pid, r"C:\Python313\python.exe"),
    )
    tree = WorkerTree(Path(process_module.__file__).with_name("worker_bootstrap.py"))

    def on_created(_pid, _job_name, _identity):
        state["persisted"] = True
        events.append("identity_persisted")

    def on_bound(_pid, _job_name, _identity, start_go):
        assert state["persisted"] is True
        assert state["attached"] is True
        events.append("bound")
        start_go()

    outcome = tree.run(
        python=model["python"],
        job_name="Local\\LocalAIArbiter-" + "b" * 32,
        envelope={
            "model": model,
            "operation": "echo",
            "payload": {"message": "test"},
            "adapter_sha256": "0" * 64,
            "diagnostic_context": {"enabled": False},
        },
        timeout=5,
        cancel=lambda: False,
        on_created=on_created,
        on_bound=on_bound,
    )
    assert outcome.reason == "completed"
    assert events.index("identity_persisted") < events.index("stdin_write")
    assert events.index("job_attached") < events.index("stdin_write")


def test_expected_worker_absence_requires_three_confirmations(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    recovery = FakeRecoveryController(
        RecoveryObservation("unknown", "job_missing_process_identity_unavailable"),
        WorkerSearchObservation("empty", "expected_worker_process_absent"),
    )
    coordinator = Coordinator(
        paths,
        recovery_controller=recovery,
        recovery_empty_confirmations=3,
        recovery_interval_seconds=0.01,
    )
    spec = _spec(
        coordinator.config["models"]["echo-model"]["python"],
        coordinator.worker.bootstrap,
    )
    ticket = _blocked_request(coordinator, spec)
    assert coordinator.reconcile(ticket)["released"] is False
    assert coordinator.reconcile(ticket)["released"] is False
    result = coordinator.reconcile(ticket)
    assert result["released"] is True
    assert coordinator.queue.get(ticket)["state"] == "ejected"
    assert recovery.expected_calls == 3


@pytest.mark.parametrize("state", ["active", "unknown"])
def test_reconcile_retains_slot_on_active_or_unknown(tmp_path: Path, state: str) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    recovery = FakeRecoveryController(
        RecoveryObservation(state, "synthetic_" + state, job_active_processes=1 if state == "active" else None)
    )
    coordinator = Coordinator(paths, recovery_controller=recovery)
    spec = _spec(
        coordinator.config["models"]["echo-model"]["python"],
        coordinator.worker.bootstrap,
    )
    ticket = _blocked_request(coordinator, spec)
    result = coordinator.reconcile(ticket)
    assert result["released"] is False
    assert coordinator.queue.get(ticket)["state"] == "blocked_recovery"
    assert coordinator.queue.lifecycle_holder()["holder_id"] == ticket
    evidence = coordinator.owner_status()["recovery"][ticket]
    assert evidence["observation"]["state"] == state


def test_dispatch_loop_automatically_reconciles_verified_empty(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    recovery = FakeRecoveryController(
        RecoveryObservation("empty", "job_empty_exact_process_absent", job_active_processes=0)
    )
    coordinator = Coordinator(
        paths,
        recovery_controller=recovery,
        recovery_interval_seconds=0.01,
    )
    spec = _spec(
        coordinator.config["models"]["echo-model"]["python"],
        coordinator.worker.bootstrap,
    )
    ticket = _blocked_request(coordinator, spec)
    coordinator.start()
    try:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and coordinator.queue.get(ticket)["state"] == "blocked_recovery":
            time.sleep(0.02)
        assert coordinator.queue.get(ticket)["state"] == "ejected"
        assert recovery.observe_calls >= 1
    finally:
        coordinator.close()


def test_owner_reconcile_route_releases_only_verified_empty(tmp_path: Path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="automatic")
    recovery = FakeRecoveryController(
        RecoveryObservation("empty", "job_empty_exact_process_absent", job_active_processes=0)
    )
    coordinator = Coordinator(
        paths,
        recovery_controller=recovery,
        recovery_interval_seconds=60.0,
    )
    spec = _spec(
        coordinator.config["models"]["echo-model"]["python"],
        coordinator.worker.bootstrap,
    )
    ticket = _blocked_request(coordinator, spec)
    coordinator._last_recovery_check[ticket] = time.monotonic()
    from cai_runtime.server import ServerGroup

    group = ServerGroup(coordinator)
    group.start()
    try:
        owner = OwnerControl(
            coordinator.secrets["owner_token"],
            endpoint=f"http://127.0.0.1:{coordinator.config['api']['owner_port']}",
        )
        result = owner.reconcile(ticket)
        assert result["http_status"] == 200
        assert result["released"] is True
        assert coordinator.queue.get(ticket)["state"] == "ejected"
        assert credential(first["credential_file"])["client_id"] == "client-one"
    finally:
        group.close()



def _native_observer(
    *,
    job_handle: object | None,
    active_count: int | None,
    process_handle: object | None,
    current_identity: ProcessIdentity | None,
    in_job: bool,
):
    observer = object.__new__(WindowsRecoveryObserver)
    events: list[tuple[str, object]] = []
    observer._open_job_handle = lambda _name, _access: job_handle
    observer._query_job_active_handle = lambda handle: (
        events.append(("query_job", handle)) or active_count
    )
    observer._open_process_handle = lambda _pid, _access: process_handle
    observer._process_identity_from_handle = lambda handle, _pid: (
        events.append(("identity", handle)) or current_identity
    )
    observer._process_in_job_handles = lambda process, job: (
        events.append(("membership", (process, job))) or in_job
    )
    observer._terminate_job_handle = lambda handle: events.append(
        ("terminate_job", handle)
    )
    observer._terminate_process_handle = lambda handle: events.append(
        ("terminate_process", handle)
    )
    observer._close_handle = lambda handle: events.append(("close", handle))
    return observer, events


def test_post_restart_job_termination_refuses_live_root_outside_job() -> None:
    identity = ProcessIdentity(100, 1000, r"C:\Python313\python.exe")
    observer, events = _native_observer(
        job_handle="job",
        active_count=1,
        process_handle="process",
        current_identity=identity,
        in_job=False,
    )
    result = observer.terminate("Local\\LocalAIArbiter-" + "c" * 32, identity)
    assert result.terminated is False
    assert result.reason_code == "exact_process_outside_active_job"
    assert not any(name == "terminate_job" for name, _value in events)


def test_post_restart_job_termination_allows_descendants_when_root_absent() -> None:
    identity = ProcessIdentity(101, 1001, r"C:\Python313\python.exe")
    observer, events = _native_observer(
        job_handle="job",
        active_count=2,
        process_handle=None,
        current_identity=None,
        in_job=False,
    )
    result = observer.terminate("Local\\LocalAIArbiter-" + "d" * 32, identity)
    assert result.terminated is True
    assert result.target == "job"
    assert ("terminate_job", "job") in events


def test_post_restart_job_termination_allows_pid_reuse_when_job_active() -> None:
    expected = ProcessIdentity(102, 1002, r"C:\Python313\python.exe")
    reused = ProcessIdentity(102, 9999, r"C:\Other\other.exe")
    observer, events = _native_observer(
        job_handle="job",
        active_count=1,
        process_handle="process",
        current_identity=reused,
        in_job=False,
    )
    result = observer.terminate("Local\\LocalAIArbiter-" + "e" * 32, expected)
    assert result.terminated is True
    assert result.reason_code == "active_job_descendants_terminated"
    assert ("terminate_job", "job") in events
    assert not any(name == "terminate_process" for name, _value in events)


def test_post_restart_process_termination_uses_same_verified_handle() -> None:
    identity = ProcessIdentity(103, 1003, r"C:\Python313\python.exe")
    observer, events = _native_observer(
        job_handle=None,
        active_count=None,
        process_handle="same-process-handle",
        current_identity=identity,
        in_job=False,
    )
    result = observer.terminate("Local\\LocalAIArbiter-" + "f" * 32, identity)
    assert result.terminated is True
    assert result.target == "process"
    assert ("identity", "same-process-handle") in events
    assert ("terminate_process", "same-process-handle") in events


def test_force_eject_after_restart_terminates_then_reobserves(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    recovery = FakeRecoveryController(
        RecoveryObservation("empty", "job_missing_exact_process_absent"),
        termination=FakeTermination(
            attempted=True,
            terminated=True,
            target="job",
            reason_code="active_job_descendants_terminated",
        ),
    )
    coordinator = Coordinator(paths, recovery_controller=recovery)
    spec = _spec(
        coordinator.config["models"]["echo-model"]["python"],
        coordinator.worker.bootstrap,
    )
    ticket = _blocked_request(coordinator, spec)
    result = coordinator.force_eject(ticket)
    assert result["ok"] is True
    assert result["released"] is True
    assert coordinator.queue.get(ticket)["state"] == "ejected"
    assert recovery.calls[:2] == ["terminate", "observe"]
    assert result["termination"]["target"] == "job"


def test_force_eject_after_restart_stays_blocked_when_postcheck_unknown(
    tmp_path: Path,
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    recovery = FakeRecoveryController(
        RecoveryObservation("unknown", "os_recovery_observation_failed"),
        WorkerSearchObservation("unknown", "worker_search_query_failed"),
        termination=FakeTermination(
            attempted=True,
            terminated=True,
            target="job",
            reason_code="active_job_descendants_terminated",
        ),
    )
    coordinator = Coordinator(paths, recovery_controller=recovery)
    spec = _spec(
        coordinator.config["models"]["echo-model"]["python"],
        coordinator.worker.bootstrap,
    )
    ticket = _blocked_request(coordinator, spec)
    result = coordinator.force_eject(ticket)
    assert result["ok"] is False
    assert result["released"] is False
    assert coordinator.queue.get(ticket)["state"] == "blocked_recovery"
    assert coordinator.queue.lifecycle_holder()["holder_id"] == ticket

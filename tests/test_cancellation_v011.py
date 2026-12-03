from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path

import pytest
from conftest import create_installation

from cai_runtime.coordinator import Coordinator
from cai_runtime.process import Outcome


def _submit(coordinator: Coordinator, label: str) -> str:
    result = coordinator.submit(
        "client-one",
        {
            "request_id": label + "-" + uuid.uuid4().hex,
            "model_id": "echo-model",
            "operation": "echo",
            "payload": {"message": label},
            "admission_mode": "queue",
        },
    )
    return result["ticket"]


def _wait_state(coordinator: Coordinator, ticket: str, expected: set[str], timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        current = coordinator.queue.get(ticket)
        if current["state"] in expected:
            return current
        if time.monotonic() >= deadline:
            raise AssertionError(f"state did not reach {expected}: {current}")
        time.sleep(0.01)


def test_cancel_queued_cleans_payload_immediately(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    ticket = _submit(coordinator, "queued-cancel")
    assert ticket in coordinator.payloads
    result = coordinator.cancel("client-one", ticket)
    assert result["state"] == "cancelled"
    assert ticket not in coordinator.payloads
    assert ticket not in coordinator.pending_nonces
    assert coordinator.queue.lifecycle_holder() is None


def test_cancel_awaiting_approval_releases_slot_and_cleans_memory(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="manual")
    coordinator = Coordinator(paths)
    coordinator.start()
    try:
        ticket = _submit(coordinator, "approval-cancel")
        _wait_state(coordinator, ticket, {"awaiting_approval"})
        assert ticket in coordinator.payloads
        assert ticket in coordinator.pending_nonces
        result = coordinator.cancel("client-one", ticket)
        assert result["state"] == "cancelled"
        assert result["reason"] == "client_cancelled"
        assert ticket not in coordinator.payloads
        assert ticket not in coordinator.pending_nonces
        assert coordinator.queue.lifecycle_holder() is None
        assert coordinator.queue.active() is None
    finally:
        coordinator.close()


def test_cancel_running_cleans_after_verified_worker_stop(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    ticket = _submit(coordinator, "running-cancel")
    claimed = coordinator.queue.claim_next(frozenset({ticket}))
    assert claimed is not None
    started = threading.Event()

    class CancellableWorker:
        bootstrap = coordinator.worker.bootstrap

        def run(self, **kwargs):
            identity = {
                "pid": 7777,
                "creation_time_100ns": 123456789,
                "image_path": coordinator.config["models"]["echo-model"]["python"],
            }
            kwargs["on_created"](7777, kwargs["job_name"], identity)
            kwargs["on_bound"](7777, kwargs["job_name"], identity, lambda: None)
            started.set()
            deadline = time.monotonic() + 3.0
            while not kwargs["cancel"]():
                if time.monotonic() >= deadline:
                    raise AssertionError("cancel flag was not observed")
                time.sleep(0.01)
            return Outcome(0, None, True, "client_cancelled")

        def wait_idle(self, _timeout):
            return True

        def force_eject(self, **_kwargs):
            return False

    coordinator.worker = CancellableWorker()
    thread = threading.Thread(target=coordinator._run_active, args=(claimed,))
    thread.start()
    assert started.wait(2.0)
    assert coordinator.queue.get(ticket)["state"] == "running"
    coordinator.cancel("client-one", ticket)
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    status = coordinator.queue.get(ticket)
    assert status["state"] == "cancelled"
    assert status["release_evidence_status"] == "verified_tree_empty"
    assert ticket not in coordinator.payloads
    assert ticket not in coordinator.pending_nonces
    assert coordinator.queue.lifecycle_holder() is None


def test_queued_expiry_cleans_payload_without_new_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    config["queue"]["max_wait_seconds"] = 1
    paths.config.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    coordinator = Coordinator(paths)
    monkeypatch.setattr(
        coordinator,
        "_capacity_ready",
        lambda _model: (False, "waiting_for_resource_policy"),
    )
    ticket = _submit(coordinator, "queued-expiry")
    coordinator.start()
    try:
        status = _wait_state(coordinator, ticket, {"expired"}, timeout=4.0)
        assert status["reason"] == "queue_timeout"
        deadline = time.monotonic() + 1.0
        while ticket in coordinator.payloads and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ticket not in coordinator.payloads
        assert ticket not in coordinator.pending_nonces
        assert coordinator.queue.lifecycle_holder() is None
    finally:
        coordinator.close()

from __future__ import annotations

from pathlib import Path

import pytest

from cai_runtime.queue import Queue, QueueError

DIGEST = "a" * 64
CONTRACT = "b" * 64


def enqueue(queue: Queue, client: str, request: str, *, digest: str = DIGEST):
    return queue.enqueue(
        client_id=client,
        request_id=request,
        model_id="echo-model",
        operation="echo",
        payload_digest=digest,
        contract_digest=CONTRACT,
        admission_mode="queue",
    )


def test_fifo_and_single_lifecycle_slot(tmp_path: Path) -> None:
    queue = Queue(tmp_path / "queue.sqlite3", max_pending=8, per_client=4)
    first, _ = enqueue(queue, "client-a", "request-a")
    second, _ = enqueue(queue, "client-b", "request-b")
    claimed = queue.claim_next(frozenset({first["ticket"]}))
    assert claimed["ticket"] == first["ticket"]
    assert queue.claim_next(frozenset({second["ticket"]})) is None
    queue.finish(first["ticket"], state="failed", reason="test_release", process_tree_empty=True)
    claimed = queue.claim_next(frozenset({second["ticket"]}))
    assert claimed["ticket"] == second["ticket"]
    queue.finish(second["ticket"], state="failed", reason="test_release", process_tree_empty=True)
    assert queue.active() is None
    assert queue.lifecycle_holder() is None


def test_idempotency_conflict_preserves_original_ticket(tmp_path: Path) -> None:
    queue = Queue(tmp_path / "queue.sqlite3")
    original, created = enqueue(queue, "client-a", "stable-request")
    repeated, repeated_created = enqueue(queue, "client-a", "stable-request")
    assert created is True
    assert repeated_created is False
    assert repeated["ticket"] == original["ticket"]
    with pytest.raises(QueueError, match="idempotency_conflict"):
        enqueue(queue, "client-a", "stable-request", digest="c" * 64)


def test_unverified_release_retains_holder(tmp_path: Path) -> None:
    queue = Queue(tmp_path / "queue.sqlite3")
    row, _ = enqueue(queue, "client-a", "request-a")
    claimed = queue.claim_next(frozenset({row["ticket"]}))
    queue.finish(claimed["ticket"], state="failed", reason="worker_failed", process_tree_empty=False)
    current = queue.get(claimed["ticket"])
    assert current["state"] == "blocked_recovery"
    assert current["resource_released"] == 0
    assert queue.lifecycle_holder()["holder_id"] == claimed["ticket"]


def test_per_client_limit_is_enforced(tmp_path: Path) -> None:
    queue = Queue(tmp_path / "queue.sqlite3", max_pending=4, per_client=1)
    enqueue(queue, "client-a", "request-a")
    with pytest.raises(QueueError, match="client_queue_full"):
        enqueue(queue, "client-a", "request-b")

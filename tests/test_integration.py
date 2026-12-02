from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import uuid

from conftest import create_installation, credential

from cai_runtime.client import Accepted, Client, OwnerControl
from cai_runtime.coordinator import Coordinator
from cai_runtime.server import ServerGroup


def resolver_for(record: dict, endpoint: str):
    def resolve(reference: str) -> dict[str, str]:
        if reference != record["credential_ref"]:
            raise KeyError(reference)
        return {"client_id": record["client_id"], "token": record["token"], "endpoint": endpoint}
    return resolve


def test_automatic_http_worker_execution_and_idempotency(tmp_path) -> None:
    paths, first, second = create_installation(tmp_path, approval="automatic", two_clients=True)
    first_record = credential(first["credential_file"])
    second_record = credential(second["credential_file"])
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        endpoint = f"http://127.0.0.1:{coordinator.config['api']['public_port']}"
        client = Client.connect(first_record["credential_ref"], credential_resolver=resolver_for(first_record, endpoint))
        request_id = "automatic-" + uuid.uuid4().hex
        first_submit = client.submit(request_id, "echo-model", "echo", {"message": "automatic-pass"})
        result = client.wait_result(first_submit["ticket"], timeout_seconds=30).status
        assert result["state"] == "completed"
        assert result["result"] == {"model_id": "echo-model", "echo": "automatic-pass"}
        assert result["release_evidence_status"] == "verified_tree_empty"
        repeated = client.submit(request_id, "echo-model", "echo", {"message": "automatic-pass"})
        assert repeated["ticket"] == first_submit["ticket"]
        conflict = client.submit(request_id, "echo-model", "echo", {"message": "changed"})
        assert conflict["http_status"] == 409
        assert conflict["reason_code"] == "idempotency_conflict"
        other = Client.connect(second_record["credential_ref"], credential_resolver=resolver_for(second_record, endpoint))
        hidden = other.status(first_submit["ticket"])
        assert hidden["http_status"] == 404
        assert coordinator.queue.active() is None
        assert coordinator.queue.lifecycle_holder() is None
    finally:
        group.close()


def test_manual_approval_and_denial(tmp_path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="manual")
    record = credential(first["credential_file"])
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        endpoint = f"http://127.0.0.1:{coordinator.config['api']['public_port']}"
        owner_endpoint = f"http://127.0.0.1:{coordinator.config['api']['owner_port']}"
        client = Client.connect(record["credential_ref"], credential_resolver=resolver_for(record, endpoint))
        owner = OwnerControl(coordinator.secrets["owner_token"], endpoint=owner_endpoint)
        accepted = client.submit_outcome("manual-" + uuid.uuid4().hex, "echo-model", "echo", {"message": "approved"})
        assert isinstance(accepted, Accepted)
        deadline = time.monotonic() + 10
        while coordinator.queue.get(accepted.ticket)["state"] != "awaiting_approval":
            if time.monotonic() >= deadline:
                raise AssertionError("approval state not reached")
            time.sleep(0.05)
        assert coordinator.worker.active() is None
        assert owner.approve(accepted.ticket)["decision"] == "approved"
        completed = client.wait_result(accepted.ticket, timeout_seconds=30).status
        assert completed["state"] == "completed"
        denied = client.submit_outcome("manual-" + uuid.uuid4().hex, "echo-model", "echo", {"message": "denied"})
        deadline = time.monotonic() + 10
        while coordinator.queue.get(denied.ticket)["state"] != "awaiting_approval":
            if time.monotonic() >= deadline:
                raise AssertionError("approval state not reached")
            time.sleep(0.05)
        assert owner.deny(denied.ticket)["decision"] == "denied"
        denied_status = client.wait_result(denied.ticket, timeout_seconds=10).status
        assert denied_status["state"] == "denied"
        assert coordinator.queue.lifecycle_holder() is None
    finally:
        group.close()


def test_public_catalog_requires_client_authentication(tmp_path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        url = f"http://127.0.0.1:{coordinator.config['api']['public_port']}/v2/catalog/models"
        try:
            urllib.request.urlopen(url, timeout=5)
        except urllib.error.HTTPError as exc:
            body = json.loads(exc.read())
            assert exc.code == 400 or exc.code == 401
            assert body["ok"] is False
        else:
            raise AssertionError("unauthenticated catalog unexpectedly succeeded")
    finally:
        group.close()


def test_manual_approval_timeout_releases_slot_without_new_work(tmp_path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="manual", approval_timeout=1)
    record = credential(first["credential_file"])
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        endpoint = f"http://127.0.0.1:{coordinator.config['api']['public_port']}"
        client = Client.connect(record["credential_ref"], credential_resolver=resolver_for(record, endpoint))
        accepted = client.submit_outcome("timeout-" + uuid.uuid4().hex, "echo-model", "echo", {"message": "timeout"})
        assert isinstance(accepted, Accepted)
        terminal = client.wait_result(accepted.ticket, timeout_seconds=10).status
        assert terminal["state"] == "denied"
        assert terminal["reason"] == "approval_timeout"
        assert terminal["release_evidence_status"] == "never_acquired"
        assert coordinator.queue.active() is None
        assert coordinator.queue.lifecycle_holder() is None
        assert coordinator.worker.active() is None
    finally:
        group.close()

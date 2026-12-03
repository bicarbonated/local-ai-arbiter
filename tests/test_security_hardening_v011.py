from __future__ import annotations

import hashlib
import json
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import create_installation

from cai_runtime import adapters
from cai_runtime import configuration as configuration_module
from cai_runtime.client import Client, ClientError, OwnerControl
from cai_runtime.coordinator import Coordinator
from cai_runtime.server import ServerGroup, _Server


def test_clients_reject_non_loopback_endpoints_before_sending_tokens() -> None:
    with pytest.raises(ValueError, match="endpoint_must_be_loopback_http"):
        Client("client-a", "a" * 64, endpoint="http://example.com:43113")
    with pytest.raises(ValueError, match="endpoint_must_be_loopback_http"):
        OwnerControl("b" * 64, endpoint="http://192.0.2.10:43110")


def test_private_acl_uses_absolute_system_icacls_and_current_process_sid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "secret.json"
    target.write_text("{}\n", encoding="utf-8")
    commands: list[list[str]] = []
    monkeypatch.setattr(configuration_module, "_current_user_sid", lambda: "S-1-5-21-1000")
    monkeypatch.setattr(
        configuration_module,
        "_system_executable",
        lambda name: Path("C:/Windows/System32") / name,
    )

    def run(command, **kwargs):
        del kwargs
        commands.append([str(item) for item in command])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(configuration_module.subprocess, "run", run)
    configuration_module.harden_private_file(target)
    configuration_module.harden_private_directory(tmp_path)

    assert len(commands) == 2
    assert all(
        Path(command[0]).is_absolute() and command[0].lower().endswith("icacls.exe")
        for command in commands
    )
    assert all(any("*S-1-5-21-1000" in item for item in command) for command in commands)
    assert any("(OI)(CI)F" in item for item in commands[1])


def test_http_server_exposes_bounded_concurrency_and_socket_timeout(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    server = _Server(
        ("127.0.0.1", 0),
        coordinator,
        role="public",
        socket_timeout_seconds=0.25,
        max_concurrent_requests=2,
    )
    try:
        assert server.socket_timeout_seconds == 0.25
        assert server.max_concurrent_requests == 2
        assert server.request_queue_size <= 64
    finally:
        server.server_close()
        coordinator.close()


def test_http_server_rejects_connections_beyond_concurrency_limit(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    server = _Server(
        ("127.0.0.1", 0),
        coordinator,
        role="public",
        max_concurrent_requests=1,
    )

    class FakeRequest:
        def __init__(self) -> None:
            self.response = bytearray()
            self.closed = False

        def sendall(self, value: bytes) -> None:
            self.response.extend(value)

        def close(self) -> None:
            self.closed = True

    request = FakeRequest()
    assert server._request_slots.acquire(blocking=False) is True
    try:
        server.process_request(request, ("127.0.0.1", 1))
        assert b"503 Service Unavailable" in request.response
        assert b'"reason_code":"server_busy"' in request.response
        assert request.closed is True
    finally:
        server._request_slots.release()
        server.server_close()
        coordinator.close()


def test_malformed_request_json_is_rejected_cleanly(tmp_path: Path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="automatic")
    credential = configuration_module.read_credential_file(Path(first["credential_file"]))
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        url = f"http://127.0.0.1:{coordinator.config['api']['public_port']}/v2/requests"
        request = urllib.request.Request(
            url,
            data=b"{not-json",
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-AI-Client": credential["client_id"],
                "X-AI-Protocol": "client-queue/1",
                "Authorization": "Bearer " + credential["token"],
            },
        )
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        assert caught.value.code == 400
        assert json.loads(caught.value.read())["reason_code"] == "request_json_invalid"
    finally:
        group.close()


def test_partial_request_body_times_out_with_408(tmp_path: Path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="automatic")
    credential = configuration_module.read_credential_file(Path(first["credential_file"]))
    coordinator = Coordinator(paths)
    server = _Server(
        ("127.0.0.1", 0),
        coordinator,
        role="public",
        socket_timeout_seconds=0.1,
        max_concurrent_requests=2,
    )
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    stream = socket.create_connection(server.server_address, timeout=5)
    try:
        request = (
            "POST /v2/requests HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{server.server_address[1]}\r\n"
            f"X-AI-Client: {credential['client_id']}\r\n"
            "X-AI-Protocol: client-queue/1\r\n"
            f"Authorization: Bearer {credential['token']}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 100\r\n"
            "Connection: close\r\n\r\n"
            "{}"
        ).encode("ascii")
        stream.sendall(request)
        response = bytearray()
        while True:
            chunk = stream.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        assert b"408 Request Timeout" in response
        assert b'"reason_code":"request_timeout"' in response
    finally:
        stream.close()
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
        coordinator.close()


def test_worker_script_executes_verified_bytes_not_reopened_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = tmp_path / "worker.py"
    safe = b"def run(model, payload):\n    return {'value': 'safe'}\n"
    tampered = "def run(model, payload):\n    return {'value': 'tampered'}\n"
    worker.write_bytes(safe)
    worker_record = {
        "path": str(worker.resolve()),
        "bytes": len(safe),
        "sha256": hashlib.sha256(safe).hexdigest(),
    }
    artifact_record = {**worker_record, "role": "worker"}
    model = {
        "adapter": "registered_python",
        "model_id": "test-model",
        "operations": ["echo"],
        "worker_script": worker_record,
        "artifacts": [artifact_record],
    }
    original = adapters._module_from_verified_source

    def replace_before_execution(name: str, location: Path, raw: bytes):
        location.write_text(tampered, encoding="utf-8")
        return original(name, location, raw)

    monkeypatch.setattr(adapters, "_module_from_verified_source", replace_before_execution)
    assert adapters.run(model, "echo", {}) == {"value": "safe"}
    assert worker.read_text(encoding="utf-8") == tampered


def test_public_and_owner_tokens_are_not_interchangeable(tmp_path: Path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="automatic")
    credential = configuration_module.read_credential_file(Path(first["credential_file"]))
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        public_endpoint = f"http://127.0.0.1:{coordinator.config['api']['public_port']}"
        owner_endpoint = f"http://127.0.0.1:{coordinator.config['api']['owner_port']}"
        client_token_on_owner = OwnerControl(credential["token"], endpoint=owner_endpoint)
        owner_token_on_public = Client(
            credential["client_id"],
            coordinator.secrets["owner_token"],
            endpoint=public_endpoint,
        )
        client_on_owner_port = Client(
            credential["client_id"],
            credential["token"],
            endpoint=owner_endpoint,
        )

        assert client_token_on_owner.status()["http_status"] == 401
        assert owner_token_on_public.catalog_models()["http_status"] == 401
        assert client_on_owner_port.catalog_models()["http_status"] == 401
    finally:
        group.close()


def test_connect_rejects_owner_port_even_with_valid_client_credential(tmp_path: Path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="automatic")
    record = configuration_module.read_credential_file(Path(first["credential_file"]))
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        owner_endpoint = f"http://127.0.0.1:{coordinator.config['api']['owner_port']}"

        def resolver(_reference: str) -> dict[str, str]:
            return {**record, "endpoint": owner_endpoint}

        with pytest.raises(ClientError, match="client_connect_rejected"):
            Client.connect(first["credential_ref"], credential_resolver=resolver)
    finally:
        group.close()
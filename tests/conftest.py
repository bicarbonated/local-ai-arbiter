from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from cai_runtime.configuration import add_client, add_model, initialize
from cai_runtime.paths import AppPaths

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as stream:
        stream.bind(("127.0.0.1", 0))
        return int(stream.getsockname()[1])


def create_installation(tmp_path: Path, *, approval: str = "automatic", two_clients: bool = False, approval_timeout: int = 120):
    paths = AppPaths.from_home(tmp_path / "installation")
    initialize(paths)
    add_model(paths, ROOT / "examples" / "echo_model.json")
    first = add_client(
        paths,
        client_id="client-one",
        display_name="Client one",
        model_id="echo-model",
        operation="echo",
    )
    second = None
    if two_clients:
        second = add_client(
            paths,
            client_id="client-two",
            display_name="Client two",
            model_id="echo-model",
            operation="echo",
        )
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    config["approval"]["mode"] = approval
    config["queue"]["approval_timeout_seconds"] = approval_timeout
    config["api"]["public_port"] = free_port()
    config["api"]["owner_port"] = free_port()
    paths.config.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return paths, first, second


def credential(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


@pytest.fixture
def installation(tmp_path: Path):
    return create_installation(tmp_path)

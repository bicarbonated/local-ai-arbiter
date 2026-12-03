from __future__ import annotations

import copy
import hashlib
import json
import logging
import time
from pathlib import Path

import pytest
from conftest import create_installation

from cai_runtime import cli as cli_module
from cai_runtime import configuration as configuration_module
from cai_runtime import coordinator as coordinator_module
from cai_runtime.configuration import ConfigurationError, load_installation
from cai_runtime.coordinator import Coordinator
from cai_runtime.resources import ResourceError, ResourceSnapshot


def _snapshot(*, available_ram: int, total_ram: int = 64 * 1024**3, free_vram: int | None = 8 * 1024**3, total_vram: int | None = 16 * 1024**3) -> ResourceSnapshot:
    return ResourceSnapshot(
        logical_processors=32,
        total_ram_bytes=total_ram,
        available_ram_bytes=available_ram,
        gpu_name="Test GPU",
        total_vram_bytes=total_vram,
        free_vram_bytes=free_vram,
    )


def test_capacity_ready_returns_legal_ram_wait_reason(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    model = copy.deepcopy(coordinator.config["models"]["echo-model"])
    monkeypatch.setattr(coordinator_module, "probe_resource_snapshot", lambda: _snapshot(available_ram=0))
    assert coordinator._capacity_ready(model) == (False, "waiting_for_ram_capacity")


def test_capacity_ready_returns_legal_vram_wait_reason(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    model = copy.deepcopy(coordinator.config["models"]["echo-model"])
    model["device"] = "cuda"
    profile = model["resource_profile"]
    profile["gpu_required"] = True
    profile["vram_budget_bytes"] = 1024**3
    profile["minimum_free_vram_bytes"] = 2 * 1024**3
    profile["vram_enforcement"] = "queue_until_minimum_free_vram"
    monkeypatch.setattr(coordinator_module, "probe_resource_snapshot", lambda: _snapshot(available_ram=32 * 1024**3, free_vram=0))
    assert coordinator._capacity_ready(model) == (False, "waiting_for_vram_capacity")


def test_capacity_ready_maps_probe_failure_to_legal_reason(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    model = copy.deepcopy(coordinator.config["models"]["echo-model"])
    monkeypatch.setattr(coordinator_module, "probe_resource_snapshot", lambda: _snapshot(available_ram=32 * 1024**3))

    def fail(*_args, **_kwargs):
        raise ResourceError("gpu_probe_unavailable")

    monkeypatch.setattr(coordinator_module, "check_resource_availability", fail)
    assert coordinator._capacity_ready(model) == (False, "waiting_for_resource_probe")


def test_dispatch_loop_logs_unhandled_iteration_error(tmp_path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)

    def fail_active():
        raise RuntimeError("synthetic_dispatch_failure")

    monkeypatch.setattr(coordinator.queue, "active", fail_active)
    caplog.set_level(logging.ERROR)
    coordinator.start()
    try:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not any("Dispatcher iteration failed" in record.message for record in caplog.records):
            time.sleep(0.02)
        assert any("Dispatcher iteration failed" in record.message for record in caplog.records)
    finally:
        coordinator.close()



def test_fast_load_installation_does_not_read_artifact_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    artifact = Path(config["models"]["echo-model"]["artifacts"][0]["path"])
    original = Path.read_bytes

    def guarded_read_bytes(path: Path):
        if path.resolve() == artifact.resolve():
            raise AssertionError("artifact content read during fast installation load")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", guarded_read_bytes)
    loaded, _ = load_installation(paths)
    assert loaded["models"]["echo-model"]["model_id"] == "echo-model"


def test_fast_load_installation_accepts_same_size_content_change(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    model = config["models"]["echo-model"]
    source = Path(model["artifacts"][0]["path"])
    private = tmp_path / "private-artifact.bin"
    raw = source.read_bytes()
    private.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    for record in [model["worker_script"], *model["artifacts"]]:
        record["path"] = str(private.resolve())
        record["bytes"] = len(raw)
        record["sha256"] = digest
    paths.config.write_text(json.dumps(config), encoding="utf-8")
    changed = bytearray(raw)
    changed[0] ^= 1
    private.write_bytes(changed)
    loaded, _ = load_installation(paths)
    assert loaded["models"]["echo-model"]["worker_script"]["sha256"] == digest


def test_fast_load_installation_rejects_invalid_artifact_metadata(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    config["models"]["echo-model"]["artifacts"][0]["bytes"] = 0
    paths.config.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="artifact_identity_invalid"):
        load_installation(paths)


def test_owner_control_context_ignores_model_artifact_availability(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    model = config["models"]["echo-model"]
    missing = str((tmp_path / "missing-model-artifact.bin").resolve())
    model["worker_script"]["path"] = missing
    for record in model["artifacts"]:
        record["path"] = missing
    paths.config.write_text(json.dumps(config), encoding="utf-8")
    context = configuration_module.load_owner_control_context(paths)
    assert context == {
        "host": "127.0.0.1",
        "owner_port": config["api"]["owner_port"],
        "owner_token": json.loads(paths.secrets.read_text(encoding="utf-8"))[
            "owner_token"
        ],
    }


def test_cli_owner_uses_owner_context_not_full_installation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")

    def forbidden_full_load(_paths):
        raise AssertionError("owner command invoked full installation load")

    monkeypatch.setattr(cli_module, "load_installation", forbidden_full_load)
    control = cli_module.owner(paths)
    assert control.endpoint.endswith(str(json.loads(paths.config.read_text())["api"]["owner_port"]))

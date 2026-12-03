from __future__ import annotations

import copy
import logging
import time

import pytest
from conftest import create_installation

from cai_runtime import coordinator as coordinator_module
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

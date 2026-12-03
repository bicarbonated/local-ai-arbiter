from __future__ import annotations

import copy
import sqlite3
import time
import uuid
from pathlib import Path

import pytest
from conftest import create_installation

from cai_runtime import configuration as configuration_module
from cai_runtime import coordinator as coordinator_module
from cai_runtime.configuration import initialize, load_installation
from cai_runtime.coordinator import Coordinator
from cai_runtime.paths import AppPaths
from cai_runtime.resources import ResourceError


def test_configuration_rollback_retries_after_crash_mid_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    before_config = paths.config.read_bytes()
    before_secrets = paths.secrets.read_bytes()
    config, secrets_value = load_installation(paths)
    changed = copy.deepcopy(config)
    changed["approval"] = {"mode": "automatic"}

    original_replace = configuration_module._replace_transaction_file
    commit_calls = 0

    def crash_after_first_commit(source: Path, target: Path) -> None:
        nonlocal commit_calls
        commit_calls += 1
        original_replace(source, target)
        if commit_calls == 1:
            raise SystemExit("simulated_commit_crash")

    monkeypatch.setattr(
        configuration_module, "_replace_transaction_file", crash_after_first_commit
    )
    with pytest.raises(SystemExit, match="simulated_commit_crash"):
        configuration_module._transactional_write(
            paths,
            [(paths.config, changed, False), (paths.secrets, secrets_value, True)],
        )

    monkeypatch.setattr(
        configuration_module, "_replace_transaction_file", original_replace
    )
    rollback_calls = 0

    def crash_after_first_restore(source: Path, target: Path) -> None:
        nonlocal rollback_calls
        rollback_calls += 1
        original_replace(source, target)
        if rollback_calls == 1:
            raise SystemExit("simulated_rollback_crash")

    monkeypatch.setattr(
        configuration_module, "_replace_transaction_file", crash_after_first_restore
    )
    with pytest.raises(SystemExit, match="simulated_rollback_crash"):
        configuration_module._recover_configuration_transaction(paths)

    monkeypatch.setattr(
        configuration_module, "_replace_transaction_file", original_replace
    )
    recovered_config, recovered_secrets = load_installation(paths)
    assert paths.config.read_bytes() == before_config
    assert paths.secrets.read_bytes() == before_secrets
    assert recovered_config["approval"] == {"mode": "manual"}
    assert recovered_secrets == secrets_value
    assert not configuration_module._transaction_journal(paths).exists()


def test_capacity_probe_failure_becomes_resource_probe_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    model = copy.deepcopy(coordinator.config["models"]["echo-model"])

    def fail_probe():
        raise ResourceError("ram_probe_failed")

    monkeypatch.setattr(coordinator_module, "probe_resource_snapshot", fail_probe)
    assert coordinator._capacity_ready(model) == (
        False,
        "waiting_for_resource_probe",
    )


def test_submit_sweeps_payload_expired_inside_enqueue(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    coordinator = Coordinator(paths)
    try:
        old = coordinator.submit(
            "client-one",
            {
                "request_id": "old-" + uuid.uuid4().hex,
                "model_id": "echo-model",
                "operation": "echo",
                "payload": {"message": "old"},
                "admission_mode": "queue",
            },
        )
        old_ticket = old["ticket"]
        assert old_ticket in coordinator.payloads
        with sqlite3.connect(coordinator.queue.database) as database:
            database.execute(
                "UPDATE requests SET deadline=? WHERE ticket=?",
                (time.time() - 1.0, old_ticket),
            )
            database.commit()

        coordinator.submit(
            "client-one",
            {
                "request_id": "new-" + uuid.uuid4().hex,
                "model_id": "echo-model",
                "operation": "echo",
                "payload": {"message": "new"},
                "admission_mode": "queue",
            },
        )

        assert coordinator.queue.get_internal(old_ticket)["state"] == "expired"
        assert old_ticket not in coordinator.payloads
        assert old_ticket not in coordinator.pending_nonces
    finally:
        coordinator.close()
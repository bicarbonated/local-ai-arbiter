from __future__ import annotations

import copy
import hashlib
import json
import uuid
from pathlib import Path

import pytest
from conftest import create_installation, credential

from cai_runtime import cli as cli_module
from cai_runtime import configuration as configuration_module
from cai_runtime.client import Client
from cai_runtime.coordinator import Coordinator
from cai_runtime.process import Outcome
from cai_runtime.server import ServerGroup


def _resolver(record: dict, endpoint: str):
    def resolve(reference: str) -> dict[str, str]:
        assert reference == record["credential_ref"]
        return {
            "client_id": record["client_id"],
            "token": record["token"],
            "endpoint": endpoint,
        }

    return resolve


def _private_model_files(paths, tmp_path: Path) -> Path:
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    model = config["models"]["echo-model"]
    source = Path(model["worker_script"]["path"])
    private = tmp_path / "private-worker.py"
    private.write_bytes(source.read_bytes())
    worker = configuration_module.file_record(private)
    model["worker_script"] = worker
    model["artifacts"] = [{**worker, "role": "worker"}]
    paths.config.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return private


def test_file_record_hashes_stream_without_path_read_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = tmp_path / "large-artifact.bin"
    artifact.write_bytes((b"local-ai-arbiter" * 131072) + b"end")
    expected = hashlib.sha256(artifact.read_bytes()).hexdigest()
    original = Path.read_bytes

    def guarded(path: Path):
        if path.resolve() == artifact.resolve():
            raise AssertionError("file_record used Path.read_bytes")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", guarded)
    record = configuration_module.file_record(artifact)
    assert record["bytes"] == artifact.stat().st_size
    assert record["sha256"] == expected


def test_preflight_model_adds_transient_stats_and_deduplicates_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    config, _ = configuration_module.load_installation(paths)
    model = copy.deepcopy(config["models"]["echo-model"])
    marker = tmp_path / "runtime-marker.txt"
    marker.write_text("marker\n", encoding="utf-8")
    model["runtime_package_markers"] = [configuration_module.file_record(marker)]
    original_verify = configuration_module.verify_artifact_record
    calls: list[str] = []

    def counted(record, *, role_required=False):
        calls.append(str(record["path"]).casefold())
        return original_verify(record, role_required=role_required)

    monkeypatch.setattr(configuration_module, "verify_artifact_record", counted)
    snapshot = configuration_module.preflight_model(model)
    assert "_verified_stat" not in model["worker_script"]
    assert all("_verified_stat" not in record for record in model["artifacts"])
    assert all("_verified_stat" not in record for record in model["runtime_package_markers"])
    assert isinstance(snapshot["worker_script"]["_verified_stat"], dict)
    assert all(isinstance(record["_verified_stat"], dict) for record in snapshot["artifacts"])
    assert all(
        isinstance(record["_verified_stat"], dict)
        for record in snapshot["runtime_package_markers"]
    )
    assert len(calls) == 2


def test_validate_verify_artifacts_rejects_same_size_change(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    private = _private_model_files(paths, tmp_path)
    raw = bytearray(private.read_bytes())
    raw[-1] ^= 1
    private.write_bytes(raw)
    configuration_module.load_installation(paths)
    with pytest.raises(configuration_module.ConfigurationError, match="artifact_identity_changed"):
        configuration_module.load_installation(paths, verify_artifacts=True)


def test_cli_validate_verify_artifacts_requests_deep_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    observed: list[bool] = []
    original = cli_module.load_installation

    def wrapped(local_paths, *, verify_artifacts=False):
        observed.append(verify_artifacts)
        return original(local_paths, verify_artifacts=verify_artifacts)

    monkeypatch.setattr(cli_module, "load_installation", wrapped)
    assert cli_module.run(["--home", str(paths.home), "validate", "--verify-artifacts"]) == 0
    assert observed == [True]


def test_runtime_package_marker_executes_after_preflight(tmp_path: Path) -> None:
    paths, first, _ = create_installation(tmp_path, approval="automatic")
    marker = tmp_path / "runtime-marker.txt"
    marker.write_text("marker\n", encoding="utf-8")
    config = json.loads(paths.config.read_text(encoding="utf-8"))
    config["models"]["echo-model"]["runtime_package_markers"] = [
        configuration_module.file_record(marker)
    ]
    paths.config.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    record = credential(first["credential_file"])
    coordinator = Coordinator(paths)
    group = ServerGroup(coordinator)
    group.start()
    try:
        endpoint = f"http://127.0.0.1:{coordinator.config['api']['public_port']}"
        client = Client.connect(
            record["credential_ref"], credential_resolver=_resolver(record, endpoint)
        )
        submitted = client.submit(
            "marker-" + uuid.uuid4().hex,
            "echo-model",
            "echo",
            {"message": "marker-pass"},
        )
        result = client.wait_result(submitted["ticket"], timeout_seconds=30).status
        assert result["state"] == "completed"
        assert result["result"]["echo"] == "marker-pass"
    finally:
        group.close()


def test_changed_artifact_is_rejected_before_worker_run(tmp_path: Path) -> None:
    paths, _, _ = create_installation(tmp_path, approval="automatic")
    private = _private_model_files(paths, tmp_path)
    coordinator = Coordinator(paths)
    submitted = coordinator.submit(
        "client-one",
        {
            "request_id": "changed-" + uuid.uuid4().hex,
            "model_id": "echo-model",
            "operation": "echo",
            "payload": {"message": "must-not-run"},
            "admission_mode": "queue",
        },
    )
    claimed = coordinator.queue.claim_next(frozenset({submitted["ticket"]}))
    assert claimed is not None
    raw = bytearray(private.read_bytes())
    raw[0] ^= 1
    private.write_bytes(raw)
    called = {"run": False}

    class ForbiddenWorker:
        bootstrap = coordinator.worker.bootstrap

        def run(self, **_kwargs):
            called["run"] = True
            return Outcome(0, {"ok": True}, True, "completed")

        def wait_idle(self, _timeout):
            return True

        def force_eject(self, **_kwargs):
            return False

    coordinator.worker = ForbiddenWorker()
    coordinator._run_active(claimed)
    status = coordinator.queue.get(submitted["ticket"])
    assert called["run"] is False
    assert status["state"] == "failed"
    assert status["reason"] == "artifact_identity_changed"
    assert coordinator.queue.lifecycle_holder() is None

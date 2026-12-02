from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from cai_runtime import configuration as configuration_module
from cai_runtime.configuration import (
    ConfigurationError,
    add_client,
    add_model,
    disable_client,
    initialize,
    load_installation,
    read_credential_file,
)
from cai_runtime.paths import HOME_ENV, AppPaths, default_home

ROOT = Path(__file__).resolve().parents[1]


def test_initialize_creates_empty_installation(tmp_path: Path) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    result = initialize(paths)
    config, secrets = load_installation(paths)
    assert result["catalog_empty"] is True
    assert config["models"] == {}
    assert config["clients"] == {}
    assert len(secrets["owner_token"]) == 64
    assert paths.secrets.is_file()


def test_model_client_and_disable_round_trip(tmp_path: Path) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    model = add_model(paths, ROOT / "examples" / "echo_model.json")
    result = add_client(
        paths,
        client_id="demo-client",
        display_name="Demo client",
        model_id=model["model_id"],
        operation="echo",
    )
    public = read_credential_file(Path(result["credential_file"]))
    config, secrets = load_installation(paths)
    assert public["client_id"] == "demo-client"
    assert len(public["token"]) == 64
    assert config["models"]["echo-model"]["device"] == "cpu"
    assert config["models"]["echo-model"]["resource_profile"]["measurement_status"] == "unmeasured"
    assert config["clients"]["demo-client"]["credential_ref"] == result["credential_ref"]
    assert result["credential_ref"] in secrets["client_credentials"]
    disabled = disable_client(paths, "demo-client")
    config, secrets = load_installation(paths)
    assert disabled == {"client_id": "demo-client", "active": False}
    assert config["clients"]["demo-client"]["active"] is False
    assert result["credential_ref"] not in secrets["client_credentials"]


def test_duplicate_and_out_of_scope_registration_fail_closed(tmp_path: Path) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    add_model(paths, ROOT / "examples" / "echo_model.json")
    with pytest.raises(ConfigurationError, match="model_already_exists"):
        add_model(paths, ROOT / "examples" / "echo_model.json")
    with pytest.raises(ConfigurationError, match="client_binding_invalid"):
        add_client(paths, client_id="bad", display_name="Bad", model_id="echo-model", operation="chat")


def test_secrets_are_not_written_to_runtime_config(tmp_path: Path) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    add_model(paths, ROOT / "examples" / "echo_model.json")
    add_client(paths, client_id="demo", display_name="Demo", model_id="echo-model", operation="echo")
    config_text = paths.config.read_text(encoding="utf-8")
    secrets = json.loads(paths.secrets.read_text(encoding="utf-8"))
    assert secrets["owner_token"] not in config_text
    for record in secrets["client_credentials"].values():
        assert record["token"] not in config_text


def test_initialize_never_overwrites_existing_state(tmp_path: Path) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    before = {path: path.read_bytes() for path in (paths.config, paths.secrets, paths.home / "installation.json")}
    with pytest.raises(ConfigurationError, match="installation_already_exists"):
        initialize(paths)
    assert {path: path.read_bytes() for path in before} == before


def test_windows_default_home_is_per_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(HOME_ENV, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert default_home() == (tmp_path / "local" / "LocalAIArbiter").resolve()



def test_private_atomic_write_failure_preserves_existing_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "secrets.json"
    target.write_text('{"old":true}\n', encoding="utf-8")
    before = target.read_bytes()

    def fail_hardening(path: Path) -> None:
        assert path.parent == target.parent
        assert path != target
        raise ConfigurationError("private_acl_hardening_failed")

    monkeypatch.setattr(configuration_module, "harden_private_file", fail_hardening)
    with pytest.raises(ConfigurationError, match="private_acl_hardening_failed"):
        configuration_module._atomic_write(target, {"new": True}, private=True)
    assert target.read_bytes() == before
    assert list(tmp_path.glob("secrets.json.*.tmp")) == []


def test_multi_operation_model_registration_has_consistent_execution_unit(tmp_path: Path) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    declaration = json.loads((ROOT / "examples" / "echo_model.json").read_text(encoding="utf-8"))
    declaration["model_id"] = "multi-model"
    declaration["operations"] = ["echo", "echo_secondary"]
    declaration_path = tmp_path / "multi-model.json"
    declaration["worker_script"] = str((ROOT / "examples" / "echo_worker.py").resolve())
    declaration_path.write_text(json.dumps(declaration), encoding="utf-8")
    model = add_model(paths, declaration_path)
    assert model["resource_profile"]["execution_unit"] == "multi-model:echo+echo_secondary"
    config, _ = load_installation(paths)
    assert config["models"]["multi-model"]["operations"] == ["echo", "echo_secondary"]


def test_model_registration_rejects_symlinked_worker(tmp_path: Path) -> None:
    worker = tmp_path / "worker.py"
    worker.write_text("def run(model, payload):\n    return {}\n", encoding="utf-8")
    linked = tmp_path / "linked-worker.py"
    try:
        os.symlink(worker, linked)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable for this account")
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    declaration = {
        "model_id": "linked-model",
        "display_name": "Linked model",
        "device": "cpu",
        "operations": ["echo"],
        "worker_script": str(linked),
    }
    declaration_path = tmp_path / "linked-model.json"
    declaration_path.write_text(json.dumps(declaration), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="worker_script_invalid"):
        add_model(paths, declaration_path)

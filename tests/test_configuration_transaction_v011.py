from __future__ import annotations

from pathlib import Path

import pytest

from cai_runtime import configuration as configuration_module
from cai_runtime.configuration import ConfigurationError, add_client, add_model, disable_client, initialize
from cai_runtime.paths import AppPaths

ROOT = Path(__file__).resolve().parents[1]


def _fail_second_atomic_write(monkeypatch: pytest.MonkeyPatch) -> None:
    original = configuration_module._atomic_write
    calls = 0

    def fail_second(path: Path, value: object, *, private: bool = False) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ConfigurationError("simulated_second_write_failure")
        original(path, value, private=private)

    monkeypatch.setattr(configuration_module, "_atomic_write", fail_second)


def test_add_client_rolls_back_all_files_when_second_commit_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    add_model(paths, ROOT / "examples" / "echo_model.json")
    before_config = paths.config.read_bytes()
    before_secrets = paths.secrets.read_bytes()
    credential = paths.credentials / "transaction-client.json"
    _fail_second_atomic_write(monkeypatch)

    with pytest.raises(ConfigurationError, match="simulated_second_write_failure"):
        add_client(
            paths,
            client_id="transaction-client",
            display_name="Transaction client",
            model_id="echo-model",
            operation="echo",
        )

    assert paths.config.read_bytes() == before_config
    assert paths.secrets.read_bytes() == before_secrets
    assert not credential.exists()


def test_disable_client_rolls_back_config_when_secrets_commit_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    add_model(paths, ROOT / "examples" / "echo_model.json")
    add_client(paths, client_id="transaction-client", display_name="Transaction client", model_id="echo-model", operation="echo")
    before_config = paths.config.read_bytes()
    before_secrets = paths.secrets.read_bytes()
    _fail_second_atomic_write(monkeypatch)

    with pytest.raises(ConfigurationError, match="simulated_second_write_failure"):
        disable_client(paths, "transaction-client")

    assert paths.config.read_bytes() == before_config
    assert paths.secrets.read_bytes() == before_secrets

def test_add_client_rolls_back_after_partial_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    add_model(paths, ROOT / "examples" / "echo_model.json")
    before_config = paths.config.read_bytes()
    before_secrets = paths.secrets.read_bytes()
    original = configuration_module._replace_transaction_file
    calls = 0

    def fail_second_commit(source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated_commit_failure")
        original(source, target)

    monkeypatch.setattr(configuration_module, "_replace_transaction_file", fail_second_commit)
    with pytest.raises(ConfigurationError, match="configuration_transaction_failed"):
        add_client(paths, client_id="partial-client", display_name="Partial client", model_id="echo-model", operation="echo")

    assert paths.config.read_bytes() == before_config
    assert paths.secrets.read_bytes() == before_secrets
    assert not (paths.credentials / "partial-client.json").exists()
    assert not configuration_module._transaction_journal(paths).exists()


def test_load_installation_rolls_back_prepared_transaction_after_simulated_crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = AppPaths.from_home(tmp_path / "home")
    initialize(paths)
    before_config = paths.config.read_bytes()
    before_secrets = paths.secrets.read_bytes()
    config, secrets_value = configuration_module.load_installation(paths)
    changed = dict(config)
    changed["approval"] = {"mode": "automatic"}
    original = configuration_module._replace_transaction_file
    calls = 0

    def crash_after_first_commit(source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        original(source, target)
        if calls == 1:
            raise SystemExit("simulated_process_crash")

    monkeypatch.setattr(configuration_module, "_replace_transaction_file", crash_after_first_commit)
    with pytest.raises(SystemExit, match="simulated_process_crash"):
        configuration_module._transactional_write(
            paths,
            [(paths.config, changed, False), (paths.secrets, secrets_value, True)],
        )

    assert paths.config.read_bytes() != before_config
    recovered_config, recovered_secrets = configuration_module.load_installation(paths)
    assert paths.config.read_bytes() == before_config
    assert paths.secrets.read_bytes() == before_secrets
    assert recovered_config["approval"] == {"mode": "manual"}
    assert recovered_secrets == secrets_value
    assert not configuration_module._transaction_journal(paths).exists()

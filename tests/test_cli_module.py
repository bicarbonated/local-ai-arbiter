from __future__ import annotations

import subprocess
import sys


def test_cli_module_help_runs() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "cai_runtime.cli", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0
    assert "local-ai-arbiter" in completed.stdout
    assert "init" in completed.stdout

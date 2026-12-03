from __future__ import annotations

import hashlib
import os
import sys
import uuid
from pathlib import Path

import pytest

from cai_runtime.process import WorkerTree

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Job Object acceptance")


def _model() -> dict:
    return {
        "device": "cpu",
        "resource_profile": {
            "max_cpu_threads": 1,
            "job_memory_limit_bytes": 512 * 1024 * 1024,
        },
    }


def _run_bootstrap(tmp_path: Path, source: str, *, timeout: float):
    bootstrap = tmp_path / "bootstrap.py"
    bootstrap.write_text(source, encoding="utf-8")
    tree = WorkerTree(bootstrap)
    envelope = {
        "model": _model(),
        "operation": "test",
        "payload": {},
        "adapter_sha256": hashlib.sha256(b"unused").hexdigest(),
        "diagnostic_context": {"enabled": False},
    }
    return tree.run(
        python=sys.executable,
        job_name="Local\\LocalAIArbiter-" + uuid.uuid4().hex,
        envelope=envelope,
        timeout=timeout,
        cancel=lambda: False,
        on_bound=lambda _pid, _name, _identity, start_go: start_go(),
    )


def test_worker_timeout_terminates_tree_and_reports_reason(tmp_path: Path) -> None:
    outcome = _run_bootstrap(
        tmp_path,
        "import sys,time\nsys.stdin.buffer.read()\ntime.sleep(30)\n",
        timeout=0.15,
    )
    assert outcome.reason == "execution_timeout"
    assert outcome.tree_empty is True


def test_worker_stdout_overflow_terminates_tree_and_reports_reason(tmp_path: Path) -> None:
    outcome = _run_bootstrap(
        tmp_path,
        "import sys,time\nsys.stdin.buffer.read()\nsys.stdout.buffer.write(b'x'*(5*1024*1024))\nsys.stdout.buffer.flush()\ntime.sleep(30)\n",
        timeout=10,
    )
    assert outcome.reason == "worker_output_limit"
    assert outcome.tree_empty is True


def test_worker_malformed_result_is_rejected(tmp_path: Path) -> None:
    outcome = _run_bootstrap(
        tmp_path,
        "import sys\nsys.stdin.buffer.read()\nprint('LAA_RESULT_V1:{bad-json', flush=True)\n",
        timeout=5,
    )
    assert outcome.reason == "invalid_worker_result"
    assert outcome.result is None
    assert outcome.tree_empty is True
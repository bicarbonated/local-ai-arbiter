from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "build_release_manifest.py"


def _git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *arguments],
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def _repository(tmp_path: Path) -> Path:
    root = tmp_path / "repository"
    root.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(root)], check=True, capture_output=True)
    _git(root, "config", "user.name", "Release Test")
    _git(root, "config", "user.email", "release@example.invalid")
    (root / "pyproject.toml").write_text(
        """[project]\nname = \"fixture-project\"\nversion = \"1.2.3\"\nlicense = \"Apache-2.0\"\nrequires-python = \">=3.11\"\n""",
        encoding="utf-8",
    )
    (root / "payload.txt").write_text("payload\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "fixture")
    return root


def _run(root: Path, output: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--root",
            str(root),
            "--output",
            str(output),
            "--tag",
            "v1.2.3",
            "--commit",
            "HEAD",
            *extra,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def test_release_manifest_binds_exact_commit_without_modifying_source_tree(tmp_path: Path) -> None:
    root = _repository(tmp_path)
    output = tmp_path / "release" / "RELEASE_MANIFEST.json"
    completed = _run(root, output)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert manifest["schema"] == "local-ai-arbiter-release-manifest-v2"
    assert manifest["tag"] == "v1.2.3"
    assert manifest["tag_verified"] is False
    assert manifest["commit"] == _git(root, "rev-parse", "HEAD")
    assert manifest["tree"] == _git(root, "rev-parse", "HEAD^{tree}")
    assert [item["path"] for item in manifest["files"]] == ["payload.txt", "pyproject.toml"]
    assert all(len(item["sha256"]) == 64 for item in manifest["files"])
    canonical = json.dumps(manifest["files"], ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert manifest["aggregate_sha256"] == hashlib.sha256(canonical).hexdigest()
    assert _git(root, "status", "--porcelain=v1", "--untracked-files=all") == ""


def test_release_manifest_requires_tag_when_requested(tmp_path: Path) -> None:
    root = _repository(tmp_path)
    output = tmp_path / "manifest.json"
    missing = _run(root, output, "--require-tag")
    assert missing.returncode == 2
    assert json.loads(missing.stdout)["reason_code"] == "release_tag_missing"
    _git(root, "tag", "v1.2.3")
    completed = _run(root, output, "--require-tag")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert json.loads(output.read_text(encoding="utf-8"))["tag_verified"] is True


def test_release_manifest_clean_gate_rejects_untracked_source_file(tmp_path: Path) -> None:
    root = _repository(tmp_path)
    (root / "untracked.txt").write_text("not released\n", encoding="utf-8")
    completed = _run(root, tmp_path / "manifest.json", "--require-clean")
    assert completed.returncode == 2
    assert json.loads(completed.stdout)["reason_code"] == "working_tree_not_clean"


def test_release_manifest_rejects_tag_version_mismatch(tmp_path: Path) -> None:
    root = _repository(tmp_path)
    completed = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--root",
            str(root),
            "--output",
            str(tmp_path / "manifest.json"),
            "--tag",
            "v9.9.9",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 2
    assert json.loads(completed.stdout)["reason_code"] == "tag_version_mismatch"
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_EXCLUDED_PARTS = {".git", ".workstreams", ".venv", "__pycache__", "logs", "artifacts"}


def test_public_identity_and_license() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["name"] == "local-ai-arbiter"
    assert project["version"] == "0.1.0"
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text
    assert "Copyright 2026 Omri Weil" in (ROOT / "NOTICE").read_text(encoding="utf-8")


def test_no_internal_state_or_private_machine_paths() -> None:
    forbidden_roots = {"archive", "evidence", "workspace", ".runtime-recovery-private", ".beads"}
    assert forbidden_roots.isdisjoint({path.name for path in ROOT.iterdir()})
    transport_logs = [path for path in (ROOT / "logs").rglob("*") if path.is_file()] if (ROOT / "logs").exists() else []
    transport_artifacts = [path for path in (ROOT / "artifacts").rglob("*") if path.is_file()] if (ROOT / "artifacts").exists() else []
    assert all(re.fullmatch(r"ps_[0-9a-f]{32}\.txt", path.name) for path in transport_logs)
    assert transport_artifacts == []
    tracked_workstreams = subprocess.check_output(["git", "ls-files", "--", ".workstreams"], cwd=ROOT, text=True).strip()
    assert tracked_workstreams == ""
    forbidden = [
        "C:" + "\\Users\\" + "user",
        "Saffron_" + "AI" + "Runtime" + "Control",
        "Niqqud" + "Forge",
        "RESOURCE_COORDINATION_" + "STABILIZATION",
    ]
    hits = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in SCAN_EXCLUDED_PARTS for part in path.parts):
            continue
        if path.suffix.lower() not in {".py", ".md", ".json", ".toml", ".yml", ".yaml", ".txt"}:
            continue
        text = path.read_text(encoding="utf-8-sig")
        for value in forbidden:
            if value.casefold() in text.casefold():
                hits.append((path.relative_to(ROOT).as_posix(), value))
    assert hits == []


def test_markdown_links_and_json_examples() -> None:
    broken = []
    for path in [ROOT / "README.md", ROOT / "README.he.md", *sorted((ROOT / "docs").rglob("*.md"))]:
        text = path.read_text(encoding="utf-8")
        for target in re.findall(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", text):
            target = target.split("#", 1)[0]
            if not target or re.match(r"^[a-z]+://", target, re.IGNORECASE):
                continue
            if not (path.parent / target).resolve().exists():
                broken.append((path.relative_to(ROOT).as_posix(), target))
    assert broken == []
    for path in (ROOT / "examples").glob("*.json"):
        assert isinstance(json.loads(path.read_text(encoding="utf-8")), dict)


def test_high_confidence_secret_patterns_absent() -> None:
    patterns = [
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"),
        re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
        re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
        re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    ]
    hits = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in SCAN_EXCLUDED_PARTS for part in path.parts):
            continue
        text = path.read_bytes().decode("utf-8", errors="ignore")
        for pattern in patterns:
            if pattern.search(text):
                hits.append(path.relative_to(ROOT).as_posix())
    assert hits == []



def test_documented_default_home_matches_code() -> None:
    configuration = (ROOT / "docs" / "CONFIGURATION.md").read_text(encoding="utf-8")
    assert "%LOCALAPPDATA%\\LocalAIArbiter" in configuration
    assert "%PROGRAMDATA%\\LocalAIArbiter" not in configuration


def test_public_adapter_surface_is_registered_python_only() -> None:
    adapter = (ROOT / "cai_runtime" / "adapters.py").read_text(encoding="utf-8")
    assert "registered_python" in adapter
    for removed_adapter in ("llama_cpp", "wespeaker", "whisper"):
        assert removed_adapter not in adapter



def test_release_manifest_binds_public_tree() -> None:
    manifest_path = ROOT / "RELEASE_MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema"] == "local-ai-arbiter-release-manifest-v1"
    assert manifest["product"] == "LocalAIArbiter"
    assert manifest["distribution"] == "local-ai-arbiter"
    assert manifest["version"] == "0.1.0"
    assert manifest["tag"] == "v0.1.0"
    assert manifest["license"] == "Apache-2.0"
    assert manifest["self_excluded"] == "RELEASE_MANIFEST.json"
    entries = manifest["files"]
    assert manifest["file_count"] == len(entries)
    assert manifest["bytes"] == sum(entry["bytes"] for entry in entries)
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert manifest["aggregate_sha256"] == hashlib.sha256(canonical).hexdigest()
    paths = [entry["path"] for entry in entries]
    assert paths == sorted(paths)
    assert len(paths) == len(set(paths))
    assert "RELEASE_MANIFEST.json" not in paths
    for entry in entries:
        path = ROOT / entry["path"]
        assert path.is_file(), entry["path"]
        raw = path.read_bytes()
        assert len(raw) == entry["bytes"], entry["path"]
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"], entry["path"]

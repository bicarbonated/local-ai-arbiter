from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import Any

SCHEMA = "local-ai-arbiter-release-manifest-v2"
EXCLUDED_SOURCE_PATHS = frozenset({"RELEASE_MANIFEST.json"})


class ManifestError(RuntimeError):
    pass


def _git(root: Path, *arguments: str) -> bytes:
    completed = subprocess.run(
        ["git", "-C", str(root), *arguments],
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ManifestError(message or "git_command_failed")
    return completed.stdout


def _resolve_commit(root: Path, revision: str) -> str:
    value = _git(root, "rev-parse", "--verify", f"{revision}^{{commit}}").decode("ascii").strip()
    if not value:
        raise ManifestError("commit_resolution_failed")
    return value


def _resolve_tree(root: Path, commit: str) -> str:
    value = _git(root, "rev-parse", "--verify", f"{commit}^{{tree}}").decode("ascii").strip()
    if not value:
        raise ManifestError("tree_resolution_failed")
    return value


def _commit_time(root: Path, commit: str) -> str:
    value = _git(root, "show", "-s", "--format=%cI", commit).decode("utf-8").strip()
    if not value:
        raise ManifestError("commit_time_unavailable")
    return value


def _tree_blobs(root: Path, commit: str) -> list[dict[str, Any]]:
    output = _git(root, "ls-tree", "-rz", "--full-tree", commit)
    entries: list[dict[str, Any]] = []
    for raw_record in output.split(b"\0"):
        if not raw_record:
            continue
        try:
            header, raw_path = raw_record.split(b"\t", 1)
            mode, object_type, object_id = header.decode("ascii").split(" ", 2)
            path = raw_path.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            raise ManifestError("git_tree_record_invalid") from None
        if object_type != "blob" or path in EXCLUDED_SOURCE_PATHS:
            continue
        blob = _git(root, "cat-file", "blob", object_id)
        entries.append(
            {
                "path": path,
                "mode": mode,
                "git_object_id": object_id,
                "bytes": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
            }
        )
    entries.sort(key=lambda item: item["path"])
    paths = [item["path"] for item in entries]
    if len(paths) != len(set(paths)):
        raise ManifestError("duplicate_source_path")
    return entries


def _project_metadata(root: Path, commit: str) -> dict[str, Any]:
    try:
        raw = _git(root, "show", f"{commit}:pyproject.toml")
        project = tomllib.loads(raw.decode("utf-8"))["project"]
    except (KeyError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ManifestError("project_metadata_invalid") from None
    name = project.get("name")
    version = project.get("version")
    license_value = project.get("license")
    requires_python = project.get("requires-python")
    if not all(isinstance(value, str) and value for value in (name, version, license_value, requires_python)):
        raise ManifestError("project_metadata_invalid")
    return {
        "distribution": name,
        "version": version,
        "license": license_value,
        "requires_python": requires_python,
    }


def _tag_commit(root: Path, tag: str) -> str | None:
    try:
        return _resolve_commit(root, f"refs/tags/{tag}")
    except ManifestError:
        return None


def build_manifest(
    root: Path,
    *,
    tag: str,
    revision: str = "HEAD",
    require_tag: bool = False,
    require_clean: bool = False,
) -> dict[str, Any]:
    root = root.resolve(strict=True)
    commit = _resolve_commit(root, revision)
    tree = _resolve_tree(root, commit)
    metadata = _project_metadata(root, commit)
    expected_tag = "v" + metadata["version"]
    if tag != expected_tag:
        raise ManifestError("tag_version_mismatch")
    resolved_tag = _tag_commit(root, tag)
    if require_tag and resolved_tag is None:
        raise ManifestError("release_tag_missing")
    if resolved_tag is not None and resolved_tag != commit:
        raise ManifestError("release_tag_commit_mismatch")
    if require_clean:
        status = _git(root, "status", "--porcelain=v1", "--untracked-files=all")
        if status.strip():
            raise ManifestError("working_tree_not_clean")
    files = _tree_blobs(root, commit)
    canonical = json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "schema": SCHEMA,
        "product": "LocalAIArbiter",
        **metadata,
        "tag": tag,
        "tag_verified": resolved_tag == commit,
        "commit": commit,
        "tree": tree,
        "commit_time_utc": _commit_time(root, commit),
        "source": "exact_git_commit",
        "manifest_location": "release_artifact_only",
        "source_file_count": len(files),
        "source_bytes": sum(int(item["bytes"]) for item in files),
        "aggregate_sha256": hashlib.sha256(canonical).hexdigest(),
        "files": files,
        "boundaries": {
            "contains_credentials": False,
            "contains_internal_evidence": False,
            "contains_machine_state": False,
            "contains_model_weights": False,
            "pypi_publication_planned": False,
        },
    }


def write_manifest(path: Path, value: dict[str, Any]) -> None:
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Build a release-only manifest from one exact Git commit.")
    result.add_argument("--root", type=Path, default=Path.cwd())
    result.add_argument("--output", type=Path, required=True)
    result.add_argument("--tag", required=True)
    result.add_argument("--commit", default="HEAD")
    result.add_argument("--require-tag", action="store_true")
    result.add_argument("--require-clean", action="store_true")
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        manifest = build_manifest(
            arguments.root,
            tag=arguments.tag,
            revision=arguments.commit,
            require_tag=arguments.require_tag,
            require_clean=arguments.require_clean,
        )
        write_manifest(arguments.output, manifest)
    except (ManifestError, OSError) as exc:
        print(json.dumps({"ok": False, "reason_code": str(exc)}, sort_keys=True))
        return 2
    print(
        json.dumps(
            {
                "ok": True,
                "output": str(arguments.output.resolve()),
                "tag": manifest["tag"],
                "commit": manifest["commit"],
                "tree": manifest["tree"],
                "source_file_count": manifest["source_file_count"],
                "aggregate_sha256": manifest["aggregate_sha256"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_worker_diagnostics_has_no_local_runtime_selector_helper() -> None:
    text = (ROOT / "cai_runtime" / "worker_diagnostics.py").read_text(encoding="utf-8")
    assert "load_runtime_generation_identity" not in text
    assert "runtime-v2.active.json" not in text
    assert "C4_PACKAGE_MANIFEST.json" not in text


def test_public_hygiene_has_no_split_string_denylist() -> None:
    source = (ROOT / "tests" / "test_public_hygiene.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    split_literals = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Add)
        and isinstance(node.left, ast.Constant)
        and isinstance(node.left.value, str)
        and isinstance(node.right, ast.Constant)
        and isinstance(node.right.value, str)
    ]
    assert split_literals == []


def test_public_hygiene_uses_generic_absolute_path_detection() -> None:
    source = (ROOT / "tests" / "test_public_hygiene.py").read_text(encoding="utf-8")
    assert re.search(r"absolute.*path", source, re.IGNORECASE)
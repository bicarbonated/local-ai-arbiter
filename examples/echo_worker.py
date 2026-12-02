from __future__ import annotations

from typing import Any


def run(model: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    message = payload.get("message")
    if not isinstance(message, str) or not 1 <= len(message) <= 4096:
        raise ValueError("message_invalid")
    return {"model_id": model["model_id"], "echo": message}

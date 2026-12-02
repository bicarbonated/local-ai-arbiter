"""Filesystem layout for a LocalAIArbiter installation."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "LocalAIArbiter"
HOME_ENV = "LOCAL_AI_ARBITER_HOME"


def default_home() -> Path:
    configured = os.environ.get(HOME_ENV)
    if configured:
        return Path(configured).expanduser().resolve()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return (base / APP_NAME).resolve()
    return (Path.home() / ".local" / "share" / "local-ai-arbiter").resolve()


@dataclass(frozen=True)
class AppPaths:
    home: Path
    config: Path
    secrets: Path
    state: Path
    credentials: Path

    @classmethod
    def from_home(cls, home: str | Path | None = None) -> AppPaths:
        root = default_home() if home is None else Path(home).expanduser().resolve()
        return cls(
            home=root,
            config=root / "config" / "runtime.json",
            secrets=root / "config" / "secrets.json",
            state=root / "state",
            credentials=root / "credentials",
        )

    def ensure_directories(self) -> None:
        for directory in (self.home, self.config.parent, self.state, self.credentials):
            directory.mkdir(parents=True, exist_ok=True)

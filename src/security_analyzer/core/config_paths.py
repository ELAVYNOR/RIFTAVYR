"""Resolve RIFTAVYR configuration from the single config directory."""
from __future__ import annotations

import os
import sys
from pathlib import Path

_ENV_VAR = "RIFTAVYR_CONFIG_DIR"


def _candidates(project_root: Path | str | None = None) -> list[Path]:
    candidates: list[Path] = []
    override = os.environ.get(_ENV_VAR, "").strip()
    if override:
        candidates.append(Path(override).expanduser())
    if project_root is not None:
        candidates.append(Path(project_root).expanduser() / "config")
    candidates.extend(
        (
            Path.cwd() / "config",
            Path(__file__).resolve().parents[3] / "config",
            Path(sys.prefix) / "config",
        )
    )
    return candidates


def config_dir(project_root: Path | str | None = None) -> Path:
    """Return the first existing config directory, or the project default."""
    for candidate in _candidates(project_root):
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parents[3] / "config"


def config_file(name: str, project_root: Path | str | None = None) -> Path:
    """Resolve a config file, preferring project and explicit config directories."""
    for candidate in _candidates(project_root):
        path = candidate / name
        if path.is_file():
            return path
    return config_dir(project_root) / name

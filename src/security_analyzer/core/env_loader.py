from __future__ import annotations

import os
from pathlib import Path

from riftavyr_local import env_path, read_env

LAST_ENV_FILE: Path | None = None


def _fallback_env_files() -> list[Path]:
    return []


def load_env_file(root: Path | None = None, *, fallbacks: bool = False) -> set[str]:
    global LAST_ENV_FILE
    LAST_ENV_FILE = None
    try:
        path = env_path(root)
    except FileNotFoundError:
        return set()
    values = read_env(root)
    if path.is_file():
        LAST_ENV_FILE = path
    added = set()
    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = value
            added.add(key)
    return added


_TRUE = {"1", "true", "yes", "on", "auto"}
_FALSE = {"0", "false", "no", "off"}


def resolve_flag(configured: object, env_name: str, default: bool = False) -> bool:
    """Resolve a boolean setting, with a recognized environment value taking precedence."""
    raw = os.environ.get(env_name, "").strip().lower()
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    if isinstance(configured, str):
        value = configured.strip().lower()
        if value in _TRUE:
            return True
        if value in _FALSE:
            return False
        return default
    return bool(configured) if configured is not None else default

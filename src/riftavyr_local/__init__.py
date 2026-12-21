"""Safe, non-executing loader for RIFTAVYR's local .env file."""
from __future__ import annotations

import os
from contextvars import ContextVar
from contextlib import contextmanager
import re
import shlex
import stat
from pathlib import Path

_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

def _parse_value(raw: str, line_number: int) -> str:
    value = raw.strip()
    if not value:
        return ""
    if value[0] in {"'", '"'}:
        try:
            parts = shlex.split(value, comments=True, posix=True)
        except ValueError as exc:
            raise ValueError(f"Invalid .env quoting on line {line_number}") from exc
        if len(parts) > 1:
            raise ValueError(f"Unexpected trailing tokens in .env on line {line_number}")
        return parts[0] if parts else ""
    # Unquoted values support a whitespace-prefixed comment. No shell expansion,
    # command substitution, backticks, or evaluation is ever performed.
    return value.split(" #", 1)[0].rstrip()


_RUN = ContextVar("riftavyr_output_run", default=None)
_LOCATION_KEYS = {"RIFTAVYR_PROJECT_ROOT", "RIFTAVYR_ENV_FILE", "BROWSER_ENV_FILE",
                  "BROWSER_DATA_DIR", "RIFTAVYR_SCAN_ID", "RIFTAVYR_AI_BUDGET_DB"}


def project_root(root=None) -> Path:
    override = os.environ.get("RIFTAVYR_PROJECT_ROOT")
    base = Path(root or override or Path.cwd()).expanduser().resolve()
    for directory in (base, *base.parents):
        if ((directory / "pyproject.toml").is_file()
                and (directory / "src/riftavyr_local").is_dir()):
            return directory
    if override:
        return Path(override).expanduser().resolve()
    if root is not None:
        return base
    checkout = Path(__file__).resolve().parents[2]
    if (checkout / "pyproject.toml").is_file():
        return checkout
    for directory in (base, *base.parents):
        if (directory / "config/settings.yaml").is_file():
            return directory
    raise FileNotFoundError("Set RIFTAVYR_PROJECT_ROOT to the checkout directory")


def env_path(root=None) -> Path:
    return project_root(root) / ".env"


def read_env(root=None) -> dict[str, str]:
    if os.getenv("RIFTAVYR_INHERITED_ENV") == "1":
        return {}
    try:
        path = env_path(root)
    except FileNotFoundError:
        return {}
    if path.is_symlink():
        raise ValueError("Refusing a linked .env")
    if not path.exists():
        return {}
    if not path.is_file():
        raise ValueError("Expected a regular .env")
    values = {}
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)),
                   encoding="utf-8-sig") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise ValueError("Expected an unlinked regular .env")
        if os.name == "posix" and meta.st_mode & 0o077:
            os.fchmod(stream.fileno(), 0o600)
        for number, raw in enumerate(stream, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.removeprefix("export ").partition("=")
            key = key.strip()
            if not sep or not _KEY.fullmatch(key):
                raise ValueError(f"Invalid .env assignment on line {number}")
            if key not in _LOCATION_KEYS and key != "RIFTAVYR_INHERITED_ENV":
                values[key] = _parse_value(value, number)
    return values


def environment():
    return {**read_env(), **os.environ}


@contextmanager
def run_directory(path):
    token = _RUN.set(Path(path).resolve() if path else None)
    try:
        yield
    finally:
        _RUN.reset(token)


def private_path(parent, *parts):
    path = Path(parent)
    for part in parts:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", part) or part in {".", ".."}:
            raise ValueError("Invalid private directory name")
        if path.is_symlink():
            raise ValueError("Linked private directory")
        path /= part
        if path.is_symlink():
            raise ValueError("Linked private directory")
    return path


def browser_dir(profile=None, *, scoped_run=None):
    run = scoped_run or _RUN.get()
    if run is None:
        root = project_root()
        run_id = os.environ.get("RIFTAVYR_SCAN_ID") or "default"
        run = private_path(root, "output", run_id)
    return private_path(run, "runtime_data", *([profile] if profile else []))


def private_directory(parent, *parts):
    path = Path(parent)
    for part in parts:
        path = private_path(path, part)
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or not path.is_dir():
            raise ValueError("Unsafe private directory")
    if os.name == "posix":
        path.chmod(0o700)
    return path

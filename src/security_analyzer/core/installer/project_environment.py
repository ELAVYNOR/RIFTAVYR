"""Create missing local installation state without overwriting credentials."""
from __future__ import annotations

import os
from pathlib import Path


def initialize_project_environment(root: Path) -> None:
    # Private authentication state is created on demand by StorageStateStore, never as an empty project-root folder.
    for name in ("output", "QR upgradation"):
        directory = root / name
        if directory.is_symlink():
            raise OSError(f"Refusing to use symlinked runtime directory: {name}")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = root / ".env"
    if env.is_symlink():
        raise OSError("Refusing to use symlinked environment file.")
    if not env.exists():
        template = root / ".env.example"
        contents = template.read_text(encoding="utf-8") if template.is_file() else ""
        try:
            fd = os.open(env, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(contents)
    elif not env.is_file():
        raise OSError(".env is not a regular file.")

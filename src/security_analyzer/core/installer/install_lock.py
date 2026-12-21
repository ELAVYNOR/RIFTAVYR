"""Cross-platform, exclusive installation lock."""
from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .native_lock import lock_fd, unlock_fd


@contextmanager
def installation_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise RuntimeError("Installation lock must not be a symbolic link.")
    # Prevent a symlink substitution between the check and open on hosts
    # offering O_NOFOLLOW. Never truncate an existing lock file.
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "r+b") as handle:
        if os.name == "nt" and os.fstat(handle.fileno()).st_size == 0:
            # Ensure there is a byte to lock. The helper preserves offsets.
            handle.write(b"\0")
            handle.flush()
        try:
            lock_fd(handle.fileno(), blocking=False)
        except BlockingIOError as exc:
            raise RuntimeError("Another native installation is already running.") from exc
        try:
            yield
        finally:
            unlock_fd(handle.fileno())

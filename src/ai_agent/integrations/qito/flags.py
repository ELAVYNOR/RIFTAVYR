"""Compatibility shim. A pre-optimized marker is never authorization to skip QITO; QITO verifies receipts itself."""
from __future__ import annotations

import contextlib
from typing import Iterator

__all__ = ["preoptimized", "is_preoptimized"]


@contextlib.contextmanager
def preoptimized() -> Iterator[None]:
    yield


def is_preoptimized() -> bool:
    return False

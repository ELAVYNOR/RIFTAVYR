"""Lifecycle contracts."""
from __future__ import annotations

import enum

__all__ = ["LifecycleState"]


class LifecycleState(str, enum.Enum):
    NEW = "new"
    INITIALIZING = "initializing"
    READY = "ready"
    SHUTTING_DOWN = "shutting_down"
    CLOSED = "closed"
    FAILED = "failed"

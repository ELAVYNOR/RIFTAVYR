"""Lifecycle contracts."""
from __future__ import annotations

import enum

__all__ = ["LifecycleState"]


class LifecycleState(enum.StrEnum):
    NEW = "new"
    INITIALIZING = "initializing"
    READY = "ready"
    SHUTTING_DOWN = "shutting_down"
    CLOSED = "closed"
    FAILED = "failed"

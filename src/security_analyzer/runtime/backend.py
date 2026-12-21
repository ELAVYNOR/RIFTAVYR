
"""Contracts and errors for isolated runtime backends."""
from __future__ import annotations

from typing import Any, Protocol


class RuntimeBackendError(RuntimeError):
    """A backend operation failed without exposing sensitive command output."""


class RuntimeUnavailable(RuntimeBackendError):
    """Docker or the configured runtime image is unavailable."""


class RuntimeExecutionError(RuntimeBackendError):
    """A sandbox could not be created or started."""


class RuntimeTimeout(RuntimeBackendError):
    """A sandbox exceeded its execution deadline."""


class RuntimeCancelled(RuntimeBackendError):
    """A sandbox execution was cancelled."""


class RuntimeBackend(Protocol):
    def health(self) -> dict[str, Any]: ...
    def create(self, *, session_id: str, script_path: str, network_mode: str,
               timeout_sec: int, memory_mb: int, cpu_count: float,
               pids_limit: int) -> str: ...
    def start(self, container_id: str) -> None: ...
    def wait(self, container_id: str, timeout_sec: int) -> int: ...
    def logs(self, container_id: str, max_bytes: int) -> str: ...
    def kill(self, container_id: str) -> None: ...
    def inspect(self, container_id: str) -> dict[str, Any] | None: ...
    def remove(self, container_id: str) -> None: ...

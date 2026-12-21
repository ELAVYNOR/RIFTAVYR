"""The one retry classification and backoff rule for every AI provider call."""
from __future__ import annotations

__all__ = ["is_retryable_status", "backoff_delay"]


def is_retryable_status(status: object) -> bool:
    return isinstance(status, int) and (status in (408, 409, 425, 429) or status >= 500)


def backoff_delay(base_sec: float, retry_index: int) -> float:
    """Exponential backoff; retry_index starts at 0."""
    return base_sec * (2 ** retry_index)

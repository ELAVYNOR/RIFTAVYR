"""Failure classification: transient vs permanent vs authorization/scope (Step 5)."""
from __future__ import annotations

import enum
import sqlite3

from security_analyzer.core.exceptions import (
    ArtifactValidationError,
    ConfigurationError,
    ScopeViolationError,
    WorkspaceBoundaryError,
)


class FailureClass(enum.StrEnum):
    TRANSIENT = "transient"
    PERMANENT = "permanent"
    AUTHORIZATION = "authorization"
    SCOPE = "scope"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"


NON_RETRYABLE = {FailureClass.PERMANENT, FailureClass.AUTHORIZATION,
                 FailureClass.SCOPE, FailureClass.CANCELLED, FailureClass.TIMEOUT}
_AUTH_MARKERS = ("unauthorized", "forbidden", "permission denied", "not authorized",
                 "authorization", "approval denied", "http 401", "http 403")
_TRANSIENT_MARKERS = ("timeout", "timed out", "temporarily", "connection reset",
                      "connection refused", "connection aborted", "network is unreachable",
                      "http 429", "http 502", "http 503", "http 504", "rate limit")


def classify_failure(exc: BaseException | str) -> FailureClass:
    from security_analyzer.runtime.durability.agent_execution import AgentTimeoutError
    if isinstance(exc, AgentTimeoutError):
        return FailureClass.TIMEOUT
    if isinstance(exc, InterruptedError):
        return FailureClass.CANCELLED
    if isinstance(exc, (KeyboardInterrupt, SystemExit)):
        return FailureClass.CANCELLED
    if isinstance(exc, ScopeViolationError):
        return FailureClass.SCOPE
    if isinstance(exc, PermissionError):
        return FailureClass.AUTHORIZATION
    if isinstance(exc, (ArtifactValidationError, ConfigurationError, WorkspaceBoundaryError,
                        ValueError, KeyError, TypeError)):
        return FailureClass.PERMANENT
    if isinstance(exc, (TimeoutError, ConnectionError, sqlite3.OperationalError)):
        return FailureClass.TRANSIENT
    text = (str(exc) if isinstance(exc, str) else f"{type(exc).__name__}: {exc}").lower()
    if any(marker in text for marker in _AUTH_MARKERS):
        return FailureClass.AUTHORIZATION
    if "scope" in text and "violation" in text:
        return FailureClass.SCOPE
    if any(marker in text for marker in _TRANSIENT_MARKERS):
        return FailureClass.TRANSIENT
    if isinstance(exc, OSError):
        return FailureClass.TRANSIENT
    return FailureClass.PERMANENT


def is_retryable(failure: FailureClass) -> bool:
    return failure not in NON_RETRYABLE

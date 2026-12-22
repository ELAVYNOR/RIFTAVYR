"""Bounded proxy-provider readiness and reconnect policy.

This module never launches Burp or opens target connections. It only probes the
configured local/HTTPS bridge and reports capability state.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from security_analyzer.integrations.proxy.backend import ProxyUnavailable


@dataclass(frozen=True, slots=True)
class ProviderHealth:
    state: str
    provider: str
    attempts: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state, "provider": self.provider,
            "attempts": self.attempts, "error": self.error,
        }


def classify_failure(exc: BaseException) -> str:
    message = str(exc).lower()
    if any(token in message for token in ("token", "unauthorized", "forbidden", "401", "403", "auth")):
        return "AUTH_FAILED"
    if "404" in message or "not found" in message or "extension" in message:
        return "EXTENSION_MISSING"
    return "UNAVAILABLE"


async def connect_bounded(
    backend,
    *,
    provider: str = "burp",
    enabled: bool = True,
    reconnect_enabled: bool = True,
    attempts: int = 3,
    connect_timeout_sec: float = 10.0,
) -> ProviderHealth:
    """Probe at most three times with bounded exponential backoff.

    Authentication and missing-extension failures are terminal and are not
    retried. No retry loop runs after the caller receives this result.
    """
    if not enabled:
        return ProviderHealth("DISABLED", provider, 0)
    if type(attempts) is not int or not 1 <= attempts <= 3:
        raise ValueError("attempts must be between 1 and 3")
    if (
        isinstance(connect_timeout_sec, bool)
        or not isinstance(connect_timeout_sec, (int, float))
        or connect_timeout_sec <= 0
    ):
        raise ValueError("connect_timeout_sec must be positive")
    connect = getattr(backend, "connect", None)
    if not callable(connect):
        return ProviderHealth("AVAILABLE", provider, 0)
    last_error: BaseException | None = None
    max_attempts = attempts if reconnect_enabled else 1
    for attempt in range(1, max_attempts + 1):
        try:
            await asyncio.wait_for(connect(), timeout=float(connect_timeout_sec))
            return ProviderHealth("AVAILABLE", provider, attempt)
        except ProxyUnavailable as exc:
            last_error = exc
            state = classify_failure(exc)
            if state in {"AUTH_FAILED", "EXTENSION_MISSING"}:
                return ProviderHealth(state, provider, attempt, type(exc).__name__)
            if attempt < max_attempts:
                await asyncio.sleep(0.2 * (2 ** (attempt - 1)))
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            if attempt < max_attempts:
                await asyncio.sleep(0.2 * (2 ** (attempt - 1)))
    return ProviderHealth(
        classify_failure(last_error) if last_error else "UNAVAILABLE",
        provider, max_attempts, type(last_error).__name__ if last_error else None,
    )

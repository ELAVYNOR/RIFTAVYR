# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Lazy, health-aware handle to the configured Burp bridge backend.

Only idempotent history/sitemap reads are retried after a transient bridge
failure. Replays and writes are never automatically retried. This handle never
falls back to direct target networking.
"""
from __future__ import annotations

import asyncio
from typing import Any

from security_analyzer.integrations.proxy.backend import ProxyUnavailable
from security_analyzer.integrations.proxy.lifecycle import connect_bounded


_READ_ONLY_METHODS = frozenset({
    "list_requests", "get_request", "list_sitemap", "view_sitemap_entry",
})


class ProxyBootstrapHandle:
    def __init__(self, backend: Any, *, connect_timeout_sec: float = 10.0) -> None:
        if isinstance(connect_timeout_sec, bool) or not isinstance(connect_timeout_sec, (int, float)) or connect_timeout_sec <= 0:
            raise ValueError("connect_timeout_sec must be positive")
        self._backend = backend
        self._connect_timeout_sec = float(connect_timeout_sec)
        self._lock = asyncio.Lock()
        self._connected = False
        self._health: dict[str, Any] = {
            "state": "NOT_CHECKED", "provider": "burp", "attempts": 0, "error": None,
        }

    async def _connect_locked(self) -> None:
        health = await connect_bounded(
            self._backend, provider="burp", enabled=True,
            reconnect_enabled=True, attempts=3,
            connect_timeout_sec=self._connect_timeout_sec,
        )
        self._health = health.to_dict()
        if health.state != "AVAILABLE":
            self._connected = False
            raise ProxyUnavailable(
                f"Burp bridge is {health.state}; automatic direct-network fallback is disabled"
            )
        self._connected = True

    async def get(self):
        async with self._lock:
            if not self._connected:
                await self._connect_locked()
            return self._backend

    async def call(self, method: str, *args: Any, **kwargs: Any) -> Any:
        """Invoke a read-only bridge operation with one bounded reconnect retry."""
        if method not in _READ_ONLY_METHODS:
            raise ValueError(f"automatic proxy retry is not permitted for {method!r}")
        backend = await self.get()
        operation = getattr(backend, method, None)
        if not callable(operation):
            raise AttributeError(f"Burp backend does not implement {method}")
        try:
            return await operation(*args, **kwargs)
        except ProxyUnavailable:
            async with self._lock:
                self._connected = False
                await self._connect_locked()
                backend = self._backend
            operation = getattr(backend, method)
            # Exactly one retry. A second failure propagates to the caller.
            try:
                return await operation(*args, **kwargs)
            except ProxyUnavailable:
                async with self._lock:
                    self._connected = False
                    self._health = {
                        **self._health, "state": "DEGRADED",
                        "error": "ProxyUnavailable",
                    }
                raise

    def peek(self):
        return self._backend if self._connected else None

    def health(self) -> dict[str, Any]:
        return dict(self._health)

    async def invalidate(self) -> None:
        async with self._lock:
            self._connected = False

    async def aclose(self) -> None:
        async with self._lock:
            if self._connected:
                try:
                    await self._backend.close()
                finally:
                    self._connected = False

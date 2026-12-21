import asyncio
import contextlib
import logging
import sqlite3
import time
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

from browser.contracts.errors import (
    AuthenticationRequired,
    BrowserContextError,
    BrowserProcessError,
    CompatibilityError,
    IntegrationNotAvailable,
    ProviderError,
    RateLimited,
    ShuttingDown,
)
from browser.contracts.providers import ProviderAdapter
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.streaming import BrowserStreamEvent
from browser.health_monitor.compatibility_health import CompatibilityHealth
from browser.health_monitor.provider_health import ProviderHealthMonitor
from browser.observability import METRICS
from browser.recovery.recovery_controller import RecoveryController
from browser.request_handler.dispatcher import Dispatcher
from browser.request_handler.validation import validate_request
from browser.scheduler.backpressure import ProviderGate
from browser.scheduler.queue import RequestQueue
from browser.scheduler.retry_policy import RetryPolicy
from browser.storage.database import Database

log = logging.getLogger(__name__)


class Scheduler:
    def __init__(
        self,
        dispatcher: Dispatcher,
        queue: RequestQueue,
        gate: ProviderGate,
        policy: RetryPolicy,
        health: ProviderHealthMonitor,
        compatibility: CompatibilityHealth,
        recovery: RecoveryController,
        database: Database | None = None,
    ) -> None:
        self.queue = queue
        self._dispatcher = dispatcher
        self._gate = gate
        self._policy = policy
        self._health = health
        self._compatibility = compatibility
        self._recovery = recovery
        self._database = database
        self._closing = asyncio.Event()

    def open(self) -> None:
        self._closing = asyncio.Event()

    async def close(self, grace_seconds: float) -> None:
        self._closing.set()
        if not await self._drain(grace_seconds):
            self._dispatcher.interrupt_all()
            await self._drain(grace_seconds)

    async def submit(self, request: BrowserRequest, adapter: ProviderAdapter) -> BrowserResponse:
        request = validate_request(request)
        provider = request.provider
        self._check(provider)
        async with self.queue.slot(provider):
            attempt = 0
            started = time.monotonic()
            METRICS.increment("requests", provider)
            while True:
                attempt += 1
                await self._wait_for_cooldown(provider)
                self._check(provider)
                try:
                    response = await self._dispatcher.dispatch(request, adapter)
                except (BrowserProcessError, BrowserContextError):
                    await self._recovery.restart(adapter)
                    raise
                except ProviderError as error:
                    delay = await self._on_failure(provider, error, attempt)
                    if delay is None:
                        self._finished(request, started, error.code)
                        raise
                    METRICS.increment("retries", provider)
                    await self._sleep(delay)
                else:
                    self._health.success(provider)
                    self._finished(request, started, None)
                    return response

    async def stream(
        self, request: BrowserRequest, adapter: ProviderAdapter
    ) -> AsyncGenerator[BrowserStreamEvent, None]:
        """Forward deltas; never retry after any output has escaped."""
        request = validate_request(request)
        provider = request.provider
        self._check(provider)
        async with self.queue.slot(provider):
            attempt = 0
            started = time.monotonic()
            METRICS.increment("requests", provider)
            while True:
                attempt += 1
                await self._wait_for_cooldown(provider)
                self._check(provider)
                emitted = False
                try:
                    async with contextlib.aclosing(
                        self._dispatcher.dispatch_stream(request, adapter)
                    ) as events:
                        async for event in events:
                            if event.type == "text.delta":
                                emitted = True
                            yield event
                except (BrowserProcessError, BrowserContextError):
                    await self._recovery.restart(adapter)
                    raise
                except ProviderError as error:
                    if emitted:
                        self._health.failure(provider, error.code)
                        self._finished(request, started, error.code)
                        raise
                    delay = await self._on_failure(provider, error, attempt)
                    if delay is None:
                        self._finished(request, started, error.code)
                        raise
                    METRICS.increment("retries", provider)
                    await self._sleep(delay)
                else:
                    self._health.success(provider)
                    self._finished(request, started, None)
                    return

    @staticmethod
    def _finished(request: BrowserRequest, started: float, code: str | None) -> None:
        elapsed = time.monotonic() - started
        METRICS.observe("request_seconds", request.provider, elapsed)
        if code is not None:
            METRICS.increment(f"failures.{code}", request.provider)
        log.log(
            logging.INFO if code is None else logging.WARNING,
            "request finished",
            extra={
                "correlation_id": request.correlation_id,
                "request_id": request.request_id,
                "provider": request.provider,
                "outcome": code or "completed",
                "seconds": round(elapsed, 3),
            },
        )

    async def _on_failure(self, provider: str, error: ProviderError, attempt: int) -> float | None:
        self._health.failure(provider, error.code)
        if isinstance(error, IntegrationNotAvailable):
            return None
        if isinstance(error, AuthenticationRequired):
            self._gate.pause(provider, "authentication required")
        if isinstance(error, CompatibilityError):
            self._compatibility.mark_failed(provider, str(error))
        if isinstance(error, RateLimited) and not error.retryable:
            return None
        delay = self._policy.delay(attempt, error.retry_after)
        if isinstance(error, RateLimited):
            cooldown = error.retry_after if error.retry_after is not None else delay
            self._gate.cool_down(provider, cooldown)
            await self._persist_cooldown(provider, cooldown, error.code)
        if delay > self._policy.max_seconds or not self._policy.should_retry(error, attempt):
            return None
        return delay

    async def _wait_for_cooldown(self, provider: str) -> None:
        remaining = self._gate.remaining(provider)
        if self._database is not None:
            now = datetime.now(UTC)

            def load(db: sqlite3.Connection) -> float | None:
                row = db.execute(
                    "SELECT until_utc FROM provider_cooldowns WHERE provider = ?", (provider,)
                ).fetchone()
                if row is None:
                    return None
                until = datetime.fromisoformat(row[0])
                if until <= now:
                    db.execute("DELETE FROM provider_cooldowns WHERE provider = ?", (provider,))
                    return 0.0
                return (until - now).total_seconds()

            persisted = await self._database.run(load)
            if persisted is not None:
                remaining = max(remaining, persisted)
                if persisted > 0:
                    self._gate.cool_down(provider, persisted)
        if remaining > self._policy.max_seconds:
            raise RateLimited(f"{provider} is rate limited", retry_after=remaining)
        if remaining:
            await self._sleep(remaining)
            if self._database is not None:
                await self._database.run(
                    lambda db: db.execute(
                        "DELETE FROM provider_cooldowns WHERE provider = ? AND until_utc <= ?",
                        (provider, datetime.now(UTC).isoformat()),
                    )
                )

    async def _persist_cooldown(self, provider: str, seconds: float, reason: str) -> None:
        if self._database is None:
            return
        now = datetime.now(UTC)
        until = (now + timedelta(seconds=max(0.0, seconds))).isoformat()
        await self._database.run(
            lambda db: db.execute(
                "INSERT INTO provider_cooldowns (provider, until_utc, reason, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(provider) DO UPDATE SET "
                "until_utc = MAX(provider_cooldowns.until_utc, excluded.until_utc), "
                "reason = excluded.reason, updated_at = excluded.updated_at",
                (provider, until, reason, now.isoformat()),
            )
        )

    async def _sleep(self, seconds: float) -> None:
        try:
            async with asyncio.timeout(seconds):
                await self._closing.wait()
        except TimeoutError:
            return
        raise ShuttingDown("Gateway is shutting down")

    def _check(self, provider: str) -> None:
        if self._closing.is_set():
            raise ShuttingDown("Gateway is shutting down")
        self._gate.check(provider)
        self._compatibility.check(provider)

    async def _drain(self, seconds: float) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + seconds
        while self.queue.total:
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(0.02)
        return True

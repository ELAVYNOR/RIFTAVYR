"""Per-scan resource budget shared by sandbox and governed execution paths."""
from __future__ import annotations

import asyncio
import math
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ResourceSnapshot:
    elapsed_sec: float
    remaining_sec: float
    active_sessions: int
    peak_sessions: int
    cancelled: bool


class ResourceBudgetExceeded(RuntimeError):
    pass


class ResourceGovernor:
    """A monotonic, scan-scoped wall-time and concurrency governor.

    Container CPU, memory and PID ceilings remain enforced by Docker cgroups;
    this class governs aggregate scan wall time and concurrent sandbox sessions.
    """
    def __init__(self, *, max_scan_seconds: int = 14_400,
                 max_concurrency: int = 2) -> None:
        if type(max_scan_seconds) is not int or not 1 <= max_scan_seconds <= 86_400:
            raise ValueError("max_scan_seconds must be an integer in [1, 86400]")
        if type(max_concurrency) is not int or not 1 <= max_concurrency <= 32:
            raise ValueError("max_concurrency must be an integer in [1, 32]")
        self.max_scan_seconds = max_scan_seconds
        self.max_concurrency = max_concurrency
        self._started = time.monotonic()
        self._cancelled = threading.Event()
        self._active = 0
        self._peak = 0
        self._lock = threading.RLock()
        self._semaphore = asyncio.Semaphore(max_concurrency)

    @property
    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def cancel(self) -> None:
        self._cancelled.set()

    def remaining_sec(self, requested: float | None = None) -> float:
        if requested is not None and (
            isinstance(requested, bool)
            or not isinstance(requested, (int, float))
            or not math.isfinite(float(requested))
            or requested <= 0
        ):
            raise ValueError("requested resource time must be a positive number")
        with self._lock:
            remaining = max(0.0, self.max_scan_seconds - (time.monotonic() - self._started))
            if self.cancelled:
                return 0.0
            return min(remaining, float(requested)) if requested is not None else remaining

    @asynccontextmanager
    async def reserve(self, requested_sec: float | None = None):
        if self.cancelled:
            raise ResourceBudgetExceeded("Scan resource budget is cancelled")
        remaining = self.remaining_sec(requested_sec)
        if remaining <= 0:
            raise ResourceBudgetExceeded("Scan wall-time budget is exhausted")
        # Poll cancellation while waiting for a slot. A single wait_for(remaining)
        # made cancel() ineffective for queued sessions until a slot opened or the
        # entire wall-time budget elapsed.
        acquired = False
        deadline = time.monotonic() + remaining
        while not acquired:
            if self.cancelled:
                raise ResourceBudgetExceeded("Scan resource budget is cancelled")
            left = min(self.remaining_sec(requested_sec), deadline - time.monotonic())
            if left <= 0:
                raise ResourceBudgetExceeded("Timed out waiting for a sandbox execution slot")
            try:
                await asyncio.wait_for(self._semaphore.acquire(), timeout=min(0.25, left))
                acquired = True
            except TimeoutError:
                continue
        with self._lock:
            if self.cancelled or self.remaining_sec() <= 0:
                self._semaphore.release()
                raise ResourceBudgetExceeded("Scan resource budget is exhausted")
            self._active += 1
            self._peak = max(self._peak, self._active)
        try:
            yield self.remaining_sec(requested_sec)
        finally:
            with self._lock:
                self._active = max(0, self._active - 1)
            self._semaphore.release()

    def budget_state(self) -> dict:
        snap = self.snapshot()
        return {"elapsed_sec": snap.elapsed_sec, "remaining_sec": snap.remaining_sec,
                "exhausted": snap.remaining_sec <= 0, "cancelled": snap.cancelled}

    def snapshot(self) -> ResourceSnapshot:
        with self._lock:
            elapsed = time.monotonic() - self._started
            return ResourceSnapshot(
                elapsed_sec=round(elapsed, 3),
                remaining_sec=round(max(0.0, self.max_scan_seconds - elapsed), 3),
                active_sessions=self._active,
                peak_sessions=self._peak,
                cancelled=self.cancelled,
            )

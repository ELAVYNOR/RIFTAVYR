"""QITO telemetry; complements (does not replace) report/usage.py ledger."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(slots=True)
class QitoTelemetry:
    enabled: bool = True
    requests: int = 0
    input_tokens: int = 0
    compactions_requested: int = 0
    compactions_applied: int = 0
    overflow_recoveries: int = 0
    failures: int = 0
    original_tokens: int = 0
    saved_tokens: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    recovery_attempts: int = 0
    by_task: dict[str, int] = field(default_factory=dict)
    optimization: dict[str, int] = field(default_factory=dict)
    provider_usage: dict[str, dict[str, int | float]] = field(default_factory=dict)
    execution_usage: dict[str, dict[str, int | float]] = field(default_factory=dict)
    optimized_tokens: int = 0
    token_growth: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record_request(self, task: str, input_tokens: int, needs_compaction: bool) -> None:
        if not self.enabled:
            return
        with self._lock:
            self.requests += 1
            self.input_tokens += input_tokens
            self.by_task[task] = self.by_task.get(task, 0) + 1
            if needs_compaction:
                self.compactions_requested += 1

    def record_optimization(self, stats: Mapping[str, int], original: int, final: int) -> None:
        if not self.enabled:
            return
        with self._lock:
            self.original_tokens += original
            self.optimized_tokens += final
            self.saved_tokens += max(0, original - final)
            self.token_growth += max(0, final - original)
            for key, value in stats.items():
                self.optimization[key] = self.optimization.get(key, 0) + int(value)

    def record_compaction(self, applied: bool, forced: bool = False) -> None:
        if not self.enabled:
            return
        with self._lock:
            if applied:
                self.compactions_applied += 1
            if forced:
                self.overflow_recoveries += 1

    def record_failure(self) -> None:
        if self.enabled:
            with self._lock:
                self.failures += 1

    def record_cache(self, *, hit: bool) -> None:
        if self.enabled:
            with self._lock:
                if hit:
                    self.cache_hits += 1
                else:
                    self.cache_misses += 1

    def record_recovery(self) -> None:
        if self.enabled:
            with self._lock:
                self.recovery_attempts += 1

    def record_provider_usage(
        self, provider: str, *, requests: int = 1, input_tokens: int = 0,
        output_tokens: int = 0, cached_tokens: int = 0, cost: float = 0.0,
    ) -> None:
        """Aggregate provider-reported usage without mixing it with estimates."""
        if not self.enabled:
            return
        name = str(provider or "unknown").strip().lower() or "unknown"
        values = {
            "requests": max(0, int(requests)),
            "input_tokens": max(0, int(input_tokens)),
            "output_tokens": max(0, int(output_tokens)),
            "cached_tokens": max(0, int(cached_tokens)),
            "reported_cost": max(0.0, float(cost)),
        }
        values["cached_tokens"] = min(values["cached_tokens"], values["input_tokens"])
        with self._lock:
            tally = self.provider_usage.setdefault(name, {
                "requests": 0, "input_tokens": 0, "output_tokens": 0,
                "cached_tokens": 0, "reported_cost": 0.0,
            })
            for key, value in values.items():
                tally[key] = tally.get(key, 0) + value

    def record_execution_usage(self, provider: str, *, tin: int | None, tout: int | None,
                               cached: int | None, cost: float | None, cost_source: str,
                               attempt: int | None = None) -> None:
        """Account once per newly inserted local ledger event."""
        if not self.enabled:
            return
        name = str(provider or "unknown").strip().lower() or "unknown"
        with self._lock:
            row = self.execution_usage.setdefault(name, {})
            values = {
                "calls": 1, "reported_input_tokens": tin or 0, "reported_output_tokens": tout or 0,
                "reported_input_calls": int(tin is not None), "reported_output_calls": int(tout is not None),
                "reported_cached_input_tokens": cached or 0, "reported_cache_calls": int(cached is not None),
                "unknown_input_calls": int(tin is None), "unknown_output_calls": int(tout is None),
                "cached_input_tokens": cached or 0,
                "uncached_input_tokens": tin - cached if tin is not None and cached is not None else 0,
                "unknown_cache_calls": int(cached is None or tin is None),
                "unknown_cost_calls": int(cost is None),
                "recorded_cost_usd": cost or 0.0,
                "reported_cost_usd": cost if cost is not None and cost_source == "provider_reported" else 0.0,
                "estimated_cost_usd": cost if cost is not None and cost_source.startswith("estimated_") else 0.0,
                "retry_calls": int(attempt is not None and attempt > 1),
            }
            for key, value in values.items():
                row[key] = row.get(key, 0) + value

    def to_record(self) -> dict[str, Any]:
        with self._lock:
            return {
                "requests": self.requests,
                "input_tokens": self.input_tokens,
                "original_tokens": self.original_tokens,
                "saved_tokens": self.saved_tokens,
                "optimized_tokens": self.optimized_tokens,
                "token_growth": self.token_growth,
                "compactions_requested": self.compactions_requested,
                "compactions_applied": self.compactions_applied,
                "overflow_recoveries": self.overflow_recoveries,
                "failures": self.failures,
                "cache_hits": self.cache_hits,
                "cache_misses": self.cache_misses,
                "recovery_attempts": self.recovery_attempts,
                "by_task": dict(self.by_task),
                "optimization": dict(self.optimization),
                "provider_usage": {name: dict(values) for name, values in self.provider_usage.items()},
                "execution_usage": {name: dict(values) for name, values in self.execution_usage.items()},
            }

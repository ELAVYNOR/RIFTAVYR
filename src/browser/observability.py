"""Structured logs, in-process metrics, and failure classification."""

import json
import logging
import threading
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from browser.security.permissions import ensure_owner_only
from browser.security.redaction import RedactingFilter, redact

LOGGER_NAME = "browser"
_FIELDS = ("correlation_id", "request_id", "provider", "outcome", "seconds")


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, int] = {}
        self._timings: dict[str, tuple[int, float, float]] = {}

    def increment(self, name: str, provider: str = "") -> None:
        key = f"{name}:{provider}" if provider else name
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + 1

    def observe(self, name: str, provider: str, value: float) -> None:
        key = f"{name}:{provider}"
        with self._lock:
            count, total, peak = self._timings.get(key, (0, 0.0, 0.0))
            self._timings[key] = (count + 1, total + value, max(peak, value))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "counters": dict(self._counters),
                "timings": {
                    key: {"count": count, "average": total / count, "max": peak}
                    for key, (count, total, peak) in self._timings.items()
                },
            }


METRICS = Metrics()


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "at": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        for name in _FIELDS:
            value = getattr(record, name, None)
            if value is not None:
                entry[name] = redact(value) if isinstance(value, str) else value
        if record.exc_info:
            entry["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(entry, default=str)


class _OwnerOnlyHandler(RotatingFileHandler):
    def _open(self) -> Any:
        stream = super()._open()
        ensure_owner_only(Path(self.baseFilename))
        return stream


def configure_logging(
    path: Path, level: str, *, max_bytes: int = 5_000_000, backups: int = 5
) -> None:
    """Attaches one rotating JSON handler to the package logger; safe to call again."""
    logger = logging.getLogger(LOGGER_NAME)
    for handler in tuple(logger.handlers):
        if isinstance(handler, _OwnerOnlyHandler):
            logger.removeHandler(handler)
            handler.close()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handler = _OwnerOnlyHandler(path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactingFilter())
    logger.addHandler(handler)
    logger.setLevel(level)


_CATEGORIES = {
    "local_setup": {
        "CONFIGURATION_ERROR",
        "SECRET_STORE_ERROR",
        "STORAGE_ERROR",
        "BROWSER_PROCESS_ERROR",
        "BROWSER_CONTEXT_ERROR",
        "PROFILE_LOCKED",
    },
    "authentication": {"AUTHENTICATION_REQUIRED", "OAUTH_VALIDATION_ERROR"},
    "eligibility": {
        "AUTHORIZATION_DENIED",
        "INSUFFICIENT_SCOPE",
        "POLICY_BLOCKED",
        "INTEGRATION_NOT_AVAILABLE",
    },
    "provider_unavailable": {"PROVIDER_UNAVAILABLE", "COMPATIBILITY_FAILURE"},
    "transient": {"RATE_LIMITED", "TIMEOUT", "RESPONSE_INCOMPLETE", "EXECUTION_UNKNOWN"},
}


def classify_failure(code: str | None) -> str | None:
    if code is None:
        return None
    return next((name for name, codes in _CATEGORIES.items() if code in codes), "internal")

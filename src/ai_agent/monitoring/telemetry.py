"""Bounded telemetry with secret redaction. Prompts and completions are never recorded."""
from __future__ import annotations

from copy import deepcopy
import logging
import threading
import time
from collections import Counter, deque
from typing import Any, Callable, Mapping

__all__ = ["Telemetry"]

LOG = logging.getLogger("ai_agent")
_SENSITIVE = ("key", "token", "secret", "password", "authorization", "credential")
Sink = Callable[[str, Mapping[str, Any]], None]

_PRIVATE_FIELDS = frozenset({
    "prompt", "prompts", "system_prompt", "user_prompt", "raw_prompt", "messages",
    "completion", "completions", "raw_completion", "response_text", "request_body",
    "response_body", "raw_response", "cookie", "set_cookie", "reasoning_content",
    "raw_output", "input_text", "output_text", "prompt_text", "completion_text", "response_processed",
    "response_original", "system", "message_content", "request_messages", "access_token",
})


def _redact(fields: Mapping[str, Any]) -> dict[str, Any]:
    active: set[int] = set()

    def clean(value: Any, name: str = "") -> Any:
        key = name.casefold().replace("-", "_")
        if key in _PRIVATE_FIELDS:
            return "[redacted]"
        if any(part in key for part in _SENSITIVE):
            if key in {"token_count_source", "provider_token_source"} and value in (
                "provider_reported", "adapter_supplied", "estimated", "unknown", "mixed",
            ):
                return value
            if (key == "tokens" or key.endswith(("_tokens", "token_count"))) and (
                value is None or type(value) in (int, float)
            ):
                return value
            return "[redacted]"
        if value is None or type(value) in (str, int, float, bool):
            return value
        if id(value) in active:
            return "[circular]"
        active.add(id(value))
        try:
            if isinstance(value, Mapping):
                return {str(k): clean(v, str(k)) for k, v in value.items()}
            if isinstance(value, (list, tuple)):
                items = [clean(item) for item in value]
                return tuple(items) if isinstance(value, tuple) else items
            return "[redacted]"
        finally:
            active.remove(id(value))

    try:
        return clean(fields)
    except Exception as exc:  # noqa: BLE001 - redaction must fail closed
        LOG.warning("telemetry redaction failed: %s", type(exc).__name__)
        return {"redaction_failed": True}


class Telemetry:
    def __init__(self, buffer: int = 1000, enabled: bool = True) -> None:
        self.enabled = enabled
        self._events: deque[dict[str, Any]] = deque(maxlen=max(1, buffer))
        self._counters: Counter[str] = Counter()
        self._sinks: dict[object, tuple[Sink, str]] = {}
        self._lock = threading.Lock()

    def add_sink(self, sink: Sink, *, project: str = "") -> None:
        """A project sink is replaced on re-registration and never sees another project's events."""
        with self._lock:
            self._sinks[project or object()] = (sink, project)

    def remove_sink(self, project: str) -> None:
        with self._lock:
            self._sinks.pop(project, None)

    def emit(self, event: str, **fields: Any) -> None:
        if not self.enabled:
            return
        clean = _redact(fields)
        with self._lock:
            self._counters[event] += 1
            self._events.append({"event": event, "ts": time.time(), **clean})
            owner = clean.get("project")
            sinks = [s for s, p in self._sinks.values() if not p or owner == p]
        LOG.debug("%s %s", event, clean)
        for sink in sinks:
            try:
                sink(event, deepcopy(clean))
            except Exception:  # noqa: BLE001 - a broken sink must not break execution
                LOG.warning("telemetry sink failed for %s", event)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"counters": dict(self._counters), "events": deepcopy(list(self._events))}

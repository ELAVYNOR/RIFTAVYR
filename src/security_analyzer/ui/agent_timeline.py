"""Bounded, redacted reader for persisted agent event timelines."""
from __future__ import annotations

import json
from typing import Any

from security_analyzer.ui.sanitize import sanitize_display_text

_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_LINE_BYTES = 32 * 1024
_SENSITIVE_KEYS = {"authorization", "cookie", "set_cookie", "token", "password",
                   "secret", "api_key", "client_secret", "body", "payload", "content"}


def _safe(value: Any, *, key: str = "", depth: int = 0) -> Any:
    if depth > 5:
        return "[MAX_DEPTH]"
    if key.casefold().replace("-", "_") in _SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k)[:80]: _safe(v, key=str(k), depth=depth + 1)
                for k, v in list(value.items())[:30]}
    if isinstance(value, list):
        return [_safe(item, key=key, depth=depth + 1) for item in value[:30]]
    if isinstance(value, str):
        return sanitize_display_text(value, limit=2000)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return f"[OMITTED {type(value).__name__}]"


def read_agent_timeline(workspace, *, limit: int = 200) -> tuple[dict[str, Any], ...]:
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    path = workspace.resolve_path("agent_runtime/events.jsonl")
    if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
        return ()
    try:
        lines = path.read_bytes().splitlines()[-limit:]
    except OSError:
        return ()
    events = []
    for raw in lines:
        if len(raw) > _MAX_LINE_BYTES:
            continue
        try:
            item = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(item, dict) and item.get("scan_id") == workspace.scan_id:
            events.append(_safe(item))
    return tuple(events)


def read_agent_messages(workspace, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
    """Read the bounded agent communication timeline with sensitive fields redacted."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    path = workspace.resolve_path("agent_runtime/messages.jsonl")
    if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
        return ()
    try:
        lines = path.read_bytes().splitlines()[-limit:]
    except OSError:
        return ()
    messages = []
    for raw in lines:
        if len(raw) > _MAX_LINE_BYTES:
            continue
        try:
            item = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(item, dict) and item.get("scan_id") == workspace.scan_id:
            messages.append(_safe(item))
    return tuple(messages)

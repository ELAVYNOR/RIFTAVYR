"""Tool and sandbox execution history projections."""
from __future__ import annotations

import json
from typing import Any

from security_analyzer.ui.sanitize import sanitize_display_text

_MAX_FILE_BYTES = 4 * 1024 * 1024


def _read_jsonl(workspace, relative: str, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
    path = workspace.resolve_path(relative)
    if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
        return ()
    try:
        lines = path.read_bytes().splitlines()[-limit:]
    except OSError:
        return ()
    rows = []
    for raw in lines:
        if len(raw) > 32 * 1024:
            continue
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(value, dict):
            rows.append({str(k): sanitize_display_text(str(v), limit=1000) if isinstance(v, str) else v
                         for k, v in value.items()
                         if str(k).casefold() not in {"arguments", "payload", "body", "token", "secret", "password"}})
    return tuple(rows)


def read_tool_execution_history(workspace, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    return _read_jsonl(workspace, "agent_runtime/tool_history.jsonl", limit=limit)


def read_runtime_sessions(session_manager, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
    if session_manager is None:
        return ()
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    rows = session_manager.list()
    safe_fields = ("session_id", "scan_id", "status", "network_mode", "created_at",
                   "started_at", "finished_at", "exit_code", "timeout_sec",
                   "memory_mb", "cpu_count", "pids_limit", "error_code")
    return tuple({key: row.get(key) for key in safe_fields} for row in rows[-limit:])


def read_persisted_runtime_sessions(workspace, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
    """Read scan-local session metadata without needing a live Docker backend."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    try:
        payload = workspace.read_json("runtime/sessions.json")
    except (FileNotFoundError, ValueError, OSError):
        return ()
    if payload.get("scan_id") != workspace.scan_id or not isinstance(payload.get("sessions"), list):
        return ()
    fields = ("session_id", "scan_id", "status", "network_mode", "created_at",
              "started_at", "finished_at", "exit_code", "timeout_sec",
              "memory_mb", "cpu_count", "pids_limit", "error_code")
    rows = [row for row in payload["sessions"] if isinstance(row, dict)]
    return tuple({key: row.get(key) for key in fields} for row in rows[-limit:])


def active_tool_executions(events) -> tuple[dict[str, Any], ...]:
    """Project unmatched tool_started events as currently running invocations."""
    active: dict[str, dict[str, Any]] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        event_type = event.get("event_type")
        details = event.get("details") if isinstance(event.get("details"), dict) else {}
        invocation_id = details.get("invocation_id") or event.get("invocation_id")
        if not isinstance(invocation_id, str) or not invocation_id:
            continue
        if event_type == "tool_started":
            active[invocation_id] = {
                "invocation_id": invocation_id,
                "task_id": event.get("task_id"),
                "agent_id": event.get("agent_id"),
                "tool_name": details.get("tool_name", "unknown"),
                "risk": details.get("risk", "unknown"),
                "started_at": event.get("timestamp"),
                "status": "running",
            }
        elif event_type == "tool_finished":
            active.pop(invocation_id, None)
    return tuple(active.values())


"""Atomic scan-scoped persistence for sandbox sessions."""
from __future__ import annotations

import threading
from datetime import UTC, datetime
from typing import Any


class SessionStore:
    def __init__(self, workspace) -> None:
        self.workspace = workspace
        self.path = "runtime/sessions.json"
        self._lock = threading.RLock()

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                payload = self.workspace.read_json(self.path)
            except FileNotFoundError:
                return []
            sessions = payload.get("sessions", [])
            if not isinstance(sessions, list):
                raise ValueError("Runtime session store is malformed")
            return [item for item in sessions if isinstance(item, dict)]

    def get(self, session_id: str) -> dict[str, Any] | None:
        return next((item for item in self.list() if item.get("session_id") == session_id), None)

    def put(self, record: dict[str, Any]) -> None:
        with self._lock:
            sessions = {item["session_id"]: item for item in self.list()
                        if isinstance(item.get("session_id"), str)}
            sessions[record["session_id"]] = dict(record)
            self.workspace.write_json_atomic(self.path, {
                "schema_version": 1,
                "scan_id": self.workspace.scan_id,
                "updated_at": datetime.now(UTC).isoformat(),
                "sessions": list(sessions.values()),
            })

    def update(self, session_id: str, **changes: Any) -> dict[str, Any]:
        with self._lock:
            record = self.get(session_id)
            if record is None:
                raise KeyError(session_id)
            record.update(changes)
            self.put(record)
            return record

    def active(self) -> list[dict[str, Any]]:
        """Sessions that never reached a terminal state (candidates for interrupted-recovery)."""
        terminal = {"succeeded", "failed", "interrupted", "cancelled", "timed_out", "cleaned"}
        return [item for item in self.list() if item.get("status") not in terminal]

    def put_execution_state(self, state: dict[str, Any]) -> None:
        with self._lock:
            self.workspace.write_json_atomic("runtime/execution_state.json", {
                "schema_version": 1, "scan_id": self.workspace.scan_id,
                "updated_at": datetime.now(UTC).isoformat(), "state": state})

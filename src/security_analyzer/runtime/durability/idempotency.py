"""Idempotency keys; prevents duplicate execution of non-idempotent operations (Step 5)."""
from __future__ import annotations

import hashlib
import json
import threading
from typing import Any

from security_analyzer.runtime.durability.workflow_state import now

LEDGER_PATH = "runtime/idempotency.json"
STARTED, COMPLETED, FAILED = "started", "completed", "failed"


def idempotency_key(stage_id: str, operation: str, params: Any = None) -> str:
    raw = json.dumps([stage_id, operation, params], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def agent_task_key(execution_id: str, task_id: str) -> str:
    return idempotency_key("specialists", "agent_task", [execution_id, task_id])


class IdempotencyLedger:
    """Decision per key: 'run', 'reuse' (cached completed result) or 'blocked' (interrupted
    non-idempotent task whose side effects are unknown and need operator review)."""

    def __init__(self, workspace: Any) -> None:
        self.workspace = workspace
        self._lock = threading.RLock()

    def _load(self) -> dict[str, Any]:
        try:
            data = self.workspace.read_json(LEDGER_PATH)
            if isinstance(data.get("entries"), dict):
                return data
        except (OSError, ValueError):
            pass
        return {"schema_version": "1.0", "scan_id": self.workspace.scan_id, "entries": {}}

    def _save(self, data: dict[str, Any]) -> None:
        self.workspace.write_json_atomic(LEDGER_PATH, data)

    def begin(self, key: str, *, stage_id: str, operation: str, idempotent: bool) -> str:
        with self._lock:
            data = self._load()
            row = data["entries"].get(key)
            if row:
                if row["status"] == COMPLETED:
                    return "reuse"
                if row["status"] == STARTED and not idempotent:
                    return "blocked"
                if row["status"] == FAILED and not row.get("retryable", True):
                    return "blocked"
            data["entries"][key] = {"stage_id": stage_id, "operation": operation,
                                    "idempotent": idempotent, "status": STARTED,
                                    "started_at": now(),
                                    "attempts": (row or {}).get("attempts", 0) + 1}
            self._save(data)
            return "run"

    def complete(self, key: str, result: Any = None) -> None:
        with self._lock:
            data = self._load()
            row = data["entries"].get(key)
            if row is None:
                raise KeyError(key)
            row.update(status=COMPLETED, finished_at=now(), result=result)
            self._save(data)

    def fail(self, key: str, *, retryable: bool) -> None:
        with self._lock:
            data = self._load()
            row = data["entries"].get(key)
            if row is None:
                raise KeyError(key)
            row.update(status=FAILED, retryable=retryable, finished_at=now())
            self._save(data)

    def result(self, key: str) -> Any:
        return self._load()["entries"].get(key, {}).get("result")

    def interrupted(self) -> list[str]:
        return [k for k, v in self._load()["entries"].items() if v.get("status") == STARTED]

"""Append-only task journal helpers shared by completion-driven assessment stages."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any


def read_jsonl_rows(workspace: Any, relative_path: str) -> list[dict[str, Any]]:
    try:
        path = workspace.resolve_path(relative_path)
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            rows = []
            for line in handle:
                try:
                    value = json.loads(line)
                except (TypeError, ValueError):
                    continue
                if isinstance(value, dict):
                    rows.append(value)
            return rows
    except (OSError, AttributeError, TypeError):
        return []


def latest_task_states(workspace: Any, relative_path: str, scan_id: str) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for row in read_jsonl_rows(workspace, relative_path):
        if row.get("scan_id") != scan_id:
            continue
        task_id = str(row.get("task_id") or "")
        if task_id:
            latest[task_id] = row
    return latest


def append_task_state(
    workspace: Any, relative_path: str, *, scan_id: str, stage_id: str,
    task_id: str, task_type: str, target: str, state: str,
    attempt: int = 0, source_refs: list[str] | None = None,
    reason: str = "", error_class: str = "", artifact_refs: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    row = {
        "schema_version": 1, "scan_id": scan_id, "stage_id": stage_id,
        "task_id": task_id, "idempotency_key": task_id,
        "task_type": task_type, "target": target,
        "source_refs": list(source_refs or []), "state": state,
        "attempt": int(attempt), "reason": reason,
        "error_class": error_class,
        "artifact_refs": list(artifact_refs or []),
        "metadata": dict(metadata or {}),
        "updated_at": datetime.now(UTC).isoformat(),
    }
    workspace.append_jsonl(relative_path, row)
    return row

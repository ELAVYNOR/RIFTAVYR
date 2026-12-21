"""Append-only per-execution telemetry (agent_runtime/executions.jsonl); local only."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

EXECUTIONS_PATH = "agent_runtime/executions.jsonl"
FIELDS = ("scan_id", "stage_id", "agent_id", "task_id", "tool", "status", "started_at", "finished_at",
          "duration_sec", "retry_count", "failure_category", "failure_reason", "tokens_in", "tokens_out",
          "model", "provider", "cost_usd", "input_artifacts", "output_artifacts", "invocation_id")


def record_execution(workspace: Any, **fields: Any) -> None:
    row = {k: fields.get(k) for k in FIELDS}
    row["recorded_at"] = datetime.now(UTC).isoformat()
    row["failure_reason"] = str(row["failure_reason"] or "")[:300] or None
    try:
        path = workspace.resolve_path(EXECUTIONS_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, default=str) + "\n")
    except (OSError, AttributeError):
        pass  # telemetry must never fail a tool run


def load_executions(workspace: Any, limit: int = 200_000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        with workspace.resolve_path(EXECUTIONS_PATH).open(encoding="utf-8") as fh:
            for i, line in enumerate(fh):
                if i >= limit:
                    break
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    except (OSError, AttributeError):
        pass
    return rows

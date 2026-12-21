"""Summarize agent/task/tool activity without exporting prompts or secrets."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any


class AgentActivityReport:
    def build(self, workspace) -> dict[str, Any]:
        event_path = workspace.resolve_path("agent_runtime/events.jsonl")
        message_path = workspace.resolve_path("agent_runtime/messages.jsonl")
        tasks_path = workspace.resolve_path("agent_runtime/todos.json")
        counts = Counter()
        by_agent = defaultdict(Counter)
        errors = []
        for path in (event_path, message_path):
            if not path.is_file():
                continue
            with path.open(encoding="utf-8") as stream:
                for idx, line in enumerate(stream, 1):
                    if idx > 200000:
                        break
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    event = str(row.get("event") or row.get("event_type") or row.get("type") or "record")
                    counts[event] += 1
                    agent = str(row.get("agent_id") or "unknown")
                    by_agent[agent][event] += 1
                    if event in {"task_failed", "tool_failed", "agent_error"}:
                        errors.append({"event": event, "agent_id": agent, "timestamp": row.get("timestamp")})
                        if len(errors) >= 1000:
                            break
        tasks = {}
        if tasks_path.is_file():
            try:
                raw = json.loads(tasks_path.read_text(encoding="utf-8"))
                tasks = raw if isinstance(raw, dict) else {"items": raw if isinstance(raw, list) else []}
            except (ValueError, OSError):
                tasks = {"unreadable": True}
        from ai_agent.engine.agent_engine.telemetry.executions import load_executions

        runs = load_executions(workspace)
        by_tool = defaultdict(lambda: {"runs": 0, "failed": 0, "retries": 0, "duration_sec": 0.0})
        for r in runs:
            t = by_tool[str(r.get("tool") or "unknown")]
            t["runs"] += 1
            t["retries"] += int(r.get("retry_count") or 0)
            t["duration_sec"] += float(r.get("duration_sec") or 0)
            if r.get("status") not in ("succeeded", "completed"):
                t["failed"] += 1
        usage = {}
        try:
            from security_analyzer.reporting.usage_tracker import UsageTracker

            usage = UsageTracker().summarize(workspace)
        except Exception:  # noqa: BLE001 - optional usage telemetry
            usage = {}
        tools_unavailable = sorted({str(r.get("tool")) for r in runs if r.get("failure_category") == "not_installed"})
        return {
            "event_counts": dict(counts),
            "by_agent": {k: dict(v) for k, v in by_agent.items()},
            "error_events": errors,
            "task_plan_available": bool(tasks),
            "task_plan_keys": list(tasks)[:50],
            "tool_executions": {
                k: {**v, "duration_sec": round(v["duration_sec"], 3)} for k, v in sorted(by_tool.items())
            },
            "execution_count": len(runs),
            "tools_unavailable": tools_unavailable,
            "failed_executions": [
                {k: r.get(k) for k in ("tool", "stage_id", "task_id", "failure_category", "failure_reason")}
                for r in runs
                if r.get("failure_category")
            ][:500],
            "usage": usage,
        }

"""Unified read model for RIFTAVYR's live agent monitoring interface."""
from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.ui.agent_graph import build_agent_graph
from security_analyzer.ui.agent_timeline import read_agent_messages, read_agent_timeline
from security_analyzer.ui.approval_view import ApprovalQueueView
from security_analyzer.ui.execution_history import (
    active_tool_executions,
    read_persisted_runtime_sessions,
    read_runtime_sessions,
    read_tool_execution_history,
)
from security_analyzer.ui.finding_timeline import read_finding_timeline
from security_analyzer.ui.investigation_view import list_investigation_notes
from security_analyzer.ui.resource_monitor import resource_snapshot
from security_analyzer.ui.sanitize import sanitize_display_text


def _origin(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if parsed.scheme and parsed.hostname:
            port = parsed.port
            default = (parsed.scheme == "https" and port in (None, 443)) or (parsed.scheme == "http" and port in (None, 80))
            return f"{parsed.scheme}://{parsed.hostname}" + ("" if default else f":{port}")
    except ValueError:
        pass
    return "[unavailable]"


def _read_state(workspace) -> dict[str, Any]:
    try:
        state = workspace.read_json("agent_runtime/state.json")
    except (FileNotFoundError, ValueError, OSError):
        return {}
    if state.get("scan_id") != workspace.scan_id:
        return {}
    return state


class AgentDashboardService:
    """Poll-safe projection over existing coordinator and scan artifacts.

    No scanner, approval or runtime action is executed by snapshot().
    """
    def __init__(self, *, workspace, tasks=(), approval_manager=None,
                 intelligence=None, session_manager=None, resource_governor=None,
                 evidence_store=None, refresh_interval_sec: float = 1.0):
        if workspace is None or not workspace.scan_id:
            raise ValueError("An initialized scan workspace is required")
        if not 0.25 <= float(refresh_interval_sec) <= 30:
            raise ValueError("refresh_interval_sec must be between 0.25 and 30")
        self.workspace = workspace
        self.tasks = tuple(tasks or ())
        if approval_manager is None:
            from security_analyzer.governance.approval_manager import ApprovalManager
            approval_manager = ApprovalManager(workspace)
        if intelligence is None:
            from security_analyzer.intelligence.notes import InvestigationNotes
            intelligence = InvestigationNotes(workspace)
        self.approval_manager = approval_manager
        self.intelligence = intelligence
        self.session_manager = session_manager
        self.resource_governor = resource_governor
        self.evidence_store = evidence_store
        self.refresh_interval_sec = float(refresh_interval_sec)

    def reconcile_runtime_sessions(self) -> tuple[dict[str, Any], ...]:
        """Explicitly reconcile Docker session state; dashboard polling stays read-only."""
        if self.session_manager is None:
            raise RuntimeError("A live SessionManager is required to reconcile Docker sessions")
        return tuple(self.session_manager.recover())

    def snapshot(self) -> dict[str, Any]:
        state = _read_state(self.workspace)
        events = read_agent_timeline(self.workspace, limit=250)
        outcomes = state.get("outcomes") if isinstance(state.get("outcomes"), dict) else {}
        pending_ids = state.get("pending_task_ids") if isinstance(state.get("pending_task_ids"), list) else []
        graph_tasks = self.tasks
        if not graph_tasks:
            try:
                todo_state = self.workspace.read_json("agent_runtime/todos.json")
                planned = todo_state.get("tasks", {}) if todo_state.get("scan_id") == self.workspace.scan_id else {}
                target = str(state.get("target", ""))
                graph_tasks = tuple(SimpleNamespace(
                    task_id=row["task_id"],
                    scan_id=self.workspace.scan_id,
                    agent_id=row.get("agent_id", "unknown"),
                    role="unknown",
                    objective=row.get("title", ""),
                    target=target,
                    depends_on=tuple(row.get("depends_on", ())),
                    status=row.get("status", "pending"),
                ) for row in planned.values() if isinstance(row, dict))
            except (FileNotFoundError, KeyError, TypeError, ValueError):
                graph_tasks = ()
        graph = build_agent_graph(
            graph_tasks, outcomes=outcomes, pending_task_ids=pending_ids, events=events,
        )
        approvals = ApprovalQueueView(self.approval_manager).pending() if self.approval_manager else ()
        sessions = (
            read_runtime_sessions(self.session_manager, limit=100)
            if self.session_manager is not None
            else read_persisted_runtime_sessions(self.workspace, limit=100)
        )
        return {
            "scan_id": self.workspace.scan_id,
            "target_origin": _origin(str(state.get("target", ""))),
            "overall_status": str(state.get("overall_status", "unknown")),
            "updated_at": state.get("updated_at"),
            "graph": graph.to_dict(),
            "events": events,
            "messages": read_agent_messages(self.workspace, limit=100),
            "findings": read_finding_timeline(
                self.workspace, evidence_store=self.evidence_store, limit=100,
            ),
            "approvals": approvals,
            "notes": list_investigation_notes(self.intelligence, limit=100),
            "tool_history": read_tool_execution_history(self.workspace, limit=100),
            "active_tools": active_tool_executions(events),
            "runtime_sessions": sessions,
            "resources": resource_snapshot(self.resource_governor),
            "captured_at": datetime.now(UTC).isoformat(),
        }


def render_dashboard_text(snapshot: dict[str, Any]) -> str:
    graph = snapshot.get("graph", {})
    nodes = graph.get("nodes", []) if isinstance(graph, dict) else []
    counts: dict[str, int] = {}
    for node in nodes:
        status = str(node.get("status", "unknown"))
        counts[status] = counts.get(status, 0) + 1
    lines = [
        "RIFTAVYR AGENT DASHBOARD",
        f"Scan: {snapshot.get('scan_id', '?')}  Target: {snapshot.get('target_origin', '?')}",
        f"Overall: {snapshot.get('overall_status', 'unknown')}",
        "Agents/tasks: " + (", ".join(f"{key}={value}" for key, value in sorted(counts.items())) or "none"),
        f"Pending approvals: {len(snapshot.get('approvals', ())) }",
        f"Recent events: {len(snapshot.get('events', ())) }",
        f"Tool executions: {len(snapshot.get('tool_history', ())) }",
        f"Runtime sessions: {len(snapshot.get('runtime_sessions', ())) }",
        f"Investigation notes: {len(snapshot.get('notes', ())) }",
        "",
    ]
    for node in nodes:
        lines.append(f"[{node.get('status', '?')}] {node.get('agent_id')} · {node.get('task_id')}")
        lines.append(f"  {sanitize_display_text(str(node.get('objective', '')), limit=180)}")
    return "\n".join(lines)

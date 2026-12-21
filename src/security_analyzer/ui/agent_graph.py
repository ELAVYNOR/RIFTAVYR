"""Dependency graph projection for RIFTAVYR agent tasks."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable

from security_analyzer.ui.sanitize import sanitize_display_text


@dataclass(frozen=True, slots=True)
class AgentGraphNode:
    task_id: str
    agent_id: str
    role: str
    objective: str
    status: str
    dependencies: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AgentGraph:
    scan_id: str
    nodes: tuple[AgentGraphNode, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"scan_id": self.scan_id, "nodes": [asdict(node) for node in self.nodes]}


def build_agent_graph(tasks: Iterable[Any], *, outcomes: dict[str, Any] | None = None,
                      pending_task_ids: Iterable[str] = (),
                      events: Iterable[dict[str, Any]] = ()) -> AgentGraph:
    """Build a stable DAG projection; outcome/state data takes precedence over plan defaults."""
    task_list = tuple(tasks)
    outcome_map = outcomes or {}
    pending = set(pending_task_ids)
    event_status: dict[str, str] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        task_id = event.get("task_id")
        event_type = str(event.get("event_type", ""))
        status = str(event.get("status", ""))
        if not isinstance(task_id, str):
            continue
        if event_type == "task_started":
            event_status[task_id] = "running"
        elif event_type == "task_retry":
            event_status[task_id] = "retrying"
        elif event_type == "task_finished":
            event_status[task_id] = status.lower()
    nodes = []
    for task in task_list:
        task_id = str(getattr(task, "task_id", ""))
        raw = outcome_map.get(task_id, {})
        if hasattr(raw, "to_dict"):
            raw = raw.to_dict()
        if not isinstance(raw, dict):
            raw = {}
        status = event_status.get(
            task_id,
            str(raw.get("status") or getattr(getattr(task, "status", None), "value", "pending")),
        )
        if task_id in pending and status in {"pending", "PENDING"}:
            status = "pending"
        nodes.append(AgentGraphNode(
            task_id=task_id,
            agent_id=str(getattr(task, "agent_id", "unknown")),
            role=str(getattr(getattr(task, "role", None), "value", getattr(task, "role", "unknown"))),
            objective=sanitize_display_text(str(getattr(task, "objective", "")), limit=240),
            status=status.lower(),
            dependencies=tuple(getattr(task, "depends_on", ()) or ()),
        ))
    return AgentGraph(
        scan_id=str(getattr(task_list[0], "scan_id", "")) if task_list else "",
        nodes=tuple(nodes),
    )


def render_agent_graph(graph: AgentGraph) -> str:
    if not graph.nodes:
        return "No agent task graph is available."
    by_id = {node.task_id: node for node in graph.nodes}
    lines = [f"RIFTAVYR agent graph · scan {graph.scan_id}"]
    for node in graph.nodes:
        marker = {"succeeded": "[+]", "done": "[+]", "partial": "[~]",
                  "failed": "[x]", "cancelled": "[-]", "waiting_approval": "[!]",
                  "running": "[>]", "pending": "[ ]", "blocked": "[#]"}.get(node.status, "[?]")
        lines.append(f"{marker} {node.agent_id} / {node.task_id} ({node.role})")
        lines.append(f"    {node.objective}")
        for dependency in node.dependencies:
            dep = by_id.get(dependency)
            lines.append(f"    depends on: {dependency}" + (f" [{dep.status}]" if dep else " [missing]"))
    return "\n".join(lines)

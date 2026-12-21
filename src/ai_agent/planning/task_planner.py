"""Persistent task/TODO planner with dependency validation and crash recovery."""
from __future__ import annotations

import copy
import threading
from datetime import UTC, datetime
from typing import Any


class TaskPlanner:
    STATUSES = frozenset({"pending", "ready", "running", "waiting_approval", "done", "blocked", "failed", "cancelled"})
    PRIORITIES = frozenset({"low", "normal", "high", "critical"})

    def __init__(self, workspace) -> None:
        if workspace is None or not workspace.scan_id:
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace
        self._lock = threading.RLock()
        self._tasks: dict[str, dict[str, Any]] = {}
        try:
            data = workspace.read_json("agent_runtime/todos.json")
            if data.get("scan_id") == workspace.scan_id and isinstance(data.get("tasks"), dict):
                self._tasks = copy.deepcopy(data["tasks"])
                self._validate_loaded()
        except FileNotFoundError:
            pass
        self.recover_interrupted()

    def _validate_loaded(self) -> None:
        for key, task in self._tasks.items():
            if (not isinstance(task, dict) or task.get("task_id") != key
                    or task.get("status") not in self.STATUSES or task.get("priority") not in self.PRIORITIES
                    or not isinstance(task.get("depends_on"), list)
                    or any(dep not in self._tasks for dep in task["depends_on"])
                    or not isinstance(task.get("created_at"), str)):
                raise ValueError(f"corrupted persisted task record {key!r}")
        self._assert_acyclic()

    def _commit(self, task_id: str, previous: dict[str, Any] | None) -> None:
        try:
            self._save()
        except BaseException:
            if previous is None:
                self._tasks.pop(task_id, None)
            else:
                self._tasks[task_id] = previous
            raise

    def _save(self) -> None:
        self.workspace.write_json_atomic("agent_runtime/todos.json", {
            "schema_version": 1, "scan_id": self.workspace.scan_id,
            "updated_at": datetime.now(UTC).isoformat(), "tasks": self._tasks,
        })

    def add(self, *, task_id: str, title: str, agent_id: str,
            priority: str = "normal", depends_on: tuple[str, ...] = ()) -> dict[str, Any]:
        if not task_id or len(task_id) > 128 or not title.strip() or len(title) > 500:
            raise ValueError("invalid task identifier or title")
        if not agent_id or priority not in self.PRIORITIES:
            raise ValueError("invalid agent or priority")
        if task_id in depends_on or len(set(depends_on)) != len(depends_on):
            raise ValueError("invalid task dependencies")
        with self._lock:
            if task_id in self._tasks:
                raise ValueError("duplicate task_id")
            unknown = set(depends_on) - self._tasks.keys()
            if unknown:
                raise ValueError(f"unknown dependencies: {sorted(unknown)}")
            self._tasks[task_id] = {
                "task_id": task_id, "title": title.strip(), "agent_id": agent_id,
                "priority": priority, "depends_on": list(depends_on),
                "status": "pending", "created_at": datetime.now(UTC).isoformat(),
                "updated_at": datetime.now(UTC).isoformat(),
            }
            try:
                self._assert_acyclic()
            except ValueError:
                del self._tasks[task_id]
                raise
            self._commit(task_id, None)
            return copy.deepcopy(self._tasks[task_id])

    def _assert_acyclic(self) -> None:
        visiting, visited = set(), set()
        def visit(task_id: str) -> None:
            if task_id in visiting:
                raise ValueError("task dependency cycle")
            if task_id in visited:
                return
            visiting.add(task_id)
            for dep in self._tasks[task_id]["depends_on"]:
                visit(dep)
            visiting.remove(task_id)
            visited.add(task_id)
        for key in self._tasks:
            visit(key)

    def transition(self, task_id: str, status: str) -> dict[str, Any]:
        if status not in self.STATUSES:
            raise ValueError("invalid task status")
        with self._lock:
            task = self._tasks[task_id]
            if status == "ready" and any(self._tasks[d]["status"] != "done" for d in task["depends_on"]):
                raise ValueError("task dependencies are not complete")
            previous = copy.deepcopy(task)
            # A later coordinator invocation may intentionally rerun a task;
            # the new running state is an auditable subsequent attempt.
            task["status"] = status
            task["updated_at"] = datetime.now(UTC).isoformat()
            self._commit(task_id, previous)
            return copy.deepcopy(self._tasks[task_id])

    def recover_interrupted(self) -> int:
        changed = 0
        with self._lock:
            before = copy.deepcopy(self._tasks)
            for task in self._tasks.values():
                if task.get("status") == "running":
                    now = datetime.now(UTC).isoformat()
                    task["status"] = "pending"
                    task["recovered_at"] = task["updated_at"] = now
                    changed += 1
            if changed:
                try:
                    self._save()
                except BaseException:
                    self._tasks = before
                    raise
        return changed

    def next_tasks(self, *, limit: int = 20) -> tuple[dict[str, Any], ...]:
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        with self._lock:
            ready = [t for t in self._tasks.values()
                     if t["status"] in {"pending", "ready"}
                     and all(self._tasks[d]["status"] == "done" for d in t["depends_on"])]
            rank = {"critical": 0, "high": 1, "normal": 2, "low": 3}
            ready.sort(key=lambda t: (rank[t["priority"]], t["created_at"]))
            return tuple(copy.deepcopy(t) for t in ready[:limit])

    def list(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            return tuple(copy.deepcopy(t) for t in self._tasks.values())

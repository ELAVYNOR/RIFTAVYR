"""Reusable delegation scheduler (domain category->worker mapping is supplied by the project).

Production delegation scheduler with atomic lifecycle and recoverable state.

The specialist coordinator remains the sole executor. This scheduler owns only
delegation decisions and lifecycle metadata; it never executes tools or grants scope.
"""
from __future__ import annotations

import copy
import hashlib
import threading
from typing import Any, Callable, Mapping


DEFAULT_MAX_ACTIVE_PER_SPECIALIST = 3
_TERMINAL = {"completed", "failed", "cancelled"}
_VALID = {"pending", "queued", "running", *_TERMINAL}


class DelegationError(ValueError):
    pass


class DelegationScheduler:
    def __init__(
        self,
        *,
        budget: int = 100,
        scan_id: str = "",
        on_change: Callable[[dict[str, Any]], None] | None = None,
        category_worker: Mapping[str, str] | None = None,
        max_active_per_specialist: int = DEFAULT_MAX_ACTIVE_PER_SPECIALIST,
    ) -> None:
        self.category_worker: Mapping[str, str] = dict(category_worker or {})
        self.max_active_per_specialist = int(max_active_per_specialist)
        if type(budget) is not int or budget < 1:
            raise ValueError("delegation budget must be a positive integer")
        self.tasks: dict[str, dict[str, Any]] = {}
        self.budget = budget
        self.scan_id = str(scan_id or "")
        self._lock = threading.RLock()
        self._on_change = on_change

    def set_on_change(self, callback: Callable[[dict[str, Any]], None] | None) -> None:
        with self._lock:
            self._on_change = callback

    def _notify(self) -> None:
        callback = self._on_change
        if callback is not None:
            callback(self.snapshot())

    def _specialist(self, category: str) -> str:
        try:
            from ai_agent.engine.agent_engine.specialists.registry import default_registry
            spec = default_registry().for_category(category)
            if spec is not None:
                return str(getattr(spec, "agent_id", category))
        except Exception:  # noqa: BLE001 - registry can be absent in minimal installs
            pass
        return self.category_worker.get(category, "miscellaneous")

    def propose(
        self, *, category: str, endpoint: str, finding_id: str = "",
        creator: str = "root", prerequisites: tuple[str, ...] = (), priority: int = 0,
    ) -> dict[str, Any]:
        category = str(category or "").strip().lower()
        endpoint = str(endpoint or "").strip()[:2048]
        finding_id = str(finding_id or "").strip()[:128]
        creator = str(creator or "root").strip()[:128]
        if not category:
            raise DelegationError("category is required")
        if not finding_id:
            finding_id = "unlinked"
        if not isinstance(prerequisites, (tuple, list)) or any(not isinstance(x, str) for x in prerequisites):
            raise DelegationError("prerequisites must be task IDs")
        tid = "dt_" + hashlib.sha256(
            f"{category}|{endpoint}|{finding_id}".encode("utf-8", errors="replace")
        ).hexdigest()[:16]
        with self._lock:
            prior = self.tasks.get(tid)
            if prior is not None:
                return copy.deepcopy(prior)
            if len(self.tasks) >= self.budget:
                raise DelegationError("execution budget exhausted")
            missing = [p for p in prerequisites if p not in self.tasks]
            if missing:
                raise DelegationError("unknown prerequisite task")
            specialist = self._specialist(category)
            active = sum(
                1 for task in self.tasks.values()
                if task["specialist"] == specialist and task["status"] == "running"
            )
            task = {
                "task_id": tid, "category": category, "endpoint": endpoint,
                "finding_id": finding_id, "creator": creator, "specialist": specialist,
                "prerequisites": list(dict.fromkeys(prerequisites)),
                "priority": int(priority), "status": "pending" if active < self.max_active_per_specialist else "queued",
                "result_digest": "", "failure_reason": "", "created_by": "delegation_scheduler",
            }
            self.tasks[tid] = task
        self._notify()
        return copy.deepcopy(task)

    def ready(self) -> list[dict[str, Any]]:
        with self._lock:
            done = {tid for tid, task in self.tasks.items() if task["status"] == "completed"}
            ready = [
                copy.deepcopy(task) for task in self.tasks.values()
                if task["status"] in ("pending", "queued")
                and all(prereq in done for prereq in task["prerequisites"])
            ]
            return sorted(ready, key=lambda task: (-task["priority"], task["task_id"]))

    def start(self, task_id: str, *, worker_id: str) -> dict[str, Any]:
        worker_id = str(worker_id or "").strip()
        if not worker_id:
            raise DelegationError("worker_id is required")
        with self._lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise DelegationError("unknown delegation task")
            if task["status"] == "running":
                raise DelegationError("delegation task is already claimed")
            if task["status"] != "pending" and task["status"] != "queued":
                raise DelegationError(f"cannot start task in {task['status']} state")
            done = {tid for tid, row in self.tasks.items() if row["status"] == "completed"}
            if not all(prereq in done for prereq in task["prerequisites"]):
                raise DelegationError("delegation prerequisites are incomplete")
            active = sum(
                1 for row in self.tasks.values()
                if row["specialist"] == task["specialist"] and row["status"] == "running"
            )
            if active >= self.max_active_per_specialist:
                task["status"] = "queued"
                raise DelegationError("specialist concurrency limit reached")
            task["status"] = "running"
            task["worker_id"] = worker_id
        self._notify()
        return copy.deepcopy(task)

    def complete(
        self, task_id: str, *, confirmed_by: str, confirmed: bool,
        result_digest: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise DelegationError("unknown delegation task")
            if task["status"] != "running":
                raise DelegationError("task must be running before completion")
            done = {tid for tid, row in self.tasks.items() if row["status"] == "completed"}
            if not all(prerequisite in done for prerequisite in task["prerequisites"]):
                raise DelegationError("delegation prerequisites are incomplete at completion")
            if confirmed and confirmed_by == task["creator"]:
                raise DelegationError("an agent cannot confirm its own hypothesis")
            digest = str(result_digest or "")
            if digest and (len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest.lower())):
                raise DelegationError("result_digest must be a SHA-256 hex digest")
            task.update(
                status="completed", verdict="confirmed" if confirmed else "inconclusive",
                confirmed_by=str(confirmed_by or "")[:128], result_digest=digest,
            )
            self._promote_queued_locked(task["specialist"])
            result = copy.deepcopy(task)
        self._notify()
        return result

    def fail(self, task_id: str, *, reason: str) -> dict[str, Any]:
        with self._lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise DelegationError("unknown delegation task")
            if task["status"] not in ("running", "pending", "queued"):
                raise DelegationError("task is already terminal")
            task.update(status="failed", failure_reason=str(reason or "failed")[:300])
            self._promote_queued_locked(task["specialist"])
            result = copy.deepcopy(task)
        self._notify()
        return result

    def cancel(self, task_id: str, *, reason: str = "cancelled") -> dict[str, Any]:
        with self._lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise DelegationError("unknown delegation task")
            if task["status"] not in ("running", "pending", "queued"):
                raise DelegationError("task is already terminal")
            task.update(status="cancelled", failure_reason=str(reason)[:300])
            self._promote_queued_locked(task["specialist"])
            result = copy.deepcopy(task)
        self._notify()
        return result

    def _promote_queued_locked(self, specialist: str) -> None:
        active = sum(
            1 for row in self.tasks.values()
            if row["specialist"] == specialist and row["status"] == "running"
        )
        if active >= self.max_active_per_specialist:
            return
        done = {tid for tid, row in self.tasks.items() if row["status"] == "completed"}
        candidates = sorted(
            (row for row in self.tasks.values()
             if row["specialist"] == specialist and row["status"] == "queued"
             and all(p in done for p in row["prerequisites"])),
            key=lambda row: (-row["priority"], row["task_id"]),
        )
        for row in candidates[:self.max_active_per_specialist - active]:
            row["status"] = "pending"

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema_version": 2, "scan_id": self.scan_id, "budget": self.budget,
                "tasks": {key: copy.deepcopy(value) for key, value in self.tasks.items()},
            }

    @classmethod
    def restore(
        cls, snap: dict[str, Any], *,
        scan_id: str | None = None,
        on_change: Callable[[dict[str, Any]], None] | None = None,
    ) -> "DelegationScheduler":
        if not isinstance(snap, dict) or not isinstance(snap.get("tasks", {}), dict):
            raise DelegationError("invalid delegation snapshot")
        saved_scan = str(snap.get("scan_id") or "")
        if scan_id is not None and saved_scan and saved_scan != str(scan_id):
            raise DelegationError("delegation snapshot belongs to another scan")
        scheduler = cls(
            budget=int(snap.get("budget", 100)),
            scan_id=str(scan_id if scan_id is not None else saved_scan),
            on_change=on_change,
        )
        for tid, raw in snap.get("tasks", {}).items():
            if not isinstance(tid, str) or not isinstance(raw, dict) or raw.get("task_id") != tid:
                raise DelegationError("invalid delegation task record")
            task = copy.deepcopy(raw)
            if task.get("status") not in _VALID:
                raise DelegationError("invalid delegation task state")
            if task["status"] == "running":
                task["status"] = "pending"
                task.pop("worker_id", None)
            task["prerequisites"] = list(task.get("prerequisites") or [])
            scheduler.tasks[tid] = task
        if len(scheduler.tasks) > scheduler.budget:
            raise DelegationError("snapshot exceeds delegation budget")
        return scheduler

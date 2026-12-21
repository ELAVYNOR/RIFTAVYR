"""Agent execution state machine, durable ledger, slot limiter and cancellation scopes (Step 1)."""
from __future__ import annotations

import contextlib
import contextvars
import enum
import logging
import os
import signal
import subprocess
import threading
import uuid
from typing import Any, Callable

from security_analyzer.core.recoverable import IO_ERRORS
from security_analyzer.runtime.durability.idempotency import IdempotencyLedger, agent_task_key
from security_analyzer.runtime.durability.workflow_state import now

logger = logging.getLogger("security_analyzer.agent_execution")

LEDGER_PATH = "runtime/agent_executions.json"
SCHEMA_VERSION = "1.0"


class AgentState(enum.StrEnum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    RETRYING = "retrying"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


S = AgentState
TERMINAL = frozenset({S.COMPLETED, S.FAILED, S.CANCELLED, S.TIMED_OUT})
TRANSITIONS: dict[AgentState, frozenset[AgentState]] = {
    S.PENDING: frozenset({S.QUEUED, S.RUNNING, S.CANCELLED}),
    S.QUEUED: frozenset({S.RUNNING, S.PAUSED, S.CANCELLED}),
    S.RUNNING: frozenset({S.COMPLETED, S.FAILED, S.CANCELLED, S.TIMED_OUT, S.RETRYING, S.PAUSED}),
    S.PAUSED: frozenset({S.QUEUED, S.RUNNING, S.CANCELLED}),
    S.RETRYING: frozenset({S.QUEUED, S.RUNNING, S.FAILED, S.CANCELLED}),
    S.COMPLETED: frozenset(),
    S.FAILED: frozenset(),
    S.CANCELLED: frozenset(),
    S.TIMED_OUT: frozenset(),
}


class AgentCancelled(InterruptedError):
    """Raised inside an agent when its scope was cancelled."""


class AgentTimeoutError(TimeoutError):
    """Raised when an agent exceeds its maximum duration or its heartbeat expires."""


class InvalidTransition(RuntimeError):
    pass


# ---- cancellation scopes ---------------------------------------------------------------------------------------
_CURRENT: contextvars.ContextVar[CancelScope | None] = contextvars.ContextVar("agent_cancel_scope", default=None)


def current_scope() -> CancelScope | None:
    return _CURRENT.get()


def bind_scope(scope: CancelScope | None) -> None:
    _CURRENT.set(scope)


class CancelScope:
    """Per-attempt cancellation: an event plus cleanups (subprocess groups, browser sessions) that really terminate work."""

    def __init__(self, parent: threading.Event | None = None, grace_sec: float = 2.0) -> None:
        self.event = threading.Event()
        self.parent = parent
        self.grace_sec = grace_sec
        self.reason = ""
        self._lock = threading.Lock()
        self._cleanups: list[Callable[[], Any]] = []
        self._closed = False

    def is_set(self) -> bool:
        return self.event.is_set() or bool(self.parent is not None and self.parent.is_set())

    def check(self) -> None:
        if self.is_set():
            raise AgentCancelled(self.reason or "cancelled")

    def register_cleanup(self, fn: Callable[[], Any]) -> None:
        with self._lock:
            if not self._closed:
                self._cleanups.append(fn)
                return
        with contextlib.suppress(Exception):
            fn()

    def popen(self, args: Any, **kwargs: Any) -> subprocess.Popen:
        """Start a subprocess in its own process group so cancellation kills the whole tree."""
        self.check()
        kwargs.setdefault("start_new_session", True)
        proc = subprocess.Popen(args, **kwargs)  # noqa: S603 - caller supplies vetted argv
        self.register_cleanup(lambda: _kill_group(proc, self.grace_sec))
        return proc

    def cancel(self, reason: str = "cancelled") -> None:
        self.reason = self.reason or reason
        self.event.set()
        self.close()

    def close(self) -> None:
        with self._lock:
            cleanups, self._cleanups, self._closed = self._cleanups, [], True
        for fn in reversed(cleanups):
            with contextlib.suppress(Exception):
                fn()


def _kill_group(proc: subprocess.Popen, grace: float) -> None:
    if proc.poll() is not None:
        return
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, PermissionError):
        return
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5.0)):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, sig)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=wait)
        if proc.poll() is not None:
            return


# ---- scan-level cancellation registry (orchestrator -> agents) -------------------------------------------------
_SCAN_EVENTS: dict[str, list[threading.Event]] = {}
_SCAN_LOCK = threading.Lock()


def register_scan_cancel(scan_id: str, event: threading.Event) -> None:
    with _SCAN_LOCK:
        _SCAN_EVENTS.setdefault(scan_id, []).append(event)


def unregister_scan_cancel(scan_id: str, event: threading.Event) -> None:
    with _SCAN_LOCK:
        events = _SCAN_EVENTS.get(scan_id, [])
        if event in events:
            events.remove(event)
        if not events:
            _SCAN_EVENTS.pop(scan_id, None)


def cancel_scan(scan_id: str) -> int:
    with _SCAN_LOCK:
        events = list(_SCAN_EVENTS.get(scan_id, []))
    for ev in events:
        ev.set()
    return len(events)


# ---- hard concurrency limits -----------------------------------------------------------------------------------
class SlotLimiter:
    """Cancel-aware counting limiter whose limit is enforced, not requested."""

    def __init__(self, limit: int) -> None:
        self._cv = threading.Condition()
        self._limit = max(1, int(limit))
        self._used = 0
        self.peak = 0

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def used(self) -> int:
        return self._used

    def set_limit(self, limit: int) -> None:
        with self._cv:
            self._limit = max(1, int(limit))
            self._cv.notify_all()

    def acquire(self, cancelled: Callable[[], bool] = lambda: False, poll: float = 0.05) -> bool:
        with self._cv:
            while self._used >= self._limit:
                if cancelled():
                    return False
                self._cv.wait(poll)
            if cancelled():
                return False
            self._used += 1
            self.peak = max(self.peak, self._used)
            return True

    def release(self) -> None:
        with self._cv:
            self._used = max(0, self._used - 1)
            self._cv.notify()


GLOBAL_AGENT_LIMIT = 16
GLOBAL_SLOTS = SlotLimiter(GLOBAL_AGENT_LIMIT)


def set_global_agent_limit(limit: int) -> None:
    GLOBAL_SLOTS.set_limit(max(1, min(int(limit), GLOBAL_AGENT_LIMIT)))


# ---- durable ledger --------------------------------------------------------------------------------------------
class AgentExecutionLedger:
    """Persistent lifecycle record per agent task: state is written before work starts and results right after."""

    def __init__(self, workspace: Any = None, *, max_attempts: int = 3) -> None:
        self.workspace = workspace
        self.max_attempts = max_attempts
        self.run_id = "run_" + uuid.uuid4().hex[:16]
        self._lock = threading.RLock()
        self._idem = IdempotencyLedger(workspace) if workspace is not None else None
        self._data = self._load()

    # -- persistence
    def _load(self) -> dict[str, Any]:
        if self.workspace is not None:
            try:
                data = self.workspace.read_json(LEDGER_PATH)
                if isinstance(data.get("tasks"), dict) and data.get("execution_id"):
                    return data
            except (OSError, ValueError):
                pass
        return {"schema_version": SCHEMA_VERSION,
                "scan_id": str(getattr(self.workspace, "scan_id", "") or ""),
                "execution_id": "ex_" + uuid.uuid4().hex[:20], "created_at": now(), "tasks": {}}

    def _save(self) -> None:
        if self.workspace is None:
            return
        self._data["updated_at"] = now()
        try:
            self.workspace.write_json_atomic(LEDGER_PATH, self._data)
        except IO_ERRORS:
            logger.warning("agent ledger write failed")

    @property
    def execution_id(self) -> str:
        return self._data["execution_id"]

    # -- queries
    def row(self, task_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._data["tasks"].get(task_id)
            return dict(row) if row else None

    def state(self, task_id: str) -> AgentState | None:
        row = self.row(task_id)
        return AgentState(row["state"]) if row else None

    def result(self, task_id: str) -> Any:
        row = self.row(task_id)
        return row.get("result") if row and row["state"] == S.COMPLETED.value else None

    def rows(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(self._data["tasks"][k]) for k in sorted(self._data["tasks"])]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            by_state: dict[str, int] = {}
            for r in self._data["tasks"].values():
                by_state[r["state"]] = by_state.get(r["state"], 0) + 1
            return {"execution_id": self.execution_id, "run_id": self.run_id, "tasks": len(self._data["tasks"]),
                    "by_state": by_state,
                    "unfinished": sorted(k for k, r in self._data["tasks"].items()
                                         if AgentState(r["state"]) not in TERMINAL)}

    # -- lifecycle
    def register(self, task_id: str, agent_id: str, finding_id: str) -> str:
        """Returns 'reuse' for a completed task (never executed again) or 'run'."""
        with self._lock:
            row = self._data["tasks"].get(task_id)
            if row is None:
                row = {"task_id": task_id, "agent_id": agent_id, "finding_id": finding_id,
                       "state": S.PENDING.value, "attempts": 0, "created_at": now(), "history": [],
                       "idempotency_key": agent_task_key(self.execution_id, task_id)}
                self._data["tasks"][task_id] = row
                self._event(row, S.PENDING, "registered")
                self._save()
            return "reuse" if row["state"] == S.COMPLETED.value else "run"

    def touch(self, task_id: str) -> None:
        with self._lock:
            row = self._data["tasks"].get(task_id)
            if row:
                row["last_heartbeat_at"] = now()

    def transition(self, task_id: str, to: AgentState, *, reason: str = "", error: str = "",
                   failure_class: str = "", result: Any = None) -> None:
        with self._lock:
            row = self._data["tasks"][task_id]
            cur = AgentState(row["state"])
            if to not in TRANSITIONS[cur]:
                raise InvalidTransition(f"{task_id}: {cur.value} -> {to.value}")
            self._apply(row, to, reason, error, failure_class, result)
            self._save()

    def _apply(self, row: dict[str, Any], to: AgentState, reason: str, error: str, failure_class: str,
               result: Any) -> None:
        row["state"] = to.value
        row["updated_at"] = now()
        if to is S.RUNNING:
            row["attempts"] = int(row.get("attempts", 0)) + 1
            row["started_at"] = row["updated_at"]
            row["run_id"] = self.run_id
            row["last_heartbeat_at"] = row["updated_at"]
            row.pop("error", None)
        if error:
            row["error"] = error[:500]
        if failure_class:
            row["failure_class"] = failure_class
        if to is S.COMPLETED:
            row["result"] = result
        if to in TERMINAL:
            row["finished_at"] = row["updated_at"]
        self._event(row, to, reason, error=error, failure_class=failure_class)
        self._mirror_idempotency(row, to, failure_class)

    def _event(self, row: dict[str, Any], to: AgentState, reason: str, **extra: Any) -> None:
        entry = {"state": to.value, "at": now(), "attempt": int(row.get("attempts", 0)), "reason": reason,
                 **{k: str(v)[:300] for k, v in extra.items() if v}}
        row.setdefault("history", []).append(entry)
        row["history"] = row["history"][-100:]
        logger.info("agent_execution %s", {"execution_id": self.execution_id, "task_id": row["task_id"],
                                           "agent_id": row["agent_id"], **entry})

    def _mirror_idempotency(self, row: dict[str, Any], to: AgentState, failure_class: str) -> None:
        if self._idem is None:
            return
        key = row["idempotency_key"]
        try:
            if to is S.RUNNING:
                self._idem.begin(key, stage_id="specialists", operation=row["task_id"], idempotent=True)
            elif to is S.COMPLETED:
                self._idem.complete(key, {"state": to.value})
            elif to in (S.FAILED, S.CANCELLED, S.TIMED_OUT):
                self._idem.fail(key, retryable=failure_class not in ("permanent", "authorization", "scope"))
        except (KeyError, *IO_ERRORS):
            pass

    def complete(self, task_id: str, result: Any) -> None:
        self.transition(task_id, S.COMPLETED, reason="completed", result=result)

    # -- recovery
    def recover(self) -> list[dict[str, str]]:
        """After a restart: interrupted work becomes eligible again; COMPLETED results are never touched."""
        decisions: list[dict[str, str]] = []
        with self._lock:
            for tid, row in sorted(self._data["tasks"].items()):
                cur = AgentState(row["state"])
                new: AgentState | None = None
                why = ""
                if cur in (S.RUNNING, S.QUEUED, S.PAUSED):
                    new, why = S.RETRYING, f"interrupted while {cur.value}"
                elif cur in (S.CANCELLED, S.TIMED_OUT):
                    new, why = S.PENDING, f"re-opened after {cur.value}"
                elif cur is S.FAILED and row.get("failure_class") not in ("permanent", "authorization", "scope") \
                        and int(row.get("attempts", 0)) < self.max_attempts:
                    new, why = S.PENDING, "retryable failure re-opened"
                if new is None:
                    continue
                if new is S.RETRYING and int(row.get("attempts", 0)) >= self.max_attempts:
                    new, why = S.FAILED, f"{why}; attempts exhausted"
                    row["state"] = new.value
                    row["finished_at"] = now()
                    self._event(row, new, why)
                else:
                    row["state"] = new.value
                    row.pop("finished_at", None)
                    self._event(row, new, why)
                row["updated_at"] = now()
                decisions.append({"task_id": tid, "from": cur.value, "to": new.value, "reason": why})
            if decisions:
                self._save()
        return decisions

    def plan(self) -> dict[str, list[str]]:
        with self._lock:
            reuse = [k for k, r in self._data["tasks"].items() if r["state"] == S.COMPLETED.value]
            rerun = [k for k, r in self._data["tasks"].items()
                     if AgentState(r["state"]) not in TERMINAL or r["state"] in (S.CANCELLED.value, S.TIMED_OUT.value)]
            blocked = [k for k, r in self._data["tasks"].items() if r["state"] == S.FAILED.value]
        return {"reuse": sorted(reuse), "rerun": sorted(rerun), "blocked": sorted(blocked)}


_LEDGERS: dict[str, AgentExecutionLedger] = {}
_LEDGERS_LOCK = threading.Lock()


def get_ledger(workspace: Any, *, max_attempts: int = 3) -> AgentExecutionLedger:
    """One ledger instance per scan directory so orchestrator and coordinator share the same state."""
    key = str(getattr(workspace, "scan_dir", None) or id(workspace))
    with _LEDGERS_LOCK:
        led = _LEDGERS.get(key)
        if led is None:
            led = _LEDGERS[key] = AgentExecutionLedger(workspace, max_attempts=max_attempts)
        return led


__all__ = ["AgentCancelled", "AgentExecutionLedger", "AgentState", "AgentTimeoutError", "CancelScope",
           "GLOBAL_SLOTS", "InvalidTransition", "SlotLimiter", "TERMINAL", "TRANSITIONS", "bind_scope",
           "cancel_scan", "current_scope", "get_ledger", "register_scan_cancel", "set_global_agent_limit",
           "unregister_scan_cancel"]

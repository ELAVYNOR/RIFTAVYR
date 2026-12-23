from __future__ import annotations

import contextlib
import contextvars
import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any, Callable

from ai_agent.engine import host as _engine_host
from ai_agent.engine.agent_engine.specialists.base import ToolView
from ai_agent.engine.agent_engine.specialists.contracts import OUTPUT_FILES, SCHEMA_VERSION
from ai_agent.engine.agent_engine.specialists.registry import SpecialistRegistry, default_registry
from ai_agent.engine.agent_engine.specialists.reviewer import ReviewerAgent

DelegationError = _engine_host.load("intelligence.delegation", "DelegationError")
DelegationScheduler = _engine_host.load("intelligence.delegation", "DelegationScheduler")
GLOBAL_SLOTS = _engine_host.load("runtime.durability.agent_execution", "GLOBAL_SLOTS")
TRANSITIONS = _engine_host.load("runtime.durability.agent_execution", "TRANSITIONS")
AgentCancelled = _engine_host.load("runtime.durability.agent_execution", "AgentCancelled")
AgentExecutionLedger = _engine_host.load("runtime.durability.agent_execution", "AgentExecutionLedger")
AgentState = _engine_host.load("runtime.durability.agent_execution", "AgentState")
AgentTimeoutError = _engine_host.load("runtime.durability.agent_execution", "AgentTimeoutError")
CancelScope = _engine_host.load("runtime.durability.agent_execution", "CancelScope")
SlotLimiter = _engine_host.load("runtime.durability.agent_execution", "SlotLimiter")
bind_scope = _engine_host.load("runtime.durability.agent_execution", "bind_scope")
get_ledger = _engine_host.load("runtime.durability.agent_execution", "get_ledger")
register_scan_cancel = _engine_host.load("runtime.durability.agent_execution", "register_scan_cancel")
set_global_agent_limit = _engine_host.load("runtime.durability.agent_execution", "set_global_agent_limit")
unregister_scan_cancel = _engine_host.load("runtime.durability.agent_execution", "unregister_scan_cancel")
classify_failure = _engine_host.load("runtime.durability.failure_classifier", "classify_failure")
is_retryable = _engine_host.load("runtime.durability.failure_classifier", "is_retryable")
Heartbeat = _engine_host.load("runtime.durability.heartbeat", "Heartbeat")
RetryPolicy = _engine_host.load("runtime.durability.retry_policy", "RetryPolicy")

SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


class SharedResultStore:
    """Authoritative results are owned by the assigned agent; other agents cannot overwrite them."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[str, dict[str, Any]] = {}

    def write(self, agent_id: str, task_id: str, row: dict[str, Any]) -> bool:
        with self._lock:
            prior = self._rows.get(task_id)
            if prior is not None and prior["agent_id"] != agent_id:
                return False
            self._rows[task_id] = {**row, "agent_id": agent_id}
            return True

    def all(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._rows[k] for k in sorted(self._rows)]


def _run_with_scope(fn: Callable[[], Any], scope: CancelScope, seconds: float, *, beat_key: str = "",
                    heartbeat: Heartbeat | None = None, stale_after: float | None = None,
                    orphans: list[str] | None = None) -> Any:
    """Run `fn` in a worker thread bound to `scope`. On timeout, cancellation or heartbeat expiry the scope is
    cancelled (subprocess groups and browser sessions are terminated, every further tool call is refused)."""
    box: dict[str, Any] = {}
    ctx = contextvars.copy_context()

    def target() -> None:
        def bound() -> Any:
            bind_scope(scope)
            return fn()
        try:
            box["value"] = ctx.run(bound)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    t = threading.Thread(target=target, name="specialist-attempt", daemon=True)
    t.start()
    deadline = time.monotonic() + seconds
    failure: BaseException | None = None
    while t.is_alive():
        t.join(0.05)
        if not t.is_alive():
            break
        if scope.is_set():
            failure = AgentCancelled(scope.reason or "cancelled")
        elif time.monotonic() >= deadline:
            failure = AgentTimeoutError(f"specialist exceeded {seconds}s")
        elif heartbeat is not None and beat_key and heartbeat.is_stale(beat_key, stale_after):
            failure = AgentTimeoutError("agent heartbeat expired")
        if failure is not None:
            scope.cancel(str(failure))
            t.join(scope.grace_sec + 1.0)
            if t.is_alive() and orphans is not None:
                orphans.append(t.name)  # pure-Python code cannot be killed; its tool access is fenced off
            raise failure
    if "error" in box:
        raise box["error"]
    return box["value"]


class SpecialistCoordinator:
    def __init__(self, *, registry: SpecialistRegistry | None = None, scope_engine: Any,
                 tool_executors: dict[str, Callable[..., Any]], runner: Callable[..., dict[str, Any]],
                 max_concurrency: int = 4, memory: Any = None, ledger: AgentExecutionLedger | None = None,
                 heartbeat_stale_sec: float | None = None, retry_policy: RetryPolicy | None = None,
                 sleep: Callable[[float], bool] | None = None,
                 delegation_scheduler: DelegationScheduler | None = None,
                 assessment_mode: str = "active") -> None:
        self.registry = registry or default_registry()
        if assessment_mode not in {"active", "inactive"}:
            raise ValueError("assessment_mode must be 'active' or 'inactive'")
        self.assessment_mode = assessment_mode
        self.scope_engine, self.tool_executors, self.runner = scope_engine, tool_executors, runner
        self.max_concurrency = max(1, min(int(max_concurrency), 16))
        self.memory = memory
        self.reviewer = ReviewerAgent()
        self.store = SharedResultStore()
        self.cancel = threading.Event()
        self._sems: dict[str, SlotLimiter] = {}
        self._sems_lock = threading.Lock()
        self.ledger = ledger or AgentExecutionLedger(None)
        self.heartbeat = Heartbeat()
        self.heartbeat_stale_sec = heartbeat_stale_sec
        self.retry_policy = retry_policy or RetryPolicy(max_attempts=3, base_delay=0.5, max_delay=8.0, jitter=0.25)
        self._sleep = sleep or (lambda sec: self.cancel.wait(sec))
        self.orphans: list[str] = []
        self.decisions: list[dict[str, Any]] = []
        self.reviews: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.peak_concurrency = 0
        self._active = 0
        self.delegation = delegation_scheduler or DelegationScheduler()

    # ---- planning -------------------------------------------------------------------------------------------
    def plan(self, reconciled: list[dict[str, Any]], exploitation: list[dict[str, Any]] | None = None,
             source_context: dict[str, dict[str, Any]] | None = None,
             graph: dict[str, Any] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        by_task_status = {r["finding_id"]: r for r in (exploitation or [])}
        tasks, skipped, seen = [], [], set()
        ranked = sorted(reconciled, key=lambda f: (-(SEV_RANK.get(f.get("severity", "INFO"), 1) * 2 + (0 if f.get("evidence_complete") else 1)),
                                                   f["finding_id"]))
        for f in ranked:
            spec_holder = self.registry.for_category(f["category"])
            if spec_holder is None:
                skipped.append({"finding_id": f["finding_id"], "reason": "no specialist for category"})
                continue
            ex = by_task_status.get(f["finding_id"])
            if ex and ex.get("status") in ("confirmed", "false_positive"):
                skipped.append({"finding_id": f["finding_id"], "reason": f"exploitation already {ex['status']}"})
                continue
            agent_id = spec_holder.spec.agent_id
            key = (agent_id, f["finding_id"])
            soft = (agent_id, f["category"], f.get("endpoint"), f.get("parameter"), f.get("identity_id"))
            if key in seen or soft in seen:
                skipped.append({"finding_id": f["finding_id"], "reason": "duplicate investigation"})
                continue
            seen.add(key)
            seen.add(soft)
            ctx: dict[str, Any] = {"reconciled": {"evidence_ids": f.get("evidence_ids", []), "verdict": f.get("verdict"),
                                                  "provenance_tools": sorted({p["tool"] for p in f.get("provenance", [])})}}
            if ex:
                ctx["exploitation"] = {"status": ex["status"], "reason": ex.get("status_reason"),
                                       "evidence_id": (ex.get("evidence") or {}).get("evidence_id")}
            if f.get("source_file") and source_context and f["source_file"] in source_context:
                ctx["source"] = source_context[f["source_file"]]
            if graph:
                view_for = _engine_host.load("integrations.sast.agentic.graph_query", "view_for")
                route_key = _engine_host.load("integrations.sast.agentic.route_analysis", "route_key")
                from urllib.parse import urlparse
                gview = view_for(graph, agent_id, route_key=route_key(urlparse(str(f.get("endpoint") or "")).path),
                                 method=f.get("method", ""), source_file=f.get("source_file", ""))
                if gview:
                    ctx["graph"] = gview
            delegated = self.delegation.propose(
                category=str(f["category"]),
                endpoint=str(f.get("endpoint") or ""),
                finding_id=str(f["finding_id"]),
                creator="root",
                priority=SEV_RANK.get(str(f.get("severity", "INFO")).upper(), 1),
            )
            tasks.append({"task_id": "st_" + hashlib.sha256("|".join(map(str, key)).encode()).hexdigest()[:20],
                          "delegation_task_id": delegated["task_id"],
                          "agent_id": agent_id, "finding_id": f["finding_id"], "category": f["category"],
                          "endpoint": f.get("endpoint", ""), "parameter": f.get("parameter", ""),
                          "method": f.get("method", ""), "identity_id": f.get("identity_id", "anonymous"),
                          "severity": f.get("severity", "INFO"), "assessment_mode": self.assessment_mode,
                          "context": ctx})
        return tasks, skipped

    # ---- execution ------------------------------------------------------------------------------------------
    def _known_evidence(self, task: dict[str, Any]) -> set[str]:
        ctx = task["context"]
        ids = set(ctx.get("reconciled", {}).get("evidence_ids", []))
        ev = (ctx.get("exploitation") or {}).get("evidence_id")
        if ev:
            ids.add(ev)
        if ctx.get("source"):
            ids.update(ctx["source"].get("evidence_ids", []))
        if ctx.get("graph"):
            ids.update(ctx["graph"].get("evidence_ids", []))
        return ids

    def _agent_slots(self, spec: Any) -> SlotLimiter:
        with self._sems_lock:
            return self._sems.setdefault(spec.agent_id, SlotLimiter(spec.max_parallel))

    def _beat(self, task_id: str) -> None:
        self.heartbeat.beat(f"agent:{task_id}", "alive")
        self.ledger.touch(task_id)

    def _run_one(self, task: dict[str, Any]) -> None:
        agent = self.registry.get(task["agent_id"])
        spec = agent.spec
        tid = task["task_id"]
        started_mono = time.monotonic()
        record: dict[str, Any] = {"task_id": tid, "agent_id": spec.agent_id, "finding_id": task["finding_id"],
                                  "execution_id": self.ledger.execution_id, "started_at": datetime.now(UTC).isoformat(),
                                  "status": "pending", "attempts": 0, "tool_calls": [], "reasoning_summary": ""}
        delegation_id = str(task.get("delegation_task_id") or "")
        try:
            if delegation_id:
                delegated = self.delegation.tasks.get(delegation_id)
                if delegated is None:
                    raise DelegationError("delegation task missing from scheduler")
                if delegated.get("status") != "completed":
                    self.delegation.start(delegation_id, worker_id=spec.agent_id)
                if self.ledger.register(tid, spec.agent_id, task["finding_id"]) == "reuse":
                    self._reuse(task, record)
                else:
                    self._attempt_loop(agent, spec, task, record)
            elif self.ledger.register(tid, spec.agent_id, task["finding_id"]) == "reuse":
                self._reuse(task, record)
            else:
                self._attempt_loop(agent, spec, task, record)
        except Exception as exc:  # noqa: BLE001 - failure isolation
            record["status"] = "failed"
            record["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            with contextlib.suppress(Exception):
                self.ledger.transition(tid, AgentState.FAILED, error=record["error"], failure_class="permanent")
        finally:
            if delegation_id:
                with contextlib.suppress(Exception):
                    if record["status"] == "completed":
                        self.delegation.complete(
                            delegation_id, confirmed_by="independent_reviewer",
                            confirmed=(
                                record.get("agent_verdict") == "supported"
                                and record.get("review_verdict") == "upheld"
                            ),
                        )
                    elif record["status"] in {"cancelled", "CANCELLED"}:
                        self.delegation.cancel(delegation_id, reason=str(record.get("error") or "cancelled"))
                    elif record["status"] not in {"completed"}:
                        self.delegation.fail(delegation_id, reason=str(record.get("error") or record["status"]))
        record["duration_ms"] = int((time.monotonic() - started_mono) * 1000)
        record["finished_at"] = datetime.now(UTC).isoformat()
        with self._lock:
            self.decisions.append(record)
        if self.memory is not None and record["status"] == "completed" and not record.get("reused"):
            with contextlib.suppress(Exception):  # memory is advisory
                self.memory.add(agent_id=spec.agent_id, kind="investigation_result", task_id=tid,
                                content=f"{task['category']} {task['finding_id']}: {record['reasoning_summary']}"[:2000],
                                evidence_refs=tuple(sorted(self._known_evidence(task)))[:20])

    def _reuse(self, task: dict[str, Any], record: dict[str, Any]) -> None:
        stored = self.ledger.result(task["task_id"]) or {}
        row, review = stored.get("row"), stored.get("review")
        if not row or not self.store.write(row["agent_id"], task["task_id"], row):
            raise ValueError("completed task has no restorable result")
        if review:
            with self._lock:
                self.reviews.append(review)
        record.update(status="completed", reused=True, attempts=int(self.ledger.row(task["task_id"])["attempts"]),
                      reasoning_summary=str(row.get("reasoning_summary", ""))[:1000],
                      review_verdict=str((review or {}).get("verdict") or row.get("review_verdict") or ""))

    def _attempt_loop(self, agent: Any, spec: Any, task: dict[str, Any], record: dict[str, Any]) -> None:
        tid = task["task_id"]
        agent_slots = self._agent_slots(spec)
        max_attempts = max(1, min(spec.max_attempts, self.retry_policy.max_attempts))
        while True:
            if self.cancel.is_set():
                self._finish(record, tid, AgentState.CANCELLED, reason="cancelled before start")
                return
            cur = self.ledger.state(tid)
            if cur in (AgentState.PENDING, AgentState.RETRYING, AgentState.PAUSED):
                self.ledger.transition(tid, AgentState.QUEUED, reason="waiting for execution slot")
            if not agent_slots.acquire(self.cancel.is_set):
                self._finish(record, tid, AgentState.CANCELLED, reason="cancelled while queued")
                return
            if not GLOBAL_SLOTS.acquire(self.cancel.is_set):
                agent_slots.release()
                self._finish(record, tid, AgentState.CANCELLED, reason="cancelled while queued")
                return
            scope = CancelScope(parent=self.cancel)
            tools: ToolView | None = None
            retry_error: str | None = None
            try:
                with self._lock:
                    self._active += 1
                    self.peak_concurrency = max(self.peak_concurrency, self._active)
                self.ledger.transition(tid, AgentState.RUNNING, reason="attempt started")  # persisted before work
                record["attempts"] = int(self.ledger.row(tid)["attempts"])
                beat_key = f"agent:{tid}"
                self._beat(tid)
                tools = ToolView(spec, self.tool_executors, self.scope_engine, scope,
                                 time.monotonic() + spec.max_seconds, on_beat=lambda: self._beat(tid))
                out = _run_with_scope(lambda: agent.execute(task, self.runner, tools), scope, spec.max_seconds,  # noqa: B023
                                      beat_key=beat_key, heartbeat=self.heartbeat,
                                      stale_after=self.heartbeat_stale_sec, orphans=self.orphans)
                record["reasoning_summary"] = str(out["reasoning_summary"])[:1000]
                record["agent_verdict"] = str(out.get("verdict") or "")
                review = self.reviewer.review(out, task, self._known_evidence(task))
                record["review_verdict"] = str(review.get("verdict") or "")
                with self._lock:
                    self.reviews.append(review)
                row = {**out, "review_verdict": review["verdict"], "agent_id": spec.agent_id}
                if self.store.write(spec.agent_id, tid, row):
                    self.ledger.complete(tid, {"row": row, "review": review})  # result persisted immediately
                    record["status"] = "completed"
                else:
                    self.ledger.transition(tid, AgentState.FAILED, error="rejected_overwrite",
                                           failure_class="permanent")
                    record["status"] = "rejected_overwrite"
                return
            except AgentCancelled as exc:
                self._finish(record, tid, AgentState.CANCELLED, reason=str(exc) or "cancelled")
                return
            except AgentTimeoutError as exc:
                self._finish(record, tid, AgentState.TIMED_OUT, reason=str(exc), error=str(exc),
                             failure_class="timeout")
                return
            except Exception as exc:  # noqa: BLE001 - classified below
                failure = classify_failure(exc)
                err = f"{type(exc).__name__}: {str(exc)[:200]}"
                record["error"] = err
                if failure.value == "cancelled":
                    self._finish(record, tid, AgentState.CANCELLED, reason=err)
                    return
                if is_retryable(failure) and record["attempts"] < max_attempts and not self.cancel.is_set():
                    self.ledger.transition(tid, AgentState.RETRYING, reason="retryable failure", error=err,
                                           failure_class=failure.value)
                    retry_error = err
                else:
                    self._finish(record, tid, AgentState.FAILED, reason="not retryable or attempts exhausted",
                                 error=err, failure_class=failure.value)
                    record["failure_class"] = failure.value
                    return
            finally:
                scope.close()  # terminates leftover subprocess groups / browser sessions of this attempt
                self.heartbeat.forget(f"agent:{tid}")
                if tools is not None:
                    record["tool_calls"] = [{k: v for k, v in c.items() if k != "started"} for c in tools.calls]
                with self._lock:
                    self._active -= 1
                GLOBAL_SLOTS.release()
                agent_slots.release()
            if retry_error is not None:
                self._sleep(self.retry_policy.delay(record["attempts"]))  # slots released during backoff

    def _finish(self, record: dict[str, Any], tid: str, state: AgentState, *, reason: str = "", error: str = "",
                failure_class: str = "") -> None:
        record["status"] = state.value
        if error:
            record["error"] = error
        cur = self.ledger.state(tid)
        if cur is not None and state in TRANSITIONS[cur]:
            self.ledger.transition(tid, state, reason=reason, error=error, failure_class=failure_class)

    def run(self, tasks: list[dict[str, Any]]) -> dict[str, Any]:
        with ThreadPoolExecutor(max_workers=self.max_concurrency, thread_name_prefix="specialist") as pool:
            futures = [pool.submit(self._run_one, t) for t in tasks]
            for fut in futures:
                with contextlib.suppress(Exception):
                    fut.result()
        return {"decisions": sorted(self.decisions, key=lambda d: d["task_id"]), "results": self.store.all(),
                "reviews": sorted(self.reviews, key=lambda r: r["task_id"]), "peak_concurrency": self.peak_concurrency,
                "execution_id": self.ledger.execution_id, "orphaned_threads": list(self.orphans)}


def task_index_ids(tasks: list[dict[str, Any]]) -> set[str]:
    return {t["task_id"] for t in tasks}


# ---- reconciliation / exploitation connection ----------------------------------------------------------------
def to_reconciliation_raw(results: list[dict[str, Any]], tasks: dict[str, dict[str, Any]], artifact_path: str,
                          artifact_sha256: str) -> list[dict[str, Any]]:
    rows = []
    for r in results:
        t = tasks.get(r["task_id"])
        if not t or r["verdict"] != "supported" or r.get("review_verdict") != "upheld":
            continue
        rows.append({"finding_id": r["finding_id"], "title": r["summary"][:200], "category": r["category"],
                     "severity": t["severity"], "confidence": 0.6, "verdict": "LIKELY", "tool": r["agent_id"],
                     "stage_id": f"specialist_{r['agent_id']}", "location": t["endpoint"], "method": t["method"],
                     "parameter": t["parameter"], "identity_id": t["identity_id"], "evidence_ids": r["evidence_refs"],
                     "description": r["reasoning_summary"][:1000], "artifact_path": artifact_path,
                     "artifact_sha256": artifact_sha256})
    return rows


def run_specialists(workspace: Any, scope_engine: Any, runner: Callable[..., dict[str, Any]],
                    tool_executors: dict[str, Callable[..., Any]], *, max_concurrency: int = 4, memory: Any = None,
                    cancel: threading.Event | None = None, global_max_concurrency: int | None = None,
                    heartbeat_stale_sec: float | None = None,
                    assessment_mode: str = "active") -> dict[str, Any]:
    scan_id = str(workspace.scan_id)
    reconciled = workspace.read_json("reconciliation/reconciled_findings.json").get("data") or []
    exploitation = []
    with contextlib.suppress(Exception):
        exploitation = workspace.read_json("exploitation/exploitation_results.json").get("data") or []
    source_ctx: dict[str, dict[str, Any]] = {}
    try:
        for h in workspace.read_json("sast/reviewed_findings.json").get("data") or []:
            if h.get("status") != "rejected":
                src = h["source_location"]
                source_ctx.setdefault(src["path"], {"evidence_ids": [], "hypotheses": []})
                source_ctx[src["path"]]["hypotheses"].append({"line": h["line"], "cwe": h["cwe"], "status": h["status"]})
    except Exception:  # noqa: BLE001, S110
        pass
    if global_max_concurrency:
        set_global_agent_limit(global_max_concurrency)
    ledger = get_ledger(workspace)
    recovered = ledger.recover()
    delegation_path = "intelligence/delegation_scheduler.json"
    persist_lock = threading.Lock()

    def persist_delegation(snapshot: dict[str, Any]) -> None:
        with persist_lock:
            workspace.write_json_atomic(delegation_path, {
                "schema_version": 1, "scan_id": scan_id, "state": snapshot,
            })

    delegation_scheduler = None
    try:
        saved = workspace.read_json(delegation_path)
        if isinstance(saved, dict) and saved.get("scan_id") == scan_id and isinstance(saved.get("state"), dict):
            delegation_scheduler = DelegationScheduler.restore(
                saved["state"], scan_id=scan_id, on_change=persist_delegation,
            )
    except Exception:  # noqa: BLE001 - invalid scheduler state must not block safe coordinator recovery
        delegation_scheduler = None
    if delegation_scheduler is None:
        delegation_scheduler = DelegationScheduler(scan_id=scan_id, on_change=persist_delegation)
    app_graph = None
    with contextlib.suppress(Exception):
        loaded = workspace.read_json("sast/application_graph.json").get("data")
        if isinstance(loaded, dict) and loaded.get("scan_id") == scan_id:
            app_graph = loaded
    coord = SpecialistCoordinator(scope_engine=scope_engine, tool_executors=tool_executors, runner=runner,
                                  max_concurrency=max_concurrency, memory=memory, ledger=ledger,
                                  heartbeat_stale_sec=heartbeat_stale_sec,
                                  delegation_scheduler=delegation_scheduler,
                                  assessment_mode=assessment_mode)
    if cancel is not None:
        coord.cancel = cancel
    register_scan_cancel(scan_id, coord.cancel)
    try:
        tasks, skipped = coord.plan(reconciled, exploitation, source_ctx, app_graph)
        persist_delegation(coord.delegation.snapshot())
        report = coord.run(tasks)
        persist_delegation(coord.delegation.snapshot())
    finally:
        unregister_scan_cancel(scan_id, coord.cancel)
    wrap = lambda kind, data: {"schema_version": SCHEMA_VERSION, "scan_id": scan_id, "kind": kind, "data": data}  # noqa: E731
    task_index = {t["task_id"]: t for t in tasks}
    candidates = [r["finding_id"] for r in report["results"]
                  if r["verdict"] == "supported" and r.get("review_verdict") == "upheld"]
    docs = {"tasks": {"tasks": tasks, "skipped": skipped}, "results": report["results"], "reviews": report["reviews"],
            "decisions": report["decisions"],
            "executions": {"execution_id": ledger.execution_id, "run_id": ledger.run_id, "recovered": recovered,
                           "tasks": [r for r in ledger.rows() if r["task_id"] in task_index_ids(tasks)]}}
    files: dict[str, Any] = {}
    for key, data in docs.items():
        workspace.write_json_atomic(OUTPUT_FILES[key], wrap(key, data))
        files[key] = {"path": OUTPUT_FILES[key], "sha256": workspace.file_sha256(OUTPUT_FILES[key])}
    findings = to_reconciliation_raw(report["results"], task_index, OUTPUT_FILES["findings"], "")
    workspace.write_json_atomic(OUTPUT_FILES["findings"], wrap("findings", {"rows": findings, "tasks": task_index}))
    files["findings"] = {"path": OUTPUT_FILES["findings"], "sha256": workspace.file_sha256(OUTPUT_FILES["findings"])}
    counts: dict[str, int] = {}
    for d in report["decisions"]:
        counts[d["status"]] = counts.get(d["status"], 0) + 1
    manifest = {"schema_version": SCHEMA_VERSION, "scan_id": scan_id, "created_at": datetime.now(UTC).isoformat(),
                "files": files, "counts": {"tasks": len(tasks), "skipped": len(skipped), "by_status": counts,
                                           "peak_concurrency": report["peak_concurrency"],
                                           "orphaned_threads": len(report["orphaned_threads"])},
                "execution_id": ledger.execution_id,
                "exploitation_candidates": sorted(set(candidates))}
    workspace.write_json_atomic(OUTPUT_FILES["manifest"], manifest)
    return manifest

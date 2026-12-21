"""Durable workflow, artifact integrity and recovery (Step 5)."""
from __future__ import annotations

from typing import Any

from security_analyzer.core.recoverable import IO_ERRORS
from security_analyzer.runtime.durability.agent_execution import AgentExecutionLedger, AgentState, get_ledger
from security_analyzer.runtime.durability.artifact_lineage import LINEAGE_PATH, build_lineage
from security_analyzer.runtime.durability.artifact_manifest import write_artifact_manifest
from security_analyzer.runtime.durability.checkpoint import CheckpointWriter
from security_analyzer.runtime.durability.failure_classifier import FailureClass, classify_failure, is_retryable
from security_analyzer.runtime.durability.heartbeat import Heartbeat
from security_analyzer.runtime.durability.idempotency import IdempotencyLedger, idempotency_key
from security_analyzer.runtime.durability.recovery_validator import RecoveryDecision, record_recovery, validate_recovery
from security_analyzer.runtime.durability.retry_policy import RetryPolicy, run_with_retry
from security_analyzer.runtime.durability.workflow_state import build_workflow_state, config_fingerprint, now

HISTORY_PATH = "runtime/execution_history.json"
FAILURES_PATH = "runtime/failure_records.json"


class DurabilityManager:
    """Facade used by the orchestrator; every method is fail-safe except validate_resume."""

    def __init__(self, workspace: Any, definitions: dict[str, Any], order: list[str],
                 config: dict[str, Any], scope_fp: str, target: str) -> None:
        self.workspace, self.definitions, self.order = workspace, definitions, order
        self.config, self.scope_fp, self.target = config, scope_fp, target
        self.config_fp = config_fingerprint(config)
        self.attempts: dict[str, int] = {}
        self.history: list[dict[str, Any]] = []
        self.failures: list[dict[str, Any]] = []
        self.heartbeat = Heartbeat()
        self.agents = get_ledger(workspace)
        self.idempotency = IdempotencyLedger(workspace)
        self.checkpoints = CheckpointWriter(workspace)
        self.forced_rerun: set[str] = set()
        self.decision: RecoveryDecision | None = None
        self.strict = bool((config.get("durability") or {}).get("strict", False))
        self.write_failures: list[dict[str, Any]] = []
        self._load_prior()

    def _write(self, kind: str, fn: Any) -> bool:
        try:
            fn()
            return True
        except IO_ERRORS as exc:
            self.write_failures.append({"kind": kind, "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                                        "at": now()})
            self.write_failures = self.write_failures[-200:]
            if self.strict:
                raise
            return False

    def health(self) -> dict[str, Any]:
        failed = sorted({f["kind"] for f in self.write_failures})
        return {"status": "degraded" if failed else "healthy", "mode": "strict" if self.strict else "best_effort",
                "recoverable": not failed, "failed_writes": failed, "failures": list(self.write_failures[-50:])}

    def _load_prior(self) -> None:
        for path, attr, key in ((HISTORY_PATH, "history", "events"), (FAILURES_PATH, "failures", "records")):
            try:
                rows = self.workspace.read_json(path).get(key)
                if isinstance(rows, list):
                    setattr(self, attr, rows[-2000:])
            except (OSError, ValueError):
                pass
        for row in self.history:
            if row.get("event") == "stage_running" and row.get("stage_id"):
                self.attempts[row["stage_id"]] = max(self.attempts.get(row["stage_id"], 0),
                                                     int(row.get("attempt", 0)))

    def validate_resume(self) -> RecoveryDecision:
        strict = bool((self.config.get("durability") or {}).get("strict_config", False))
        decision = validate_recovery(self.workspace, config_fp=self.config_fp,
                                     scope_fp=self.scope_fp, strict_config=strict)
        record_recovery(self.workspace, decision)
        self.decision = decision
        if decision.allowed:
            self.forced_rerun = set(decision.plan.get("corrupted_artifacts", {})) | set(
                decision.plan.get("invalidated_downstream", []))
            recovered = self.agents.recover()
            self._event("agents_recovered", count=len(recovered), decisions=recovered[:50])
            self._event("resume_validated", reuse=len(decision.plan.get("reuse", [])),
                        rerun=len(decision.plan.get("rerun", [])), legacy=decision.legacy)
        return decision

    def _event(self, event: str, **fields: Any) -> None:
        self.history.append({"event": event, "at": now(), **fields})
        self.history = self.history[-2000:]

    def record_failure(self, stage_id: str, error: BaseException | str) -> FailureClass:
        failure = classify_failure(error)
        self.failures.append({"stage_id": stage_id, "class": failure.value,
                              "retryable": is_retryable(failure), "at": now(),
                              "error": str(error)[:500]})
        self.failures = self.failures[-2000:]
        return failure

    def on_stage_recorded(self, stage_id: str, status: str, error: str,
                          scan_state: dict[str, Any]) -> None:
        if status == "RUNNING":
            self.attempts[stage_id] = self.attempts.get(stage_id, 0) + 1
            self.heartbeat.beat(stage_id, "stage_started")
            self._event("stage_running", stage_id=stage_id, attempt=self.attempts[stage_id])
        else:
            self.heartbeat.beat(stage_id, f"stage_{status.lower()}", success=status != "FAILED")
            self._event("stage_finished", stage_id=stage_id, status=status,
                        attempt=self.attempts.get(stage_id, 0))
            if status == "FAILED" and error:
                self.record_failure(stage_id, error)
            self.forced_rerun.discard(stage_id)
        self.checkpoint(scan_state, reason=f"{stage_id}:{status}", current_stage=stage_id)

    def report_input_problems(self, scan_state: dict[str, Any]) -> list[str]:
        """Artifacts of completed stages whose recorded SHA-256 no longer matches disk."""
        from security_analyzer.runtime.durability.artifact_manifest import verify_artifacts
        bad: list[str] = []
        for stage_id, entry in scan_state.get("stages", {}).items():
            if entry.get("status") in ("SUCCESS", "PARTIAL") and stage_id not in (
                    "consolidated_reporting", "report_export_history"):
                bad += [f"{p['path']}({p['problem']})" for p in
                        verify_artifacts(self.workspace, entry.get("artifact_hashes") or {})]
        return bad

    def finalize(self, scan_state: dict[str, Any], overall: str) -> None:
        from security_analyzer.runtime.final_commit import write_final_commit_manifest
        self._event("pipeline_finished", overall_status=overall)
        self.checkpoint(scan_state, reason="pipeline_finished")
        self._write("final_commit", lambda: write_final_commit_manifest(
            self.workspace, scan_state, config_fp=self.config_fp, scope_fp=self.scope_fp))
        self._write("durability_health", lambda: self.workspace.write_json_atomic(
            "runtime/durability_health.json", self.health()))

    def checkpoint(self, scan_state: dict[str, Any], *, reason: str, current_stage: str = "") -> None:
        state: dict[str, Any] | None = None
        try:
            state = build_workflow_state(
                scan_id=str(self.workspace.scan_id), target=self.target, scan_state=scan_state,
                definitions=self.definitions, order=self.order, config_fp=self.config_fp,
                scope_fp=self.scope_fp, attempts=self.attempts, current_stage=current_stage,
                execution={"heartbeat": self.heartbeat.snapshot(),
                           "interrupted_operations": self.idempotency.interrupted(),
                           "agents": self.agents.snapshot()})
        except IO_ERRORS as exc:
            self.write_failures.append({"kind": "workflow_state", "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                                        "at": now()})
            if self.strict:
                raise
        if state is None:
            return
        ok = self._write("checkpoint", lambda: self.checkpoints.write(state, reason=reason))
        if ok:
            self._write("lineage", lambda: self.workspace.write_json_atomic(
                LINEAGE_PATH, build_lineage(state, str(self.workspace.scan_id))))
            by_stage = {s: i["output_artifacts"] for s, i in state["stages"].items()
                        if i["status"] in ("SUCCESS", "PARTIAL")}
            self._write("artifact_manifest", lambda: write_artifact_manifest(self.workspace, by_stage))
        self._write("history", lambda: self.workspace.write_json_atomic(HISTORY_PATH, {
            "schema_version": "1.0", "scan_id": self.workspace.scan_id, "events": self.history}))
        self._write("failure_records", lambda: self.workspace.write_json_atomic(FAILURES_PATH, {
            "schema_version": "1.0", "scan_id": self.workspace.scan_id, "records": self.failures}))


__all__ = ["AgentExecutionLedger", "AgentState", "DurabilityManager", "get_ledger", "FailureClass", "IdempotencyLedger", "RetryPolicy",
           "classify_failure", "idempotency_key", "is_retryable", "run_with_retry"]

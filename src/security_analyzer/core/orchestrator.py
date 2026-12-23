from __future__ import annotations

import contextlib
import hashlib
import inspect
import json
import logging
import os
import time
import traceback
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.coverage_tracker import CoverageTracker
from security_analyzer.core.exceptions import ArtifactValidationError, StageExecutionError
from security_analyzer.core.recoverable import IO_ERRORS, STORE_ERRORS
from security_analyzer.core.resource_governor import ResourceGovernor, ResourceLimitExceeded
from security_analyzer.core.scan_state import stamp_workflow_metadata
from security_analyzer.core.stage_registry import (
    STAGE_DEFINITIONS,
    StageDefinition,
    StageResult,
    StageStatus,
    compute_overall_status,
    validate_stage_artifacts,
)
from security_analyzer.core.target_context import TargetContext
from security_analyzer.core.workspace import WorkspaceManager
from security_analyzer.intelligence.coverage_registry import get_endpoint_coverage_registry
from security_analyzer.runtime.durability import DurabilityManager
from security_analyzer.runtime.final_commit import (
    FinalCommitError,
    commit_stage_artifacts,
    verify_stage_commit,
)
from security_analyzer.utils.redaction import scrub_text

logger = logging.getLogger(__name__)

_VOLATILE_JSON_KEYS = {
    "generated_at", "updated_at", "recorded_at", "timestamp",
    "first_observed", "last_observed", "first_seen", "last_seen",
    "provenance", "health",
}
_TERMINAL_REUSABLE_STATUSES = {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}
_SECRET_CONFIG_KEYS = ("password", "passwd", "token", "secret", "api_key", "apikey", "authorization", "cookie")
_AI_ONLY_CONFIG_KEYS = frozenset({
    "ai", "ai_triage", "agent_engine", "agents", "remediation", "durability",
    "specialists", "output_root",
})
_AI_CONFIG_STAGES = frozenset({
    "threat_model_planning", "evidence_verification", "ai_agent_investigation",
    "ai_triage", "ai_final_review", "remediation",
    "consolidated_reporting", "report_export_history",
})


def _strip_volatile_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _strip_volatile_fields(item)
            for key, item in value.items()
            if key not in _VOLATILE_JSON_KEYS
        }
    if isinstance(value, list):
        return [_strip_volatile_fields(item) for item in value]
    return value


def _canonical_hash(value: Any) -> str:
    canonical = json.dumps(_strip_volatile_fields(value), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _redact_config(value: Any) -> Any:
    """Keep a useful config snapshot while masking values under secret-like keys."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if any(part in str(key).lower() for part in _SECRET_CONFIG_KEYS):
                cleaned[str(key)] = "[REDACTED]"
            else:
                cleaned[str(key)] = _redact_config(item)
        return cleaned
    if isinstance(value, list):
        return [_redact_config(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_config(item) for item in value]
    return value


@dataclass
class ExecutionContext:
    target: str
    workspace: WorkspaceManager
    scope_engine: TargetContext
    coverage: CoverageTracker
    config: dict[str, Any]
    endpoint_coverage: Any = None
    upstream_artifacts: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    declared_upstream_outputs: dict[str, dict[str, Any] | None] = field(default_factory=dict)
    auth_manager: Any = None
    resource_governor: ResourceGovernor | None = None
    baseline_scan_id: str | None = None
    progress_callback: Callable[[dict[str, Any]], None] | None = None
    event_callback: Callable[[dict[str, Any]], None] | None = None

    def run_stage_convergence(self, **kwargs) -> tuple[Any, Any]:
        """Expose the shared bounded convergence lifecycle to registered stage runners."""
        from security_analyzer.runtime.convergence import run_stage_lifecycle
        return run_stage_lifecycle(self, **kwargs)


StageRunner = Callable[[ExecutionContext, StageDefinition], StageResult]


class PipelineOrchestrator:
    """Dependency-aware pipeline runner with provenance validation and deterministic resume."""

    def __init__(
        self,
        *,
        target: str,
        workspace: WorkspaceManager,
        scope_engine: TargetContext,
        coverage: CoverageTracker,
        config: dict[str, Any],
        definitions: tuple[StageDefinition, ...] = STAGE_DEFINITIONS,
    ) -> None:
        self.target = target
        self.workspace = workspace
        self.scope_engine = scope_engine
        self.coverage = coverage
        self.endpoint_coverage = get_endpoint_coverage_registry(workspace)
        self.assessment_mode = get_assessment_mode(config)
        self.config = config
        # Ensure every stage receives the same validated mode even when a caller
        # constructs the orchestrator with a partial settings mapping.
        self.config.setdefault("assessment", {})["mode"] = self.assessment_mode
        self.config["safe_mode"] = self.assessment_mode == "active"
        self.resource_governor = ResourceGovernor(config.get("limits", {}), workspace=workspace)

        ids = [definition.stage_id for definition in definitions]
        if len(set(ids)) != len(ids):
            raise StageExecutionError("Stage definitions contain duplicate stage IDs")
        if any(not stage_id or stage_id.strip() != stage_id for stage_id in ids):
            raise StageExecutionError("Stage IDs must be non-empty canonical strings")

        self.definitions = {definition.stage_id: definition for definition in definitions}
        self.ordered_ids = ids
        positions = {stage_id: index for index, stage_id in enumerate(ids)}

        for definition in definitions:
            dependencies = set(definition.dependencies)
            optional = set(definition.optional_dependencies)
            unknown = (dependencies | optional) - set(self.definitions)
            if unknown:
                raise StageExecutionError(
                    f"Stage {definition.stage_id!r} has unknown dependencies: {sorted(unknown)}"
                )
            if not optional.issubset(dependencies):
                raise StageExecutionError(
                    f"Optional dependencies must also be declared dependencies for {definition.stage_id!r}"
                )
            if len(definition.dependencies) != len(dependencies):
                raise StageExecutionError(f"Stage {definition.stage_id!r} has duplicate dependencies")
            later = [dep for dep in definition.dependencies if positions[dep] >= positions[definition.stage_id]]
            if later:
                raise StageExecutionError(
                    f"Dependencies must precede stage {definition.stage_id!r}: {later}"
                )
            artifact_paths = [spec.relative_path for spec in definition.artifacts]
            if len(artifact_paths) != len(set(artifact_paths)):
                raise StageExecutionError(f"Stage {definition.stage_id!r} declares duplicate artifact paths")

        self._runners: dict[str, StageRunner] = {}
        self._started: dict[str, tuple[str, float]] = {}
        self._cancelled = False
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self.durability = DurabilityManager(
            workspace, self.definitions, self.ordered_ids, config,
            self.scope_engine.policy.fingerprint(), target,
        )
        self.state = self._load_or_init_state()

    def add_listener(self, listener: Callable[[dict[str, Any]], None]) -> None:
        """Subscribe to progress events; listener errors never stop a scan."""
        self._listeners.append(listener)

    def _emit(self, event: dict[str, Any]) -> None:
        event.setdefault("scan_id", self.workspace.scan_id)
        event.setdefault("scan_dir", str(self.workspace.scan_dir))
        for listener in list(self._listeners):
            try:
                listener(dict(event))
            except Exception:  # noqa: BLE001 - listener errors never stop a scan
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)

    def _stage_progress_emitter(self, stage_id: str):
        def emit(payload: dict) -> None:
            self._emit({"type": "stage_progress", "stage_id": stage_id, **payload})
        return emit

    def _propagate_cancel(self) -> None:
        from security_analyzer.runtime.durability.agent_execution import cancel_scan
        self.resource_governor.cancel()
        cancel_scan(str(self.workspace.scan_id))

    def cancel(self) -> None:
        """Request that running work stops at its next safe cancellation point."""
        self._cancelled = True
        self._propagate_cancel()

    def _publish_artifacts(self) -> None:
        """Publish finished stages and capture governed process output on the bus."""
        try:
            from security_analyzer.runtime.artifact_bus import ArtifactBus
            bus = ArtifactBus(self.workspace)
            self.resource_governor.raw_sink = bus.record_process
            bus.sync_from_scan_state()
        except Exception:  # noqa: BLE001 - archiving must not fail a scan
            logging.getLogger(__name__).exception("artifact bus publish failed")

    def register_runner(self, stage_id: str, runner: StageRunner) -> None:
        if stage_id not in self.definitions:
            raise StageExecutionError(f"Unknown stage_id: {stage_id!r}")
        if not callable(runner):
            raise StageExecutionError(f"Runner for {stage_id!r} is not callable")
        if stage_id in self._runners:
            raise StageExecutionError(f"Runner already registered for stage_id: {stage_id!r}")
        self._runners[stage_id] = runner

    def replace_runner(self, stage_id: str, runner: StageRunner) -> None:
        """Deliberately swap an already-registered runner (tests, plugins)."""
        if stage_id not in self.definitions:
            raise StageExecutionError(f"Unknown stage_id: {stage_id!r}")
        if stage_id not in self._runners:
            raise StageExecutionError(f"No runner registered for stage_id: {stage_id!r}")
        if not callable(runner):
            raise StageExecutionError(f"Runner for {stage_id!r} is not callable")
        self._runners[stage_id] = runner

    def validate_runner_registry(self) -> None:
        """Fail bootstrap when any selected stage lacks its unique runner."""
        missing_contracts = sorted(
            stage_id for stage_id, definition in self.definitions.items()
            if not definition.final_output_dir
        )
        if missing_contracts:
            raise StageExecutionError(
                f"Selected stages lack final-output contracts: {', '.join(missing_contracts)}"
            )
        missing = sorted(set(self.definitions) - set(self._runners))
        if missing:
            raise StageExecutionError(
                f"Selected stages have no registered runner: {', '.join(missing)}"
            )

    def _default_stage_state(self, now: str) -> dict[str, Any]:
        return {
            "status": StageStatus.PENDING.value,
            "fingerprint": "",
            "upstream_fingerprints": {},
            "reusable_partial": False,
            "summary": "",
            "error": "",
            "artifacts": [],
            "started_at": "",
            "finished_at": "",
            "duration_sec": 0.0,
            "config_hash": "",
            "artifact_hashes": {},
            "metrics": {},
            "updated_at": now,
        }

    def _load_or_init_state(self) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        configured_baseline = str(self.config.get("baseline_scan_id") or "").strip()
        if self.workspace.state_file.exists():
            try:
                existing = self.workspace.read_json("scan_state.json")
            except IO_ERRORS as exc:
                raise StageExecutionError(f"Existing scan_state.json is invalid: {exc}") from exc
            if existing.get("scan_id") != self.workspace.scan_id:
                raise StageExecutionError("Existing scan_state.json belongs to a different scan")
            from security_analyzer.core.scan_state import migrate_legacy_stage_ids
            existing = migrate_legacy_stage_ids(existing)
            old_stages = existing.get("stages")
            if not isinstance(old_stages, dict):
                old_stages = {}

            normalized: dict[str, dict[str, Any]] = {}
            for stage_id in self.ordered_ids:
                entry = old_stages.get(stage_id)
                if not isinstance(entry, dict):
                    normalized[stage_id] = self._default_stage_state(now)
                    continue
                merged = self._default_stage_state(now)
                merged.update(entry)
                if merged.get("status") not in {status.value for status in StageStatus}:
                    merged["status"] = StageStatus.PENDING.value
                    merged["fingerprint"] = ""
                    merged["artifacts"] = []
                    merged["error"] = "Invalid prior status; stage reset to PENDING"
                if not isinstance(merged.get("artifacts"), list):
                    merged["artifacts"] = []
                if not isinstance(merged.get("upstream_fingerprints"), dict):
                    merged["upstream_fingerprints"] = {}
                merged["reusable_partial"] = bool(merged.get("reusable_partial", False))
                normalized[stage_id] = merged

            resolved_baseline = configured_baseline or str(existing.get("baseline_scan_id") or "").strip()
            existing.update(
                {
                    "schema_version": "2.0",
                    "scan_id": self.workspace.scan_id,
                    "target": existing.get("target") or self.target,
                    "stages": normalized,
                }
            )
            if resolved_baseline:
                existing["baseline_scan_id"] = resolved_baseline
            self._persist_state(existing)
            return existing

        state: dict[str, Any] = {
            "schema_version": "2.0",
            "scan_id": self.workspace.scan_id,
            "target": self.target,
            "created_at": now,
            "updated_at": now,
            "target_fingerprint": self.scope_engine.policy.fingerprint(),
            "overall_status": StageStatus.PENDING.value,
            "stages": {stage_id: self._default_stage_state(now) for stage_id in self.ordered_ids},
        }
        scope_authorization = os.environ.get("RIFTAVYR_SCOPE_AUTHORIZATION", "").strip()
        if scope_authorization:
            state["scope_authorization"] = scope_authorization[:300]
        if configured_baseline:
            state["baseline_scan_id"] = configured_baseline
        self._persist_state(state)
        return state

    def _persist_state(self, state: dict[str, Any] | None = None) -> None:
        target_state = state if state is not None else self.state
        target_state["updated_at"] = datetime.now(UTC).isoformat()
        stamp_workflow_metadata(target_state, self.durability.config_fp)
        self.workspace.write_json_atomic("scan_state.json", target_state)

    def _semantic_artifact_hash(self, relative_path: str) -> str:
        path = self.workspace.resolve_path(relative_path)
        if not path.is_file():
            return "MISSING"
        try:
            return _canonical_hash(self.workspace.read_json(relative_path))
        except IO_ERRORS:
            return self.workspace.file_sha256(relative_path)

    def _upstream_stage_fingerprints(self, stage_def: StageDefinition) -> dict[str, str]:
        fingerprints: dict[str, str] = {}
        for dependency_id in stage_def.dependencies:
            entry = self.state["stages"].get(dependency_id, {})
            status = str(entry.get("status", StageStatus.PENDING.value))
            if (
                dependency_id in stage_def.optional_dependencies
                and status in {StageStatus.SKIPPED.value, StageStatus.FAILED.value}
            ):
                fingerprints[dependency_id] = f"OPTIONAL_{status}"
            else:
                fingerprints[dependency_id] = str(entry.get("fingerprint", ""))
        return fingerprints

    def _stage_input_paths(self, stage_id: str) -> list[str]:
        """Return declared artifacts produced by this stage's dependencies."""
        definition = self.definitions.get(stage_id)
        if definition is None:
            return []
        paths: list[str] = []
        for dependency in definition.dependencies:
            dep_def = self.definitions.get(dependency)
            if dep_def is None:
                continue
            if dependency in definition.optional_dependencies:
                dep_status = str(self.state["stages"].get(dependency, {}).get("status", ""))
                if dep_status in {StageStatus.SKIPPED.value, StageStatus.FAILED.value}:
                    continue
            paths.extend(spec.relative_path for spec in dep_def.artifacts)
        return list(dict.fromkeys(paths))

    def _trusted_resume_prefix(self) -> set[str]:
        """Find the leading completed stages whose artifacts still exist."""
        trusted: set[str] = set()
        for stage_id in self.ordered_ids:
            if stage_id == "auth_session_lifecycle":
                continue  # sessions are live state; rerun this stage without breaking the prefix
            entry = self.state["stages"].get(stage_id, {})
            status = entry.get("status")
            text = f"{entry.get('summary', '')} {entry.get('error', '')}".lower()
            if status == StageStatus.SKIPPED.value:
                if "cancel" in text or "budget" in text or "before this stage ran" in text:
                    break
                trusted.add(stage_id)
                continue
            if status == StageStatus.PARTIAL.value and not entry.get("reusable_partial"):
                break
            if status not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}:
                break
            arts = entry.get("artifacts")
            if not isinstance(arts, list) or not entry.get("fingerprint"):
                break
            if any(not self.workspace.resolve_path(path).is_file() for path in arts):
                break
            trusted.add(stage_id)
        return trusted

    def _reuse_block_reason(self, stage_def: StageDefinition, current_fp: str) -> str:
        entry = self.state["stages"].get(stage_def.stage_id, {})
        if stage_def.stage_id in self.durability.forced_rerun:
            return "artifact hash changed or upstream invalidated"
        if entry.get("status") not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}:
            return f"previous status {entry.get('status')}"
        if entry.get("fingerprint") != current_fp:
            return "config/scope/upstream fingerprint changed"
        if entry.get("upstream_fingerprints") != self._upstream_stage_fingerprints(stage_def):
            return "upstream stage fingerprint changed"
        return "artifact missing or modified"

    def compute_stage_fingerprint(self, stage_def: StageDefinition) -> str:
        upstream: dict[str, Any] = {}
        for dependency_id in stage_def.dependencies:
            entry = self.state["stages"].get(dependency_id, {})
            status = str(entry.get("status", StageStatus.PENDING.value))
            if (
                dependency_id in stage_def.optional_dependencies
                and status in {StageStatus.SKIPPED.value, StageStatus.FAILED.value}
            ):
                upstream[dependency_id] = {
                    "status": status,
                    "artifacts": f"OPTIONAL_{status}",
                }
                continue
            dep_definition = self.definitions[dependency_id]
            upstream[dependency_id] = {
                "status": status,
                "fingerprint": str(entry.get("fingerprint", "")),
                "artifacts": {
                    spec.relative_path: (
                        "SHARED_MUTABLE_ARTIFACT"
                        if spec.allowed_stage_ids
                        else self._semantic_artifact_hash(spec.relative_path)
                    )
                    for spec in dep_definition.artifacts
                },
            }

        material = {
            "stage_id": stage_def.stage_id,
            "target": self.target,
            "target_fingerprint": self.scope_engine.policy.fingerprint(),
            "config": (
                self.config if stage_def.stage_id in _AI_CONFIG_STAGES
                else {k: v for k, v in self.config.items() if k not in _AI_ONLY_CONFIG_KEYS}
            ),
            "upstream": upstream,
        }
        return _canonical_hash(material)

    def _can_reuse_completed_stage(self, stage_def: StageDefinition, current_fp: str) -> bool:
        entry = self.state["stages"].get(stage_def.stage_id, {})
        status = entry.get("status")
        reusable_status = status == StageStatus.SUCCESS.value or (
            status == StageStatus.PARTIAL.value and bool(entry.get("reusable_partial", False))
        )
        if not reusable_status or entry.get("fingerprint") != current_fp:
            return False
        recorded_upstreams = entry.get("upstream_fingerprints")
        if recorded_upstreams != self._upstream_stage_fingerprints(stage_def):
            return False
        try:
            validate_stage_artifacts(self.workspace, stage_def, require_producer_state=True)
            recorded_hashes = entry.get("artifact_hashes")
            if not isinstance(recorded_hashes, dict):
                return False
            for spec in stage_def.artifacts:
                expected_hash = recorded_hashes.get(spec.relative_path)
                artifact_path = self.workspace.resolve_path(spec.relative_path)
                if not expected_hash or not artifact_path.is_file():
                    return False
                if self.workspace.file_sha256(spec.relative_path) != expected_hash:
                    return False
            return True
        except (ArtifactValidationError, OSError, ValueError):
            return False

    def _can_reuse_on_resume(self, stage_def: StageDefinition, current_fp: str) -> bool:
        """Reuse finished stages when their own artifacts remain intact.

        A dependency executed in this run invalidates downstream reuse even if
        its resulting fingerprint happens to match the prior run. The live
        auth-session lifecycle is intentionally excluded from the dirty set.
        """
        dirty: set[str] = getattr(self, "_dirty_stages", set())
        if any(dependency in dirty for dependency in stage_def.dependencies):
            return False
        if self._can_reuse_completed_stage(stage_def, current_fp):
            return True

        entry = self.state["stages"].get(stage_def.stage_id, {})
        status = entry.get("status")
        if not (
            status == StageStatus.SUCCESS.value
            or (
                status == StageStatus.PARTIAL.value
                and bool(entry.get("reusable_partial", False))
            )
        ):
            return False

        recorded_hashes = entry.get("artifact_hashes")
        if not isinstance(recorded_hashes, dict):
            return False
        try:
            validate_stage_artifacts(self.workspace, stage_def, require_producer_state=True)
            for spec in stage_def.artifacts:
                expected_hash = recorded_hashes.get(spec.relative_path)
                artifact_path = self.workspace.resolve_path(spec.relative_path)
                if not expected_hash or not artifact_path.is_file():
                    return False
                if self.workspace.file_sha256(spec.relative_path) != expected_hash:
                    return False
            return True
        except (ArtifactValidationError, OSError, ValueError):
            return False

    def _collect_upstream_artifacts(
        self,
        stage_def: StageDefinition,
    ) -> tuple[bool, str, dict[str, dict[str, dict[str, Any]]]]:
        collected: dict[str, dict[str, dict[str, Any]]] = {}
        for dependency_id in stage_def.dependencies:
            entry = self.state["stages"].get(dependency_id, {})
            status = entry.get("status", StageStatus.PENDING.value)
            if (
                dependency_id == "auth_session_lifecycle"
                and status == StageStatus.SKIPPED.value
            ):
                # Authentication is optional when no identity profiles were
                # supplied. Consume only this scan's explicit anonymous-only
                # artifact; do not weaken dependency handling for any other stage.
                recorded_artifacts = entry.get("artifacts")
                if not isinstance(recorded_artifacts, list):
                    return (
                        False,
                        "Authentication stage was skipped without a recorded artifact",
                        {},
                    )
                try:
                    auth_outputs = validate_stage_artifacts(
                        self.workspace,
                        self.definitions[dependency_id],
                        require_producer_state=False,
                    )
                except ArtifactValidationError as exc:
                    return (
                        False,
                        f"Skipped authentication artifact invalid: {exc}",
                        {},
                    )
                if not auth_outputs or any(
                    path not in recorded_artifacts for path in auth_outputs
                ):
                    return (
                        False,
                        "Skipped authentication artifact was not recorded by Stage 07",
                        {},
                    )
                auth_payload = auth_outputs.get("analysis/auth_sessions.json", {})
                quality = auth_payload.get("quality", {})
                if not (
                    isinstance(quality, dict)
                    and quality.get("skipped") is True
                    and quality.get("anonymous_only") is True
                ):
                    return (
                        False,
                        "Skipped authentication artifact is not an anonymous-only result",
                        {},
                    )
                collected[dependency_id] = auth_outputs
                continue

            if (
                dependency_id in stage_def.optional_dependencies
                and status in {StageStatus.SKIPPED.value, StageStatus.FAILED.value}
            ):
                # Optional producers may fail without preventing independent
                # verification/reporting. Their failure remains in scan_state
                # and coverage; no untrusted/stale artifact is consumed.
                continue

            allowed = {StageStatus.SUCCESS.value}
            if stage_def.allow_partial_dependencies:
                allowed.add(StageStatus.PARTIAL.value)
            if status not in allowed:
                return False, f"Upstream dependency {dependency_id!r} has status {status}", {}

            definition = self.definitions[dependency_id]
            try:
                collected[dependency_id] = validate_stage_artifacts(
                    self.workspace, definition, require_producer_state=True
                )
            except ArtifactValidationError as exc:
                return False, f"Upstream dependency {dependency_id!r} artifact invalid: {exc}", {}
        return True, "", collected

    def _expand_stage_selection(
        self,
        requested: set[str] | None,
    ) -> set[str] | None:
        """Include all transitive prerequisites for explicitly selected stages."""
        if requested is None:
            return None

        if "server_dns_checks" in requested:
            requested = set(requested)
            requested.remove("server_dns_checks")
            requested.update({"dns_intelligence_validation", "network_service_mapping"})

        unknown = requested - set(self.definitions)
        if unknown:
            raise StageExecutionError(
                f"Unknown requested stage IDs: {sorted(unknown)}"
            )

        selected = set(requested)
        pending = list(requested)
        while pending:
            stage_id = pending.pop()
            for dependency_id in self.definitions[stage_id].dependencies:
                if dependency_id not in selected:
                    selected.add(dependency_id)
                    pending.append(dependency_id)
        return selected

    def run(
        self,
        *,
        resume: bool = False,
        only_stages: set[str] | None = None,
    ) -> StageStatus:
        try:
            return self._run_pipeline(resume=resume, only_stages=only_stages)
        except KeyboardInterrupt:
            # Also cover interrupts between runner calls and during orchestration bookkeeping.
            self._cancelled = True
            self._propagate_cancel()
            now = datetime.now(UTC).isoformat()
            for stage_id in self.ordered_ids:
                current = self.state["stages"].get(stage_id, {})
                status = current.get("status")
                if status == StageStatus.RUNNING.value:
                    self._record_stage_state(
                        stage_id=stage_id,
                        status=StageStatus.FAILED,
                        fingerprint=str(current.get("fingerprint", "")),
                        upstream_fingerprints=current.get("upstream_fingerprints", {}),
                        summary="Cancelled by user or termination signal",
                        error="cancelled",
                        artifacts=[],
                    )
                elif status == StageStatus.PENDING.value:
                    self._record_stage_state(
                        stage_id=stage_id,
                        status=StageStatus.SKIPPED,
                        fingerprint="",
                        upstream_fingerprints={},
                        summary="Scan cancelled before this stage ran",
                        error="",
                        artifacts=[],
                    )
            self.state["cancelled"] = True
            self.state["overall_status"] = StageStatus.FAILED.value
            self.state["target_fingerprint"] = self.scope_engine.policy.fingerprint()
            self.state["updated_at"] = now
            self._persist_state()
            with contextlib.suppress(*IO_ERRORS):
                self.endpoint_coverage.flush()
            return StageStatus.FAILED

    def _recover_interrupted_stage_commits(self) -> None:
        """Reconcile RUNNING stages against their verified canonical commit receipts."""
        for stage_id in self.ordered_ids:
            entry = self.state["stages"].get(stage_id, {})
            if entry.get("status") != StageStatus.RUNNING.value:
                continue
            fingerprint = str(entry.get("fingerprint") or "")
            receipt = verify_stage_commit(
                self.workspace,
                stage_id,
                expected_input_fingerprint=fingerprint,
                expected_attempt_id=str(entry.get("started_at") or ""),
            )
            if receipt is not None:
                stage_def = self.definitions[stage_id]
                try:
                    validate_stage_artifacts(self.workspace, stage_def)
                    expected_paths = {spec.relative_path for spec in stage_def.artifacts}
                    committed_paths = {
                        item.get("artifact") for item in receipt.get("artifacts", [])
                        if isinstance(item, dict)
                    }
                    if committed_paths != expected_paths:
                        raise ArtifactValidationError(
                            f"commit receipt artifact set mismatch for {stage_id}"
                        )
                    recovered_status = StageStatus(str(receipt.get("execution_status")))
                    if recovered_status not in {StageStatus.SUCCESS, StageStatus.PARTIAL}:
                        raise ArtifactValidationError("commit receipt has invalid execution status")
                    self._record_stage_state(
                        stage_id=stage_id,
                        status=recovered_status,
                        fingerprint=fingerprint,
                        upstream_fingerprints=entry.get("upstream_fingerprints", {}),
                        reusable_partial=recovered_status == StageStatus.PARTIAL,
                        summary="Recovered from verified canonical commit after interruption",
                        error="",
                        artifacts=sorted(expected_paths),
                        artifact_hashes=dict(receipt.get("artifact_hashes") or {}),
                        metrics={
                            **dict(entry.get("metrics") or {}),
                            "canonical_commit": {
                                "status": "COMMITTED",
                                "receipt": f"meta/commits/{stage_id}.json",
                                "recovered_after_interruption": True,
                            },
                        },
                    )
                    continue
                except (ArtifactValidationError, OSError, ValueError):
                    pass

            self._record_stage_state(
                stage_id=stage_id,
                status=StageStatus.FAILED,
                fingerprint=fingerprint,
                upstream_fingerprints=entry.get("upstream_fingerprints", {}),
                summary="Interrupted before a verifiable canonical stage commit; stage must resume",
                error="interrupted_before_commit",
                artifacts=[],
                metrics=dict(entry.get("metrics") or {}),
            )
            self.workspace.append_jsonl(
                "logs/execution.jsonl",
                {
                    "event": "stage_recovery",
                    "stage_id": stage_id,
                    "outcome": "rerun_required",
                    "reason": "no matching verified canonical commit receipt",
                    "timestamp": datetime.now(UTC).isoformat(),
                },
            )

    def _run_pipeline(
        self,
        *,
        resume: bool = False,
        only_stages: set[str] | None = None,
    ) -> StageStatus:
        self.state.pop("cancelled", None)
        if resume:
            decision = self.durability.validate_resume()
            if not decision.allowed:
                raise StageExecutionError("Unsafe resume refused: " + "; ".join(decision.reasons))
        lock_path = self.workspace.resolve_path("agent_runtime/tool_execution_lock.json")
        if lock_path.is_file():
            self.state["tool_execution_locked"] = True
            self.state["tool_execution_lock_stage"] = "ai_final_review"
        selected_stages = self._expand_stage_selection(only_stages)
        if self._listeners:
            stage_items = []
            for stage_id in self.ordered_ids:
                if selected_stages is not None and stage_id not in selected_stages:
                    continue
                definition = self.definitions[stage_id]
                known = self.state["stages"].get(stage_id, {})
                stage_items.append({
                    "stage_id": stage_id,
                    "title": definition.title,
                    "phase": definition.phase,
                    "status": known.get("status", "PENDING"),
                    "summary": known.get("summary", ""),
                    "error": known.get("error", ""),
                    "artifacts": list(known.get("artifacts", [])),
                    "duration_sec": known.get("duration_sec", 0.0),
                    "inputs": self._stage_input_paths(stage_id),
                })
            ai_cfg = self.config.get("ai_triage") if isinstance(self.config, dict) else None
            ai_cfg = ai_cfg if isinstance(ai_cfg, dict) else {}
            ai_main = self.config.get("ai") if isinstance(self.config, dict) else None
            ai_main = ai_main if isinstance(ai_main, dict) else {}
            from urllib.parse import urlsplit
            try:
                ai_host = urlsplit(str(
                    ai_cfg.get("base_url") or ai_cfg.get("endpoint_url") or ai_main.get("base_url") or ""
                )).hostname or ""
            except ValueError:
                ai_host = ""
            self._emit({
                "type": "pipeline_start", "stages": stage_items,
                "assessment_mode": get_assessment_mode(self.config),
                "ai": {
                    "provider": str(ai_cfg.get("provider") or ai_main.get("provider") or ""),
                    "model": str(ai_cfg.get("model") or ai_main.get("model") or ""),
                    "host": ai_host,
                },
            })
        if only_stages is not None:
            self.workspace.append_jsonl(
                "logs/execution.jsonl",
                {
                    "event": "stage_selection_expanded",
                    "requested_stage_ids": sorted(only_stages),
                    "selected_stage_ids": [
                        stage_id
                        for stage_id in self.ordered_ids
                        if stage_id in (selected_stages or set())
                    ],
                    "timestamp": datetime.now(UTC).isoformat(),
                },
            )
        self.workspace.write_json_atomic("target_snapshot.json", self.scope_engine.policy.to_dict())
        self.workspace.write_json_atomic(
            "meta/config_snapshot.json",
            {
                "schema_version": "1.0",
                "scan_id": self.workspace.scan_id,
                "target": self.target,
                "baseline_scan_id": str(self.state.get("baseline_scan_id") or "").strip() or None,
                "target_fingerprint": self.scope_engine.policy.fingerprint(),
                "config_hash": _canonical_hash(self.config),
                "config": _redact_config(json.loads(json.dumps(self.config, default=str))),
            },
        )
        self._recover_interrupted_stage_commits()
        self._dirty_stages: set[str] = set()  # stages actually executed in this run
        trusted_prefix = self._trusted_resume_prefix() if (resume and only_stages is None) else set()
        if trusted_prefix:
            self.workspace.append_jsonl(
                "logs/execution.jsonl",
                {"event": "resume_trusted_prefix", "stages": sorted(trusted_prefix),
                 "timestamp": datetime.now(UTC).isoformat()},
            )
        shared_auth_manager: Any = None
        active_baseline_id = str(self.state.get("baseline_scan_id") or "").strip() or None

        for stage_id in self.ordered_ids:
            if selected_stages is not None and stage_id not in selected_stages:
                continue

            if self.state.get("tool_execution_locked"):
                if "ai_final_review" in self.ordered_ids:
                    locked_scope = self.ordered_ids[
                        : self.ordered_ids.index("ai_final_review") + 1
                    ]
                else:
                    locked_scope = list(self.ordered_ids)
                if resume and stage_id in locked_scope:
                    prior = self.state.get("stages", {}).get(stage_id, {})
                    prior_status = prior.get("status")
                    if prior_status in {
                        StageStatus.SUCCESS.value, StageStatus.PARTIAL.value,
                        StageStatus.FAILED.value, StageStatus.SKIPPED.value,
                    }:
                        self.workspace.append_jsonl(
                            "logs/execution.jsonl",
                            {
                                "event": "stage_preserved_after_final_lock",
                                "stage_id": stage_id,
                                "status": prior_status,
                                "timestamp": datetime.now(UTC).isoformat(),
                            },
                        )
                        continue
                if stage_id not in {"consolidated_reporting", "report_export_history"}:
                    reason = (
                        "Pipeline hard stop: only reporting/export stages may run "
                        "after ai_final_review"
                    )
                    self._record_stage_state(
                        stage_id=stage_id,
                        status=StageStatus.FAILED,
                        fingerprint="",
                        upstream_fingerprints={},
                        summary=reason,
                        error=reason,
                        artifacts=[],
                    )
                    break

            stage_def = self.definitions[stage_id]
            try:
                if stage_id not in {"consolidated_reporting", "report_export_history"}:
                    self.resource_governor.remaining_sec()
            except ResourceLimitExceeded as exc:
                reason = f"Scan resource budget exhausted: {exc}"
                self._record_stage_state(
                    stage_id=stage_id,
                    status=StageStatus.SKIPPED,
                    fingerprint="",
                    upstream_fingerprints={},
                    summary=reason,
                    error="",
                    artifacts=[],
                )
                self.coverage.record_stage_coverage(stage_id, status=StageStatus.SKIPPED.value, reason=reason)
                continue
            current_fp = self.compute_stage_fingerprint(stage_def)
            upstream_fps = self._upstream_stage_fingerprints(stage_def)

            if (
                resume
                and stage_id != "auth_session_lifecycle"
                and stage_id not in self.durability.forced_rerun
                and self._can_reuse_on_resume(stage_def, current_fp)
            ):
                self.workspace.append_jsonl(
                    "logs/execution.jsonl",
                    {
                        "event": "stage_reused",
                        "stage_id": stage_id,
                        "fingerprint": current_fp,
                        "timestamp": datetime.now(UTC).isoformat(),
                    },
                )
                prior = self.state.get("stages", {}).get(stage_id, {})
                self._emit({
                    "type": "stage", "stage_id": stage_id, "title": stage_def.title,
                    "status": str(prior.get("status", StageStatus.SUCCESS.value)),
                    "summary": str(prior.get("summary", "")), "error": str(prior.get("error", "")),
                    "artifacts": list(prior.get("artifacts", []) or []),
                    "duration_sec": prior.get("duration_sec", 0.0),
                    "progress_percent": 100, "reused": True,
                })
                self._publish_stage_final_output(
                    stage_id=stage_id,
                    status=str(prior.get("status", StageStatus.SUCCESS.value)),
                    summary=str(prior.get("summary", "")),
                    error=str(prior.get("error", "")),
                    metrics=prior.get("metrics") if isinstance(prior.get("metrics"), dict) else {},
                    artifacts=prior.get("artifacts") if isinstance(prior.get("artifacts"), list) else [],
                    artifact_hashes=prior.get("artifact_hashes") if isinstance(prior.get("artifact_hashes"), dict) else {},
                    started_at=str(prior.get("started_at") or datetime.now(UTC).isoformat()),
                    finished_at=str(prior.get("finished_at") or datetime.now(UTC).isoformat()),
                )
                self._publish_stage_final_txt(
                    stage_id=stage_id,
                    status=str(prior.get("status", StageStatus.SUCCESS.value)),
                    summary=str(prior.get("summary", "")),
                    error=str(prior.get("error", "")),
                    metrics=prior.get("metrics") if isinstance(prior.get("metrics"), dict) else {},
                    artifacts=prior.get("artifacts") if isinstance(prior.get("artifacts"), list) else [],
                    artifact_hashes=(prior.get("artifact_hashes")
                                     if isinstance(prior.get("artifact_hashes"), dict) else {}),
                    started_at=str(prior.get("started_at") or datetime.now(UTC).isoformat()),
                    finished_at=str(prior.get("finished_at") or datetime.now(UTC).isoformat()),
                )
                continue

            if resume and self.state.get("stages", {}).get(stage_id, {}).get("status") in {
                StageStatus.SUCCESS.value, StageStatus.PARTIAL.value,
            }:
                self.workspace.append_jsonl(
                    "logs/execution.jsonl",
                    {"event": "stage_rerun_reason", "stage_id": stage_id,
                     "reason": self._reuse_block_reason(stage_def, current_fp),
                     "timestamp": datetime.now(UTC).isoformat()},
                )

            if stage_id in {"consolidated_reporting", "report_export_history"}:
                invalid = self.durability.report_input_problems(self.state)
                if invalid:
                    reason = "Reporting refused: invalid upstream artifacts: " + ", ".join(invalid[:5])
                    self._record_stage_state(
                        stage_id=stage_id, status=StageStatus.FAILED, fingerprint=current_fp,
                        upstream_fingerprints=upstream_fps, summary="Artifact integrity check failed",
                        error=reason, artifacts=[],
                    )
                    continue
            deps_ok, dep_reason, upstream_data = self._collect_upstream_artifacts(stage_def)
            if not deps_ok:
                self._record_stage_state(
                    stage_id=stage_id,
                    status=StageStatus.SKIPPED,
                    fingerprint=current_fp,
                    upstream_fingerprints=upstream_fps,
                    summary=dep_reason,
                    error="",
                    artifacts=[],
                )
                self.coverage.record_stage_coverage(stage_id, status=StageStatus.SKIPPED.value, reason=dep_reason)
                continue

            try:
                from security_analyzer.runtime.artifact_bus import ArtifactBus
                declared_outputs = ArtifactBus(self.workspace).read_declared_upstream_outputs(stage_def)
            except Exception as exc:  # noqa: BLE001 - stage contract boundary
                reason = f"Declared upstream contract failed: {type(exc).__name__}"
                self._record_stage_state(
                    stage_id=stage_id, status=StageStatus.FAILED,
                    fingerprint=current_fp, upstream_fingerprints=upstream_fps,
                    summary=reason, error=reason, artifacts=[],
                )
                self.coverage.record_stage_coverage(stage_id, status=StageStatus.FAILED.value, reason=reason)
                continue

            runner = self._runners.get(stage_id)
            if runner is None:
                # A selected stage without a registered runner is a bootstrap defect,
                # not an optional capability skip. Surface it as FAILED so it cannot
                # be mistaken for an intentionally unavailable integration.
                reason = f"Stage runner for {stage_id!r} is not registered"
                self._record_stage_state(
                    stage_id=stage_id,
                    status=StageStatus.FAILED,
                    fingerprint=current_fp,
                    upstream_fingerprints=upstream_fps,
                    summary=reason,
                    error=reason,
                    artifacts=[],
                )
                self.coverage.record_stage_coverage(
                    stage_id, status=StageStatus.FAILED.value, reason=reason
                )
                continue

            self._record_stage_state(
                stage_id=stage_id,
                status=StageStatus.RUNNING,
                fingerprint=current_fp,
                upstream_fingerprints=upstream_fps,
                summary="Executing",
                error="",
                artifacts=[],
            )
            if stage_id != "auth_session_lifecycle":
                self._dirty_stages.add(stage_id)

            context = ExecutionContext(
                target=self.target,
                workspace=self.workspace,
                scope_engine=self.scope_engine,
                coverage=self.coverage,
                config=self.config,
                endpoint_coverage=self.endpoint_coverage,
                upstream_artifacts=upstream_data,
                declared_upstream_outputs=declared_outputs,
                auth_manager=shared_auth_manager,
                resource_governor=self.resource_governor,
                baseline_scan_id=active_baseline_id,
                progress_callback=self._stage_progress_emitter(stage_id),
                event_callback=self._emit,
            )
            try:
                runner_source = inspect.getsourcefile(runner) or inspect.getfile(runner)
                self._append_stage_diagnostic(
                    stage_id,
                    f"START | runner={runner.__module__}.{getattr(runner, '__name__', type(runner).__name__)} | source={runner_source}",
                )
                self._publish_artifacts()
                target_policy = getattr(self.scope_engine, "policy", None)
                target_fingerprint = getattr(target_policy, "fingerprint", "")
                target_fingerprint = (
                    target_fingerprint() if callable(target_fingerprint) else target_fingerprint
                )
                with self.resource_governor.stage_execution(stage_id, str(target_fingerprint or "")):
                    result = runner(context, stage_def)
            except KeyboardInterrupt:
                self._cancelled = True
                self._propagate_cancel()
                reason = "Cancelled by user or termination signal"
                self._record_stage_state(
                    stage_id=stage_id,
                    status=StageStatus.FAILED,
                    fingerprint=current_fp,
                    upstream_fingerprints=upstream_fps,
                    summary=reason,
                    error="cancelled",
                    artifacts=[],
                )
                self.coverage.record_stage_coverage(
                    stage_id, status=StageStatus.FAILED.value, reason=reason
                )
                break
            except Exception as exc:  # noqa: BLE001 - stage boundary: record any runner failure, never abort the pipeline
                diagnostic_traceback = traceback.format_exc()
                self._append_stage_diagnostic(
                    stage_id,
                    f"UNHANDLED EXCEPTION: {type(exc).__name__}: {exc}\n{diagnostic_traceback}",
                )
                result = StageResult(
                    stage_id=stage_id,
                    status=StageStatus.FAILED,
                    summary=f"Unhandled stage exception: {type(exc).__name__}",
                    error=scrub_text(f"{type(exc).__name__}: {exc}\n{diagnostic_traceback}"),
                )
            shared_auth_manager = context.auth_manager

            if not isinstance(result, StageResult) or result.stage_id != stage_id:
                result = StageResult(
                    stage_id=stage_id,
                    status=StageStatus.FAILED,
                    summary="Stage returned an invalid result record",
                    error=f"Expected StageResult for {stage_id!r}",
                )

            if stage_id == "ai_final_review":
                self.state["tool_execution_locked"] = True
                self.state["tool_execution_lock_stage"] = "ai_final_review"
                self._persist_state()

            if result.status in {StageStatus.FAILED, StageStatus.SKIPPED}:
                stage_artifacts: list[str] = []
                if (
                    stage_id == "auth_session_lifecycle"
                    and result.status == StageStatus.SKIPPED
                ):
                    # Stage 07 writes a valid anonymous-only artifact when
                    # credentials are not supplied. Preserve that artifact
                    # in scan_state so downstream stages can continue.
                    try:
                        skipped_outputs = validate_stage_artifacts(
                            self.workspace,
                            stage_def,
                            require_producer_state=False,
                        )
                        stage_artifacts = list(skipped_outputs)
                    except ArtifactValidationError:
                        logger.exception(
                            "Stage 07 skipped without a valid authentication artifact"
                        )
                elif (
                    stage_id in {"metasploit_validation", "authorization_idor"}
                    and result.status == StageStatus.SKIPPED
                ):
                    # Preserve the explicit skip artifact for optional-input stages.
                    # Their downstream consumers can distinguish "not configured"
                    # from missing, stale, or failed stage output.
                    try:
                        skipped_outputs = validate_stage_artifacts(
                            self.workspace,
                            stage_def,
                            require_producer_state=False,
                        )
                        stage_artifacts = list(skipped_outputs)
                    except ArtifactValidationError:
                        logger.exception(
                            "Stage %s skipped without a valid declared artifact",
                            stage_id,
                        )

                self._record_stage_state(
                    stage_id=stage_id,
                    status=result.status,
                    fingerprint=current_fp,
                    upstream_fingerprints=upstream_fps,
                    summary=result.summary or result.status.value,
                    error=result.error if result.status == StageStatus.FAILED else "",
                    artifacts=stage_artifacts,
                    metrics=result.metrics,
                )
                self.coverage.record_stage_coverage(
                    stage_id,
                    status=result.status.value,
                    reason=result.error or result.summary,
                )
                continue

            if result.status not in {StageStatus.SUCCESS, StageStatus.PARTIAL}:
                failure = f"Unsupported runner status: {result.status!r}"
                self._record_stage_state(
                    stage_id=stage_id,
                    status=StageStatus.FAILED,
                    fingerprint=current_fp,
                    upstream_fingerprints=upstream_fps,
                    summary="Stage returned unsupported terminal status",
                    error=failure,
                    artifacts=[],
                )
                self.coverage.record_stage_coverage(stage_id, status=StageStatus.FAILED.value, reason=failure)
                continue

            if (
                result.status == StageStatus.SUCCESS
                and int(result.metrics.get("targets_total", 0)) > 0
                and int(result.metrics.get("targets_tested", 0)) == 0
            ):
                result.status = StageStatus.PARTIAL
                result.summary = f"{result.summary} (downgraded: no targets were tested)".strip()

            try:
                validate_stage_artifacts(self.workspace, stage_def)
                validated_paths = [spec.relative_path for spec in stage_def.artifacts]
                target_fingerprint = self.scope_engine.policy.fingerprint()
                commit_receipt = commit_stage_artifacts(
                    self.workspace,
                    stage_def.artifacts,
                    stage_id=stage_id,
                    execution_status=result.status.value,
                    target_fingerprint=target_fingerprint,
                    input_fingerprint=current_fp,
                    attempt_id=str(self.state["stages"].get(stage_id, {}).get("started_at") or ""),
                    temp_paths=self.workspace.disposable_paths(stage_id)
                    if hasattr(self.workspace, "disposable_paths") else (),
                )
                artifact_hashes = dict(commit_receipt.get("artifact_hashes") or {})
                # Revalidate the committed/read-back artifacts, not only pre-commit inputs.
                validate_stage_artifacts(self.workspace, stage_def)
                result.metrics = {
                    **dict(result.metrics or {}),
                    "canonical_commit": {
                        "status": commit_receipt.get("status"),
                        "receipt": commit_receipt.get("receipt_path"),
                        "cleanup_status": commit_receipt.get("cleanup_status"),
                        "cleanup_errors": list(commit_receipt.get("cleanup_errors") or []),
                    },
                }
                self._record_stage_state(
                    stage_id=stage_id,
                    status=result.status,
                    fingerprint=current_fp,
                    upstream_fingerprints=upstream_fps,
                    reusable_partial=bool(result.reusable_partial),
                    summary=result.summary,
                    error=result.error,
                    artifacts=validated_paths,
                    artifact_hashes=artifact_hashes,
                    metrics=result.metrics,
                )
                self.coverage.record_stage_coverage(
                    stage_id,
                    status=result.status.value,
                    targets_total=int(result.metrics.get("targets_total", 0)),
                    targets_tested=int(result.metrics.get("targets_tested", 0)),
                    targets_skipped=int(result.metrics.get("targets_skipped", 0)),
                    reason=result.summary,
                )
                self._publish_artifacts()
            except (ArtifactValidationError, FinalCommitError, OSError, ValueError) as exc:
                reason = scrub_text(f"{type(exc).__name__}: {exc}")
                summary = (
                    "Canonical artifact commit or verification failed"
                    if isinstance(exc, (FinalCommitError, OSError))
                    else "Artifact schema validation failed"
                )
                self._record_stage_state(
                    stage_id=stage_id,
                    status=StageStatus.FAILED,
                    fingerprint=current_fp,
                    upstream_fingerprints=upstream_fps,
                    summary=summary,
                    error=reason,
                    artifacts=[],
                )
                self.coverage.record_stage_coverage(
                    stage_id, status=StageStatus.FAILED.value, reason=reason
                )

        if self._cancelled:
            for pending_id in self.ordered_ids:
                entry = self.state["stages"].get(pending_id, {})
                if entry.get("status") in {StageStatus.PENDING.value, StageStatus.RUNNING.value}:
                    self._record_stage_state(
                        stage_id=pending_id,
                        status=StageStatus.SKIPPED,
                        fingerprint="",
                        upstream_fingerprints={},
                        summary="Scan cancelled before this stage ran",
                        error="",
                        artifacts=[],
                    )
            self.state["cancelled"] = True
        overall = self._compute_overall_status()
        self.state["overall_status"] = overall.value
        self.state["target_fingerprint"] = self.scope_engine.policy.fingerprint()
        self._persist_state()
        self.durability.finalize(self.state, overall.value)
        self.state["durability_health"] = self.durability.health()
        if self.state["durability_health"]["status"] != "healthy":
            self.state["recoverable"] = False
        with contextlib.suppress(*IO_ERRORS):
            self._persist_state()
        with contextlib.suppress(*IO_ERRORS):
            self.endpoint_coverage.flush()
        return overall

    def _append_stage_diagnostic(self, stage_id: str, message: str) -> None:
        """Append a sanitized diagnostic line to this stage's dedicated log."""
        safe_message = scrub_text(message)
        self.workspace.append_jsonl(
            f"logs/stage_{stage_id}.jsonl",
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "stage_id": stage_id,
                "message": safe_message,
            },
        )

    def _record_stage_state(
        self,
        *,
        stage_id: str,
        status: StageStatus,
        fingerprint: str,
        upstream_fingerprints: dict[str, str],
        summary: str,
        error: str,
        artifacts: list[str],
        reusable_partial: bool = False,
        artifact_hashes: dict[str, str] | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        summary = scrub_text(summary)
        error = scrub_text(error)
        started_at, started_mono = self._started.get(stage_id, ("", 0.0))
        if status == StageStatus.RUNNING:
            started_at, started_mono = now, time.monotonic()
            self._started[stage_id] = (started_at, started_mono)
        finished = status != StageStatus.RUNNING
        if not finished and stage_id != "consolidated_reporting":
            definition = self.definitions.get(stage_id)
            if definition and definition.final_output_dir:
                relative = f"{definition.final_output_dir}/final_output.json"
                path = self.workspace.resolve_path(relative)
                if path.is_symlink():
                    raise ArtifactValidationError("Stage final output cannot be a symlink")
                path.unlink(missing_ok=True)
        self.state["stages"][stage_id] = {
            "status": status.value,
            "fingerprint": fingerprint,
            "upstream_fingerprints": dict(upstream_fingerprints),
            "reusable_partial": bool(reusable_partial) if status == StageStatus.PARTIAL else False,
            "summary": summary,
            "error": error,
            "artifacts": list(artifacts),
            "started_at": started_at,
            "finished_at": now if finished else "",
            "duration_sec": round(time.monotonic() - started_mono, 3) if finished and started_mono else 0.0,
            "config_hash": _canonical_hash(self.config),
            "artifact_hashes": dict(artifact_hashes or {}),
            "metrics": dict(metrics or {}),
            "updated_at": now,
        }
        with contextlib.suppress(*STORE_ERRORS):
            self.endpoint_coverage.record_stage(
                stage_id,
                status=status.value,
                reason=error or summary,
            )
        self._append_stage_diagnostic(
            stage_id,
            f"status={status.value} | summary={summary} | error={error or '-'} | "
            f"duration_sec={self.state['stages'][stage_id]['duration_sec']}",
        )
        self._persist_state()
        self.durability.on_stage_recorded(stage_id, status.value, error, self.state)
        self.workspace.append_jsonl(
            "logs/execution.jsonl",
            {
                "event": "stage_transition",
                "stage_id": stage_id,
                "status": status.value,
                "summary": summary,
                "error": error,
                "timestamp": now,
            },
        )
        if finished:
            self.workspace.append_jsonl(
                "logs/execution.jsonl",
                {
                    "event": "stage_record",
                    "stage_id": stage_id,
                    "status": status.value,
                    "started_at": started_at,
                    "finished_at": now,
                    "duration_sec": self.state["stages"][stage_id]["duration_sec"],
                    "input_fingerprint": fingerprint,
                    "config_hash": _canonical_hash(self.config),
                    "artifacts": list(artifacts),
                    "artifact_hashes": dict(artifact_hashes or {}),
                    "failure_reason": error,
                    "timestamp": now,
                },
            )
        self._emit({
            "type": "stage",
            "stage_id": stage_id,
            "status": status.value,
            "summary": summary,
            "error": error,
            "artifacts": list(artifacts),
            "duration_sec": self.state["stages"][stage_id]["duration_sec"],
            "progress_percent": 100 if finished else 0,
            "reason": summary if finished and status in {StageStatus.PARTIAL, StageStatus.FAILED, StageStatus.SKIPPED} else "",
        })
        if not finished:
            self._discard_stage_final_txt(stage_id)
        if finished:
            self._publish_stage_final_output(
                stage_id=stage_id, status=status.value, summary=summary, error=error,
                metrics=dict(metrics or {}), artifacts=list(artifacts),
                artifact_hashes=dict(artifact_hashes or {}), started_at=started_at or now,
                finished_at=now,
            )
            self._publish_stage_final_txt(
                stage_id=stage_id, status=status.value, summary=summary, error=error,
                metrics=dict(metrics or {}), artifacts=list(artifacts),
                artifact_hashes=dict(artifact_hashes or {}), started_at=started_at or now,
                finished_at=now,
            )
            definition = self.definitions.get(stage_id)
            if definition and definition.final_output_dir:
                final_path = self.workspace.resolve_path(
                    f"{definition.final_output_dir}/final_output.json"
                )
                try:
                    final_record = self.workspace.read_json(
                        f"{definition.final_output_dir}/final_output.json"
                    )
                except Exception as exc:
                    raise ArtifactValidationError(
                        f"Stage {stage_id!r} did not publish its final output: {type(exc).__name__}"
                    ) from exc
                expected_stage_ids = {
                    item.stage_id for item in STAGE_DEFINITIONS
                    if item.final_output_dir == definition.final_output_dir
                }
                if (
                    final_path.is_symlink()
                    or final_record.get("scan_id") != self.workspace.scan_id
                    or final_record.get("stage_id") not in expected_stage_ids
                    or final_record.get("schema_version") != "1.0"
                    or final_record.get("status") not in {"SUCCESS", "PARTIAL", "FAILED", "SKIPPED"}
                ):
                    raise ArtifactValidationError(
                        f"Stage {stage_id!r} final-output contract is invalid"
                    )

    def _discard_stage_final_txt(self, stage_id: str) -> None:
        """Drop a stale human-readable report while its stage runs again."""
        definition = self.definitions.get(stage_id)
        if definition is None:
            return
        try:
            from security_analyzer.reporting.final_txt import FinalTxtReporter

            FinalTxtReporter(self.workspace).discard(definition)
        except Exception as exc:  # noqa: BLE001 - output-only layer cannot change stage outcome
            with contextlib.suppress(Exception):
                self._append_stage_diagnostic(stage_id, f"final TXT discard failed: {type(exc).__name__}")

    def _publish_stage_final_txt(
        self, *, stage_id: str, status: str, summary: str, error: str,
        metrics: dict[str, Any], artifacts: list[str], artifact_hashes: dict[str, Any],
        started_at: str, finished_at: str,
    ) -> None:
        """Write the per-stage human-readable TXT report (output-only, never a pipeline input)."""
        definition = self.definitions.get(stage_id)
        if definition is None:
            return
        try:
            from security_analyzer.reporting.final_txt import FinalTxtReporter

            FinalTxtReporter(self.workspace).write(
                definition, status=status, summary=summary, error=error, metrics=metrics,
                artifacts=artifacts, artifact_hashes=artifact_hashes,
                started_at=started_at, finished_at=finished_at,
            )
        except Exception as exc:  # noqa: BLE001 - output-only layer cannot change stage outcome
            with contextlib.suppress(Exception):
                self._append_stage_diagnostic(stage_id, f"final TXT publication failed: {type(exc).__name__}")

    def _publish_stage_final_output(
        self, *, stage_id: str, status: str, summary: str, error: str,
        metrics: dict[str, Any], artifacts: list[str], artifact_hashes: dict[str, Any],
        started_at: str, finished_at: str,
    ) -> None:
        """Write a stage-owned summary for direct and adapter runners alike."""
        try:
            from security_analyzer.runtime.artifact_bus import ArtifactBus
            from security_analyzer.runtime.tool_envelope import build_stage_final_output

            definition = self.definitions.get(stage_id)
            input_artifacts = [
                artifact.relative_path
                for dependency in (definition.dependencies if definition else ())
                for artifact in (
                    self.definitions[dependency].artifacts
                    if dependency in self.definitions else ()
                )
            ]
            next_stage = None
            if stage_id in self.ordered_ids:
                position = self.ordered_ids.index(stage_id) + 1
                if position < len(self.ordered_ids):
                    next_stage = self.ordered_ids[position]
            final_output = build_stage_final_output(
                scan_id=str(self.workspace.scan_id), stage_id=stage_id,
                stage_name=definition.title if definition else stage_id,
                status=status, started_at=started_at or finished_at,
                finished_at=finished_at, input_artifacts=list(dict.fromkeys(input_artifacts)),
                tools={"stage_runner": {"status": status, "outputs": artifacts}},
                normalized_output={
                    "summary": summary, "error": error, "metrics": metrics,
                    "artifacts": artifacts, "artifact_hashes": artifact_hashes,
                },
                next_stage=next_stage,
            )
            if stage_id == "ai_agent_investigation" and status in {"SUCCESS", "PARTIAL"}:
                try:
                    agent_result = self.workspace.read_json("analysis/agent_investigation.json")
                    verified = agent_result.get("verified_evidence", [])
                    unverified = agent_result.get("unverified_evidence", [])
                    provenance = agent_result.get("verification_provenance", {})
                    verified = verified if isinstance(verified, list) else []
                    unverified = unverified if isinstance(unverified, list) else []
                    final_output["normalized_output"]["evidence_provenance"] = {
                        "verified_count": len(verified),
                        "unverified_count": len(unverified),
                        "provenance": provenance if isinstance(provenance, dict) else {},
                    }
                    final_output["normalized_output"]["verified_evidence"] = verified[:5000]
                    final_output["normalized_output"]["unverified_evidence"] = unverified[:5000]
                except (OSError, ValueError):
                    final_output["normalized_output"]["evidence_provenance"] = {
                        "verified_count": 0, "unverified_count": 0,
                        "provenance": {"status": "agent_evidence_unavailable"},
                    }
            if stage_id == "ai_final_review":
                try:
                    agent_final = ArtifactBus(self.workspace).read_stage_final_output(
                        "ai_agent_investigation", required=False,
                    )
                    agent_normalized = agent_final.get("normalized_output", {}) if isinstance(agent_final, dict) else {}
                    evidence_provenance = agent_normalized.get("evidence_provenance", {}) if isinstance(agent_normalized, dict) else {}
                    final_output["normalized_output"]["evidence_provenance"] = evidence_provenance
                except Exception:  # noqa: BLE001 - additive telemetry
                    final_output["normalized_output"]["evidence_provenance"] = {
                        "status": "agent_evidence_unavailable",
                    }
            if stage_id == "report_export_history":
                stage25_ids = ("ai_final_review", "consolidated_reporting", "report_export_history")
                stage25_tools = {}
                for child_id in stage25_ids:
                    child = self.state.get("stages", {}).get(child_id, {})
                    child_status = (
                        status if child_id == stage_id
                        else child.get("status", StageStatus.SKIPPED.value)
                    )
                    if child_status not in {"SUCCESS", "PARTIAL", "FAILED", "SKIPPED"}:
                        child_status = "SKIPPED"
                    stage25_tools[child_id] = {"status": child_status}
                final_output = build_stage_final_output(
                    scan_id=str(self.workspace.scan_id), stage_id=stage_id,
                    stage_name="final_review_reporting_export", status=status,
                    started_at=str(self.state.get("stages", {}).get("ai_final_review", {}).get("started_at") or started_at or finished_at),
                    finished_at=finished_at,
                    input_artifacts=["analysis/ai_final_review.json", "reports/security_report.json"],
                    tools=stage25_tools,
                    normalized_output={
                        "security_report_ref": "reports/security_report.json",
                        "export_manifest_ref": "reports/export_manifest.json",
                        "summary": summary, "error": error,
                    },
                )
            ArtifactBus(self.workspace).write_stage_final_output(stage_id, final_output)
        except Exception as exc:  # noqa: BLE001 - additive telemetry cannot change stage outcome
            self._append_stage_diagnostic(
                stage_id, f"stage final_output publication failed: {type(exc).__name__}"
            )

    def _compute_overall_status(self) -> StageStatus:
        if self._cancelled:
            return StageStatus.FAILED
        return compute_overall_status(
            self.state["stages"].get(stage_id, {}).get("status", StageStatus.PENDING.value)
            for stage_id in self.ordered_ids
        )

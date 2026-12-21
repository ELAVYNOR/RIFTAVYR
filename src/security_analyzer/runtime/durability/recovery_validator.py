"""Validated recovery: refuse unsafe resumes (Step 5)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from security_analyzer.runtime.durability.checkpoint_validator import load_checkpoint
from security_analyzer.runtime.durability.resume_planner import plan_resume
from security_analyzer.runtime.durability.workflow_state import now

RECOVERY_RECORDS_PATH = "runtime/recovery_records.json"


@dataclass
class RecoveryDecision:
    allowed: bool = True
    legacy: bool = False
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    plan: dict[str, Any] = field(default_factory=dict)


def validate_recovery(workspace: Any, *, config_fp: str, scope_fp: str,
                      strict_config: bool = False) -> RecoveryDecision:
    decision = RecoveryDecision()
    loaded = load_checkpoint(workspace)
    if not loaded.exists:
        decision.legacy = True  # workspace from before Step 5: fall back to per-stage checks
        return decision
    if not loaded.valid:
        decision.allowed = False
        decision.reasons = [f"checkpoint rejected: {p}" for p in loaded.problems]
        return decision
    state = loaded.state or {}
    if state.get("scope_fingerprint") != scope_fp:
        decision.allowed = False
        decision.reasons.append("target scope changed since checkpoint; resume refused")
    if state.get("config_fingerprint") != config_fp:
        if strict_config:
            decision.allowed = False
            decision.reasons.append("configuration changed since checkpoint; resume refused")
        else:  # default: per-stage fingerprints re-run every affected stage (legacy behaviour)
            decision.warnings.append("configuration changed; affected stages will re-run")
    if decision.allowed:
        decision.plan = plan_resume(workspace, state)
    return decision


def record_recovery(workspace: Any, decision: RecoveryDecision) -> None:
    try:
        data = workspace.read_json(RECOVERY_RECORDS_PATH)
        records = data["records"] if isinstance(data.get("records"), list) else []
    except (OSError, ValueError, KeyError):
        records = []
    records.append({"at": now(), "allowed": decision.allowed, "legacy": decision.legacy,
                    "reasons": decision.reasons, "warnings": decision.warnings,
                    "reuse": decision.plan.get("reuse", []),
                    "rerun": decision.plan.get("rerun", []),
                    "interrupted": decision.plan.get("interrupted", []),
                    "corrupted_artifacts": decision.plan.get("corrupted_artifacts", {})})
    workspace.write_json_atomic(RECOVERY_RECORDS_PATH, {
        "schema_version": "1.0", "scan_id": workspace.scan_id, "records": records[-200:]})

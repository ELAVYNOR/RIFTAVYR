from __future__ import annotations

import contextlib
import logging
from datetime import UTC, datetime
from typing import Any

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.recoverable import IO_ERRORS, REPLAY_ERRORS, STORE_ERRORS
from security_analyzer.core.stage_registry import (
    StageDefinition,
    StageResult,
    StageStatus,
    ai_triage_stage_enabled,
    load_validated_stage_artifact,
)
from security_analyzer.deep_checks.authorization_idor import _get_or_init_auth_manager
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.models.finding import Verdict
from security_analyzer.verification.confidence_scorer import ConfidenceScorer
from security_analyzer.verification.cvss import CvssVectorError, calculate_cvss31
from security_analyzer.verification.evidence_adapters import (
    ingest_stage19_artifacts,
    ingest_verified_replay,
)
from security_analyzer.verification.evidence_store import EvidenceStore
from security_analyzer.verification.finding_deduplicator import (
    ANALYSIS_ARTIFACT_PRODUCERS,
    FindingDeduplicator,
)
from security_analyzer.verification.poc_replayer import DeterministicPocReplayer, ReplayOutcome
from security_analyzer.verification.severity_assessor import SeverityAssessor
from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore
from security_analyzer.verification.vulnerability_verifier import VulnerabilityVerifier


def verify_candidate_evidence(ctx, items: list[dict[str, Any]], *, source_stage: str):
    """Match a bounded candidate list only to authoritative evidence verification.

    This intentionally does not scan the workspace or promote candidate fields.
    Verified rows are copied from the previously validated deterministic output;
    unmatched candidates remain explicitly unverified.
    """
    limits = getattr(ctx, "config", {}).get("limits", {})
    max_candidates = max(1, int(limits.get("max_evidence_candidates", 10000)))
    bounded = [dict(item) for item in items[:max_candidates] if isinstance(item, dict)]
    authoritative = load_validated_stage_artifact(
        ctx.workspace, "evidence_verification", "verification/verified_findings.json",
    )
    verified_rows = authoritative.get("findings", []) if isinstance(authoritative, dict) else []
    verified_by_id = {
        str(row.get("finding_id")): row for row in verified_rows
        if isinstance(row, dict) and row.get("finding_id")
    }
    verified: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    for candidate in bounded:
        candidate_id = str(candidate.get("finding_id") or candidate.get("id") or "")
        accepted = verified_by_id.get(candidate_id) if candidate_id else None
        if accepted is None:
            unverified.append(candidate)
        else:
            # Return the verifier-owned representation, never the candidate payload.
            verified.append(dict(accepted))
    provenance = {
        "source_stage": source_stage,
        "verifier_stage": "evidence_verification",
        "authoritative_artifact": "verification/verified_findings.json" if isinstance(authoritative, dict) else None,
        "authoritative_artifact_sha256": (
            ctx.workspace.file_sha256("verification/verified_findings.json")
            if isinstance(authoritative, dict) else None
        ),
        "candidate_count": len(bounded),
        "verified_count": len(verified),
        "unverified_count": len(unverified),
        "truncated_count": max(0, len(items) - len(bounded)),
        "method": "exact_finding_id_match_to_validated_stage_21_output",
    }
    return verified, unverified, provenance


def _validate_finding_source(
    ctx: ExecutionContext,
    finding,
    cache: dict[str, dict[str, Any] | None],
) -> bool | None:
    """Validate a finding's declared source artifact against stage provenance."""
    source_path = str(finding.metadata.get("source_artifact", "")).strip()
    if not source_path:
        return None
    producer = ANALYSIS_ARTIFACT_PRODUCERS.get(source_path)
    if producer is None:
        finding.metadata["source_artifact_integrity"] = "UNTRUSTED_SOURCE_PATH"
        return False
    if source_path not in cache:
        producer_stage, allowed_stage_ids = producer
        cache[source_path] = load_validated_stage_artifact(
            ctx.workspace,
            producer_stage,
            source_path,
            allowed_stage_ids=allowed_stage_ids,
        )
    payload = cache[source_path]
    if payload is None:
        finding.metadata["source_artifact_integrity"] = "INVALID_OR_UNRECORDED"
        return False
    try:
        digest = ctx.workspace.file_sha256(source_path)
    except IO_ERRORS:
        finding.metadata["source_artifact_integrity"] = "UNREADABLE"
        return False
    finding.metadata["source_artifact_sha256"] = digest
    finding.metadata["source_artifact_integrity"] = "VERIFIED"
    return True


def run_evidence_verification(
    ctx: ExecutionContext,
    stage_def: StageDefinition,
) -> StageResult:
    """`evidence_verification`: provenance validation, safe replay, evidence integrity, confidence, severity and optional AI advice."""
    deduplicator = FindingDeduplicator()
    findings = deduplicator.collect_from_workspace(ctx.workspace)
    candidates = deduplicator.collect_candidates(ctx.workspace)

    try:
        from security_analyzer.reconciliation import reconcile_workspace
        reconcile_workspace(ctx.workspace, getattr(ctx.workspace, "scan_id", None))
    except Exception as exc:  # noqa: BLE001 - reconciliation must not abort verification
        logging.getLogger(__name__).warning("reconciliation failed: %s", type(exc).__name__)

    try:
        from security_analyzer.agent_engine.specialists.stage_hook import maybe_run_specialists
        maybe_run_specialists(ctx.workspace, ctx.scope_engine, ctx.config)
    except Exception as exc:  # noqa: BLE001 - specialists must not abort verification
        logging.getLogger(__name__).warning("specialists failed: %s", type(exc).__name__)

    loaded_artifacts = sorted(
        relative_path
        for relative_path, (producer_stage_id, allowed_stage_ids)
        in ANALYSIS_ARTIFACT_PRODUCERS.items()
        if load_validated_stage_artifact(
            ctx.workspace,
            producer_stage_id,
            relative_path,
            allowed_stage_ids=allowed_stage_ids,
        ) is not None
    )

    inventory = UnifiedEndpointInventory(ctx.workspace)
    auth_mgr = _get_or_init_auth_manager(ctx)
    timeouts = ctx.config.get("timeouts", {})

    replayer = DeterministicPocReplayer(
        workspace=ctx.workspace,
        scope_engine=ctx.scope_engine,
        coverage=ctx.coverage,
        inventory=inventory,
        auth_manager=auth_mgr,
        connect_timeout=float(timeouts.get("http_connect_sec", 10)),
        read_timeout=float(timeouts.get("http_read_sec", 20)),
        resource_governor=ctx.resource_governor,
        assessment_mode=get_assessment_mode(ctx.config),
    )

    if (ctx.config.get("exploitation") or {}).get("enabled") is True:
        try:
            from security_analyzer.exploitation import run_exploitation
            run_exploitation(
                ctx.workspace, ctx.scope_engine, replayer,
                config=ctx.config.get("exploitation"),
                assessment_mode=get_assessment_mode(ctx.config),
            )
        except Exception as exc:  # noqa: BLE001 - exploitation must not abort verification
            logging.getLogger(__name__).warning("exploitation failed: %s", type(exc).__name__)

    replay_records: list[dict[str, Any]] = []
    vulnerability_verifier = VulnerabilityVerifier()
    evidence_catalog: list[dict[str, Any]] = []
    source_cache: dict[str, dict[str, Any] | None] = {}
    incomplete_reasons: list[str] = []
    completed_findings = 0
    store = EvidenceStore(ctx.workspace)
    unified_store: UnifiedEvidenceStore | None = None
    unified_ingestion: dict[str, Any] = {"ingested": 0, "error": "not_initialized"}
    try:
        unified_store = UnifiedEvidenceStore(ctx.workspace)
        unified_ingestion = ingest_stage19_artifacts(ctx.workspace, unified_store)
        registry = getattr(ctx, "endpoint_coverage", None)
        if registry is not None:
            try:
                threat_model = load_validated_stage_artifact(
                    ctx.workspace,
                    "threat_model_planning",
                    "analysis/threat_model.json",
                )
                if isinstance(threat_model, dict):
                    evidence_by_hypothesis: dict[str, list[str]] = {}
                    for envelope in unified_store.query(
                        source="agent",
                        evidence_type="threat_model_hypothesis",
                        stage_id="threat_model_planning",
                        limit=5000,
                    ):
                        payload = envelope.payload if isinstance(envelope.payload, dict) else {}
                        hypothesis_id = str(payload.get("hypothesis_id") or "")
                        if hypothesis_id:
                            evidence_by_hypothesis.setdefault(hypothesis_id, []).append(envelope.evidence_id)
                    registry.ingest_hypotheses(
                        [
                            row for row in threat_model.get("hypotheses", [])
                            if isinstance(row, dict)
                        ],
                        evidence_by_hypothesis=evidence_by_hypothesis,
                    )
                else:
                    registry.record_stage(
                        "threat_model_coverage_ingest",
                        status="SKIPPED",
                        reason="Validated threat-model artifact was unavailable",
                    )
            except STORE_ERRORS as exc:
                registry.record_stage(
                    "threat_model_coverage_ingest",
                    status="FAILED",
                    reason=f"Hypothesis ingestion failed ({type(exc).__name__})",
                )
    except Exception as exc:  # noqa: BLE001 - stage boundary: must record any failure, never abort `evidence_verification`
        # Preserve legacy Stage-19 verification while explicitly surfacing
        # failure of the additive unified evidence index.
        unified_ingestion = {
            "ingested": 0,
            "error": f"{type(exc).__name__}",
        }
        incomplete_reasons.append(
            f"Unified evidence store unavailable ({type(exc).__name__})"
        )

    try:
        for finding in findings:
            try:
                source_valid = _validate_finding_source(
                    ctx,
                    finding,
                    source_cache,
                )
            except IO_ERRORS as exc:
                source_valid = False
                finding.metadata["source_artifact_integrity"] = f"VALIDATION_ERROR:{type(exc).__name__}"

            if source_valid is False:
                outcome = ReplayOutcome(
                    finding_id=finding.finding_id,
                    replayed=False,
                    verdict=Verdict.NEEDS_HUMAN_REVIEW,
                    reproducible=False,
                    identity_contrast_verified=False,
                    reason="Finding source artifact failed provenance validation; replay was not attempted",
                )
                incomplete_reasons.append(
                    f"{finding.finding_id}: source artifact provenance invalid"
                )
                ctx.coverage.record_skipped_check(
                    stage_def.stage_id,
                    "finding_source_provenance",
                    f"{finding.finding_id}: source artifact provenance invalid",
                )
            else:
                try:
                    outcome = replayer.verify_finding(
                        finding,
                        stage_id=stage_def.stage_id,
                    )
                except Exception as exc:  # noqa: BLE001 - stage boundary: any replay crash must degrade to PARTIAL, never abort `evidence_verification`
                    outcome = ReplayOutcome(
                        finding_id=finding.finding_id,
                        replayed=False,
                        verdict=Verdict.INCONCLUSIVE,
                        reproducible=False,
                        identity_contrast_verified=False,
                        reason=f"Verification replay raised {type(exc).__name__}",
                    )
                    incomplete_reasons.append(
                        f"{finding.finding_id}: replay raised {type(exc).__name__}"
                    )
                    ctx.coverage.record_skipped_check(
                        stage_def.stage_id,
                        "finding_replay",
                        f"{finding.finding_id}: {type(exc).__name__}",
                    )

            # A deterministic replay is necessary but category-specific proof
            # requirements remain authoritative. This gate can only downgrade.
            outcome = vulnerability_verifier.enforce(finding, outcome)

            integrity: dict[str, Any] = {
                "valid": False,
                "reason": "evidence_not_generated",
                "observed_sha256": "",
            }
            if outcome.evidence_record is not None:
                integrity = store.verify_record(
                    outcome.evidence_record,
                    finding_id=finding.finding_id,
                )
                outcome.evidence_integrity = bool(integrity.get("valid"))
                outcome.evidence_record.metadata["integrity_verified"] = outcome.evidence_integrity
                outcome.evidence_record.metadata["integrity_reason"] = integrity.get("reason", "")
                store.record_evidence(
                    outcome.evidence_record,
                    finding_id=finding.finding_id,
                    integrity=integrity,
                )
                if unified_store is not None:
                    try:
                        unified_id = ingest_verified_replay(
                            unified_store,
                            evidence_record=outcome.evidence_record,
                            finding=finding,
                            stage_id=stage_def.stage_id,
                        )
                        finding.metadata.setdefault("unified_evidence_ids", []).append(unified_id)
                    except STORE_ERRORS as exc:
                        incomplete_reasons.append(
                            f"{finding.finding_id}: unified evidence ingestion failed ({type(exc).__name__})"
                        )
                evidence_catalog.append(
                    {
                        **outcome.evidence_record.to_dict(),
                        "integrity_verified": outcome.evidence_integrity,
                        "integrity_reason": integrity.get("reason", ""),
                        "verified_sha256": integrity.get("observed_sha256", ""),
                    }
                )

            # A CONFIRMED verdict requires a present, matching evidence artifact.
            if outcome.verdict == Verdict.CONFIRMED and not outcome.evidence_integrity:
                outcome.verdict = Verdict.NEEDS_HUMAN_REVIEW
                outcome.reproducible = False
                outcome.reason = (
                    "Replay appeared positive but its evidence artifact failed integrity validation; "
                    "human review required"
                )

            evidence_completed = (
                outcome.evidence_record is not None
                and outcome.evidence_integrity
                and outcome.verdict != Verdict.INCONCLUSIVE
            )
            if evidence_completed:
                completed_findings += 1
            elif outcome.verdict == Verdict.INCONCLUSIVE or not outcome.replayed:
                incomplete_reasons.append(
                    f"{finding.finding_id}: {outcome.reason[:240]}"
                )
                ctx.coverage.record_skipped_check(
                    stage_def.stage_id,
                    "finding_verification_incomplete",
                    f"{finding.finding_id}: {outcome.reason[:240]}",
                )

            finding.verdict = outcome.verdict
            integrity_ok = outcome.evidence_integrity if outcome.evidence_record is not None else False
            finding.confidence, basis = ConfidenceScorer.explain(
                finding, outcome, evidence_integrity=integrity_ok
            )
            finding.metadata["confidence_basis"] = basis
            finding.metadata["verification"] = {
                "replayed": outcome.replayed,
                "reproducible": outcome.reproducible,
                "identity_contrast_verified": outcome.identity_contrast_verified,
                "evidence_integrity": outcome.evidence_integrity,
                "reason": outcome.reason,
                "confirmation_gate": outcome.telemetry.get("confirmation_gate", "passed_or_not_applicable"),
                "required_proof_kind": outcome.telemetry.get("required_proof_kind"),
                "repeat_evidence_ids": outcome.telemetry.get("repeat_evidence_ids", []),
            }
            finding.metadata["severity_assessment"] = SeverityAssessor.assess(finding)

            # Calculate CVSS only from an explicitly supplied complete vector.
            # Scanner severity labels are never converted into an invented vector.
            raw_cvss = finding.metadata.get("cvss")
            cvss_vector = finding.metadata.get("cvss_vector")
            if not cvss_vector and isinstance(raw_cvss, dict):
                cvss_vector = raw_cvss.get("vector")
            if cvss_vector:
                vector_text = str(cvss_vector).strip()
                try:
                    finding.metadata["cvss_assessment"] = calculate_cvss31(vector_text)
                except CvssVectorError as exc:
                    finding.metadata["cvss_assessment"] = {
                        "valid": False,
                        "vector": vector_text[:256],
                        "error": str(exc),
                        "score_type": "CVSS_BASE_SCORE",
                    }

            replay_data = outcome.to_dict()
            replay_records.append(replay_data)
            store.record_replay(replay_data)

        verified_candidates: list[dict[str, Any]] = []
        for candidate in candidates:
            try:
                replay = replayer.replay_candidate(candidate, stage_id=stage_def.stage_id)
            except REPLAY_ERRORS as exc:
                replay = {"verification_status": "not_replayable", "verified": False,
                          "reason": f"Safe replay could not run ({type(exc).__name__})"}
            verified_candidates.append({
                **candidate, **replay, "status": "candidate",
                "verified": False,
            })

        try:
            from security_analyzer.intelligence.context_manager import build_scan_digest
            build_scan_digest(ctx.workspace, label="pre_triage")
        except Exception:  # noqa: BLE001 - digest is optional at verification time
            logging.getLogger(__name__).exception("scan digest generation failed")
        if ai_triage_stage_enabled(ctx.config):
            ai_summary = {"enabled": True, "processed": 0,
                          "reason": "handled_by_ai_triage_stage"}
        else:
            ai_summary = {
                "enabled": False,
                "processed": 0,
                "reason": "ai_runs_only_in_final_stages",
            }

        for finding in findings:
            # AI advice is metadata only; severity and verdict remain deterministic.
            if unified_store is not None:
                try:
                    unified_finding = unified_store.ingest(
                        source="verification",
                        evidence_type="verified_finding",
                        producer_id=f"stage19-finding:{finding.finding_id}",
                        payload=finding.to_dict(),
                        stage_id=stage_def.stage_id,
                        endpoint_id=finding.endpoint_id,
                        finding_id=finding.finding_id,
                        target_url=str(
                            finding.metadata.get("target_url")
                            or finding.metadata.get("url")
                            or ""
                        ) or None,
                        summary=f"Stage-19 verified finding: {finding.title}",
                        metadata={"verdict": finding.verdict.value},
                    )
                    finding.metadata.setdefault("unified_evidence_ids", []).append(
                        unified_finding.evidence_id
                    )
                    for supporting in unified_store.query(
                        finding_id=finding.finding_id, limit=500
                    ):
                        if supporting.evidence_id != unified_finding.evidence_id:
                            unified_store.link(
                                supporting.evidence_id,
                                unified_finding.evidence_id,
                                "supports",
                            )
                except STORE_ERRORS as exc:
                    incomplete_reasons.append(
                        f"{finding.finding_id}: unified finding ingestion failed ({type(exc).__name__})"
                    )
            store.record_finding(finding.to_dict())
            registry = getattr(ctx, "endpoint_coverage", None)
            if registry is not None:
                try:
                    evidence_refs = list(finding.metadata.get("unified_evidence_ids") or [])
                    evidence_refs.extend(
                        str(item) for item in finding.evidence_ids if item
                    )
                    registry.record_verification(
                        endpoint_id=finding.endpoint_id,
                        vulnerability_class=finding.category,
                        identity_id=finding.identity_id or "anonymous",
                        verdict=finding.verdict.value,
                        evidence_ids=evidence_refs,
                        finding_id=finding.finding_id,
                        reason=str((finding.metadata.get("verification") or {}).get("reason") or ""),
                    )
                except STORE_ERRORS:
                    pass

        store_summary: dict[str, Any] = store.summary()
        unified_summary = (
            unified_store.summary() if unified_store is not None
            else {"error": unified_ingestion.get("error", "unavailable")}
        )
        store_summary["database_path"] = EvidenceStore.RELATIVE_PATH
        verdict_counts = {verdict.value: 0 for verdict in Verdict}
        for finding in findings:
            verdict_counts[finding.verdict.value] = (
                verdict_counts.get(finding.verdict.value, 0) + 1
            )

        payload = {
            "schema_version": "1.1",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id,
            "generated_at": datetime.now(UTC).isoformat(),
            "artifacts_ingested": loaded_artifacts,
            "summary": {
                "total_deduplicated_findings": len(findings),
                "verdicts": verdict_counts,
                "evidence_records_count": len(evidence_catalog),
                "verification_completed": completed_findings,
                "verification_incomplete": len(findings) - completed_findings,
                "incomplete_reasons": incomplete_reasons[:100],
                "evidence_store": store_summary,
                "unified_evidence": {
                    **unified_summary,
                    "stage_ingestion": unified_ingestion,
                },
                "ai_triage": ai_summary,
            },
            "findings": [finding.to_dict() for finding in findings],
            "evidence_records": evidence_catalog,
            "replay_outcomes": replay_records,
        }
        if verified_candidates:
            payload["candidates"] = verified_candidates
        from security_analyzer.core.stage_quality import (  # stage-quality hook
            attach_quality,
            build_verification_quality,
        )
        attach_quality(payload, build_verification_quality)  # stage-quality hook
        ctx.workspace.write_json_atomic(
            "verification/verified_findings.json",
            payload,
        )
        registry = getattr(ctx, "endpoint_coverage", None)
        if registry is not None:
            with contextlib.suppress(*IO_ERRORS):
                registry.flush()
    finally:
        store.close()
        if unified_store is not None:
            unified_store.close()

    final_status = StageStatus.PARTIAL if incomplete_reasons else StageStatus.SUCCESS
    return StageResult(
        stage_id=stage_def.stage_id,
        status=final_status,
        summary=(
            f"Verified {completed_findings}/{len(findings)} deduplicated finding(s): "
            f"{verdict_counts['CONFIRMED']} CONFIRMED, "
            f"{verdict_counts['NEEDS_HUMAN_REVIEW']} NEEDS_HUMAN_REVIEW, "
            f"{verdict_counts['FALSE_POSITIVE']} FALSE_POSITIVE; "
            f"{store_summary['evidence_verified']} evidence record(s) integrity-verified"
            + (f"; {len(incomplete_reasons)} incomplete verification item(s)" if incomplete_reasons else "")
        ),
        artifacts=["verification/verified_findings.json"],
        metrics={
            "targets_total": len(findings),
            "targets_tested": completed_findings,
            "targets_skipped": max(0, len(findings) - completed_findings),
        },
    )

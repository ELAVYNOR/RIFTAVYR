from __future__ import annotations

import json
import logging
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from security_analyzer.core.recoverable import IO_ERRORS, STORE_ERRORS
from security_analyzer.core.stage_registry import (
    StageStatus,
    compute_overall_status,
    load_validated_stage_artifact,
)
from security_analyzer.core.workspace import WorkspaceManager
from security_analyzer.intelligence.coverage_registry import get_endpoint_coverage_registry
from security_analyzer.models.finding import Severity, Verdict
from security_analyzer.reporting.source_navigation import SourceNavigator
from security_analyzer.utils.redaction import scrub_text
from security_analyzer.verification.finding_deduplicator import SEVERITY_RANK


class ReportBuilder:
    """Aggregates verified findings, evidence hashes, inventory, and coverage into reports/security_report.json."""

    def __init__(
        self,
        workspace: WorkspaceManager,
        *,
        baseline_scan_id: str | None = None,
    ) -> None:
        self.workspace = workspace
        self.baseline_scan_id = (baseline_scan_id or "").strip() or None
        self._read_warnings: list[dict[str, str]] = []

    @staticmethod
    def _sanitize_report_value(value: Any, *, key: str = "", depth: int = 0) -> Any:
        """Redact secrets and request/response material from public report data."""
        if depth > 32:
            raise ValueError("report data nesting exceeds the supported structural depth")
        name = key.lower().replace("-", "_")
        if any(term in name for term in (
            "authorization", "cookie", "password", "passwd", "secret",
            "api_key", "apikey", "access_token", "refresh_token",
            "request_body", "response_body", "request_headers", "response_headers",
            "request_data", "response_data", "request_payload", "response_payload",
        )) or name in {"request", "response", "body", "headers"}:
            return "[REDACTED]"
        if isinstance(value, dict):
            return {
                str(child_key): ReportBuilder._sanitize_report_value(
                    child, key=str(child_key), depth=depth + 1
                )
                for child_key, child in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [ReportBuilder._sanitize_report_value(item, depth=depth + 1)
                    for item in value]
        if isinstance(value, str):
            text = scrub_text(value)
            if "://" in text:
                try:
                    parsed = urlsplit(text)
                    if parsed.scheme and parsed.hostname:
                        host = parsed.hostname
                        if ":" in host and not host.startswith("["):
                            host = f"[{host}]"
                        netloc = host + (f":{parsed.port}" if parsed.port else "")
                        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path, "", ""))
                except ValueError:
                    return "[REDACTED_LOCATION]"
            return text
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return scrub_text(str(value))

    @staticmethod
    def _classify_findings(
        findings: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        """Return potential, human-review and false-positive lifecycle groups."""
        potential: list[dict[str, Any]] = []
        human_review: list[dict[str, Any]] = []
        false_positives: list[dict[str, Any]] = []
        for finding in findings:
            verdict = str(finding.get("verdict", Verdict.NEEDS_HUMAN_REVIEW.value)).upper()
            if verdict == Verdict.FALSE_POSITIVE.value:
                false_positives.append(finding)
            elif verdict == Verdict.LIKELY.value:
                potential.append(finding)
            elif verdict != Verdict.CONFIRMED.value:
                # Unknown/legacy verdicts remain visible for manual review.
                human_review.append(finding)
        return potential, human_review, false_positives

    @staticmethod
    def _apply_final_review(
        finding: dict[str, Any], review: dict[str, Any] | None
    ) -> bool:
        """Apply Step 5 verdicts; return false only for no_signal report filtering."""
        if review is None:
            return True
        final_verdict = str(review.get("final_verdict") or "low_confidence")
        finding["ai_final_verdict"] = final_verdict
        finding["ai_final_rationale"] = scrub_text(
            str(review.get("ai_rationale") or "")
        )
        finding["ai_final_confidence"] = review.get("final_confidence")
        finding["root_cause_id"] = review.get("root_cause_id")
        finding["confidence_basis"] = review.get("confidence_basis")

        critic_review = review.get("critic_review")
        critic_required = review.get("critic_review_required") is True
        if isinstance(critic_review, dict):
            finding["critic_review"] = critic_review
        finding["critic_review_required"] = critic_required
        if critic_required:
            # Keep the original AI/deterministic verdict in ai_final_verdict and
            # move the visible classification to human review; never hide the row.
            finding["critic_original_verdict"] = final_verdict
            finding["requires_human_review"] = True
            finding["review_status"] = "needs_human_review"
            finding["deterministic_verdict"] = finding.get("verdict")
            finding["verdict"] = Verdict.NEEDS_HUMAN_REVIEW.value
            finding["verification_badge"] = (
                "Critic disagreement — retained for mandatory human review"
            )
            return True

        if final_verdict == "confirmed":
            finding["verification_badge"] = "AI-Confirmed (replayed evidence)"
            return True

        if final_verdict == "no_signal":
            finding["verification_badge"] = (
                "Filtered (low confidence, hidden by default, visible in audit log)"
            )
            return False

        finding["verification_badge"] = "AI-Flagged — Needs Human Verification"
        finding["deterministic_verdict"] = finding.get("verdict")
        finding["verdict"] = Verdict.NEEDS_HUMAN_REVIEW.value
        return True

    def _safe_report_artifact_ref(self, raw_path: Any) -> str | None:
        """Return a scan-relative artifact reference only when it is safe and exists."""
        if not isinstance(raw_path, str) or not raw_path.strip():
            return None
        normalized = raw_path.replace("\\", "/").strip()
        candidate = PurePosixPath(normalized)
        if candidate.is_absolute() or ".." in candidate.parts:
            return None
        scan_dir = self.workspace.scan_dir
        if scan_dir is None:
            return None
        try:
            lexical = scan_dir
            for part in candidate.parts:
                lexical = lexical / part
                if lexical.is_symlink():
                    return None
            resolved = self.workspace.resolve_path(candidate.as_posix())
            if not resolved.is_file():
                return None
            resolved.resolve().relative_to(scan_dir.resolve())
        except (OSError, ValueError, RuntimeError):
            return None
        return candidate.as_posix()

    def _build_finding_provenance(
        self,
        finding: dict[str, Any],
        *,
        final_review_artifact: dict[str, Any],
        reruns_by_finding: dict[str, list[dict[str, Any]]],
    ) -> dict[str, Any]:
        """Join safe artifact references, final digest, reruns, source, and evidence."""
        from security_analyzer.ai.triage import _sanitize_location

        finding_id = str(finding.get("finding_id") or "")
        metadata = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        source_location = SourceNavigator(self.workspace.project_root).resolve(finding)
        evidence_refs: list[dict[str, Any]] = []
        tool_artifacts: list[dict[str, Any]] = []
        seen_artifacts: set[str] = set()

        for evidence in finding.get("resolved_evidence") or []:
            if not isinstance(evidence, dict):
                continue
            evidence_path = self._safe_report_artifact_ref(evidence.get("artifact_path"))
            digest = str(evidence.get("verified_sha256") or evidence.get("sha256") or "")[:64]
            evidence_refs.append({
                "evidence_id": str(evidence.get("evidence_id") or ""),
                "artifact_path": evidence_path,
                "sha256": digest,
                "integrity_verified": evidence.get("integrity_verified") is True,
            })
            if evidence_path and evidence_path not in seen_artifacts:
                seen_artifacts.add(evidence_path)
                tool_artifacts.append({
                    "tool": str(evidence.get("producer_id") or evidence.get("source")
                                or finding.get("scanner_source") or "evidence"),
                    "path": evidence_path,
                    "sha256": digest,
                })

        raw_tool_paths = metadata.get("tool_artifact_paths")
        if isinstance(raw_tool_paths, list):
            for raw_path in raw_tool_paths:
                safe_path = self._safe_report_artifact_ref(raw_path)
                if not safe_path or safe_path in seen_artifacts:
                    continue
                seen_artifacts.add(safe_path)
                tool_artifacts.append({
                    "tool": str(finding.get("scanner_source") or "scanner"),
                    "path": safe_path,
                    "sha256": self.workspace.file_sha256(safe_path)[:64],
                })

        rerun_events = []
        for event in reruns_by_finding.get(finding_id, []):
            if not isinstance(event, dict):
                continue
            raw_target = str(event.get("target") or "")
            target = _sanitize_location(raw_target) if "://" in raw_target else scrub_text(raw_target)
            diff_payload = None
            artifact_paths = event.get("artifacts")
            if isinstance(artifact_paths, list):
                for artifact_path in artifact_paths:
                    if not isinstance(artifact_path, str) or not artifact_path.endswith("rerun_diff.json"):
                        continue
                    safe_diff_path = self._safe_report_artifact_ref(artifact_path)
                    if safe_diff_path:
                        diff_payload = self._read_optional_json(safe_diff_path)
                    break
            diff_summary = None
            if diff_payload is not None:
                new_records = diff_payload.get("new_records")
                resolved_records = diff_payload.get("resolved_records")
                new_count = diff_payload.get("new_records_total")
                resolved_count = diff_payload.get("resolved_records_total")
                before_count = diff_payload.get("record_count_before")
                after_count = diff_payload.get("record_count_after")
                delta = diff_payload.get("record_count_delta")
                diff_summary = {
                    "has_prior_result": diff_payload.get("has_prior_result") is True,
                    "record_count_before": (
                        before_count if type(before_count) is int and before_count >= 0 else None
                    ),
                    "record_count_after": (
                        after_count if type(after_count) is int and after_count >= 0 else None
                    ),
                    "record_count_delta": delta if type(delta) is int else None,
                    "new_records_count": (
                        new_count if type(new_count) is int and new_count >= 0
                        else len(new_records) if isinstance(new_records, list) else 0
                    ),
                    "resolved_records_count": (
                        resolved_count if type(resolved_count) is int and resolved_count >= 0
                        else len(resolved_records) if isinstance(resolved_records, list) else 0
                    ),
                }
            rerun_events.append({
                "tool": str(event.get("tool") or ""),
                "target": target,
                "reason": scrub_text(str(event.get("reason") or "")),
                "expected_signal": scrub_text(str(event.get("expected_signal") or "")),
                "outcome": str(event.get("outcome") or event.get("status") or "unknown"),
                "policy_verdict": str(event.get("policy_verdict") or event.get("authorization")
                                       or event.get("cause") or ""),
                "diff": diff_summary,
            })

        digest_path = self._safe_report_artifact_ref(final_review_artifact.get("digest_path"))
        return {
            "tool_artifacts": tool_artifacts,
            "digest": {
                "path": digest_path,
                "sha256": str(final_review_artifact.get("final_digest_sha256") or "")[:64],
            },
            "rerun_events": rerun_events,
            "source_location": source_location,
            "evidence": evidence_refs,
            "final_confidence": finding.get("ai_final_confidence"),
            "root_cause_id": str(finding.get("root_cause_id") or ""),
            "lineage": self._finding_lineage(finding, metadata, evidence_refs),
        }

    def _finding_lineage(self, finding: dict[str, Any], metadata: dict[str, Any],
                         evidence_refs: list[dict[str, Any]]) -> dict[str, Any]:
        """Per-finding traceable history; missing links are reported, never invented."""
        def s(v: Any, n: int = 128) -> str:
            return str(v or "")[:n]
        exploitation = metadata.get("exploitation") if isinstance(metadata.get("exploitation"), dict) else {}
        lineage = {
            "discovery_tool": s(finding.get("tool") or finding.get("scanner_source")),
            "discovery_stage": s(finding.get("stage_id")),
            "observation_id": s(finding.get("observation_id") or metadata.get("observation_id")),
            "specialist_agent": s(metadata.get("specialist_agent") or finding.get("agent_id")),
            "runtime_endpoint": s(metadata.get("target_url") or metadata.get("url"), 512),
            "identity": s(metadata.get("identity_id") or finding.get("identity_id")),
            "exploitation_task_id": s(exploitation.get("task_id") or metadata.get("exploitation_task_id")),
            "exploitation_attempt": exploitation.get("attempt") or metadata.get("exploitation_attempt"),
            "invocation_id": s(exploitation.get("invocation_id") or finding.get("invocation_id")),
            "evidence_artifact_ids": [e["evidence_id"] for e in evidence_refs if e.get("evidence_id")],
            "evidence_hashes": [e["sha256"] for e in evidence_refs if e.get("sha256")],
            "verification_result": s(finding.get("verification_status") or finding.get("status")),
            "final_confidence": finding.get("ai_final_confidence", finding.get("confidence")),
            "final_severity": s(finding.get("severity")),
            "verified_at": s(finding.get("verified_at") or exploitation.get("captured_at")),
        }
        required = ("discovery_tool", "discovery_stage", "evidence_artifact_ids", "verification_result")
        missing = [k for k in required if not lineage[k]]
        if lineage["verification_result"].upper() == "CONFIRMED":
            missing += [k for k in ("invocation_id", "evidence_hashes") if not lineage[k]]
        lineage["provenance_incomplete"] = bool(missing)
        lineage["missing_links"] = missing
        return lineage

    def _read_optional_json(self, relative_path: str) -> dict[str, Any]:
        target = self.workspace.resolve_path(relative_path)
        if not target.exists() or target.stat().st_size == 0:
            return {}
        try:
            return self.workspace.read_json(relative_path)
        except IO_ERRORS as exc:
            self._read_warnings.append({
                "artifact": relative_path,
                "warning": f"unreadable_json:{type(exc).__name__}",
            })
            return {}

    def _read_validated_json(
        self,
        producer_stage_id: str,
        relative_path: str,
        *,
        allowed_stage_ids: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        payload = load_validated_stage_artifact(
            self.workspace,
            producer_stage_id,
            relative_path,
            allowed_stage_ids=allowed_stage_ids,
        )
        if payload is not None:
            return payload
        try:
            artifact_path = self.workspace.resolve_path(relative_path)
            state = self.workspace.read_json("scan_state.json") if self.workspace.state_file.is_file() else {}
            producer_state = (state.get("stages") or {}).get(producer_stage_id, {})
            producer_status = producer_state.get("status") if isinstance(producer_state, dict) else ""
            if artifact_path.exists() or producer_status in {
                StageStatus.SUCCESS.value,
                StageStatus.PARTIAL.value,
            }:
                self._read_warnings.append({
                    "artifact": relative_path,
                    "warning": (
                        "artifact_provenance_validation_failed"
                        if artifact_path.exists()
                        else "expected_artifact_missing_for_completed_stage"
                    ),
                })
        except IO_ERRORS as exc:
            self._read_warnings.append({
                "artifact": relative_path,
                "warning": f"artifact_validation_error:{type(exc).__name__}",
            })
        return {}

    @staticmethod
    def _severity_breakdown(findings: list[dict[str, Any]]) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for item in findings:
            sev = str(item.get("severity", "INFO")).upper()
            if sev in counts:
                counts[sev] += 1
        return counts

    @staticmethod
    def _is_config_observation(finding: dict[str, Any]) -> bool:
        category = str(finding.get("category", "")).lower()
        return category.startswith("missing_") or category.startswith("tls_") or category == "deprecated_tls_protocol"

    @staticmethod
    def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(
            findings,
            key=lambda f: (
                -SEVERITY_RANK.get(str(f.get("severity", "INFO")).upper(), 0),
                -float((f.get("metadata") or {}).get("severity_assessment", {}).get("risk_score", 0.0)),
                -float(f.get("confidence", 0.0)),
                str(f.get("category", "")),
                str(f.get("title", "")),
            ),
        )

    @staticmethod
    def _extract_inventory_sets(
        inventory_payload: dict[str, Any],
    ) -> tuple[set[str], set[tuple[str, str]], set[tuple[str, int]], set[tuple[str, str]]]:
        hosts: set[str] = set()
        endpoints: set[tuple[str, str]] = set()
        ports: set[tuple[str, int]] = set()
        techs: set[tuple[str, str]] = set()

        for asset in inventory_payload.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            hostname = str(asset.get("hostname") or "").strip().lower()
            if not hostname:
                continue
            hosts.add(hostname)
            for p in asset.get("ports") or []:
                try:
                    ports.add((hostname, int(p)))
                except (TypeError, ValueError):
                    continue
            for t in asset.get("technologies") or []:
                tech_str = str(t).strip()
                if tech_str:
                    techs.add((hostname, tech_str))

        for ep in inventory_payload.get("endpoints") or []:
            if not isinstance(ep, dict) or ep.get("excluded"):
                continue
            method = str(ep.get("method") or "GET").upper()
            url = str(ep.get("canonical_url") or ep.get("url") or "").strip()
            if url:
                endpoints.add((method, url))

        return hosts, endpoints, ports, techs

    @staticmethod
    def _finding_signature(finding: dict[str, Any]) -> tuple[str, str, str]:
        meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        dedup_key = str(meta.get("dedup_key") or "").strip()
        if dedup_key:
            return ("dedup", dedup_key, str(finding.get("category") or ""))
        return (
            str(finding.get("category") or ""),
            str(finding.get("asset_id") or ""),
            str(finding.get("title") or ""),
        )

    def _compute_baseline_diff(
        self,
        *,
        baseline_id: str | None,
        current_inventory: dict[str, Any],
        current_findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if not baseline_id:
            return {"baseline_available": False, "baseline_scan_id": None}

        try:
            baseline_ws = WorkspaceManager(
                project_root=self.workspace.project_root,
                output_root_name=self.workspace.output_root.name,
            )
            baseline_ws.load_scan(baseline_id)
        except IO_ERRORS as exc:
            return {
                "baseline_available": False,
                "baseline_scan_id": baseline_id,
                "error": f"Baseline scan unreadable: {type(exc).__name__}",
            }

        base_inv_path = baseline_ws.resolve_path("inventory/unified_endpoints.json")
        base_inventory = (
            baseline_ws.read_json("inventory/unified_endpoints.json")
            if base_inv_path.is_file() and base_inv_path.stat().st_size > 0
            else {}
        )

        base_findings_list: list[dict[str, Any]] = []
        base_verified_path = baseline_ws.resolve_path("verification/verified_findings.json")
        if base_verified_path.is_file() and base_verified_path.stat().st_size > 0:
            base_verified = baseline_ws.read_json("verification/verified_findings.json")
            base_findings_list = [
                f for f in (base_verified.get("findings") or []) if isinstance(f, dict)
            ]

        cur_hosts, cur_eps, cur_ports, cur_techs = self._extract_inventory_sets(current_inventory)
        base_hosts, base_eps, base_ports, base_techs = self._extract_inventory_sets(base_inventory)

        new_hosts = sorted(cur_hosts - base_hosts)
        removed_hosts = sorted(base_hosts - cur_hosts)
        new_endpoints = [
            {"method": method, "url": url}
            for method, url in sorted(cur_eps - base_eps)
        ]
        new_open_ports = [
            {"hostname": host, "port": port}
            for host, port in sorted(cur_ports - base_ports)
        ]
        new_technologies = [
            {"hostname": host, "technology": tech}
            for host, tech in sorted(cur_techs - base_techs)
        ]

        base_sigs = {self._finding_signature(f) for f in base_findings_list}
        cur_sigs = {self._finding_signature(f) for f in current_findings}
        new_findings = [
            {
                "finding_id": f.get("finding_id", ""),
                "title": f.get("title", ""),
                "category": f.get("category", ""),
                "severity": f.get("severity", "INFO"),
                "verdict": f.get("verdict", ""),
                "asset_id": f.get("asset_id", ""),
            }
            for f in current_findings
            if self._finding_signature(f) not in base_sigs
        ]
        resolved_count = len(base_sigs - cur_sigs)

        return {
            "baseline_available": True,
            "baseline_scan_id": baseline_id,
            "summary": {
                "new_hosts_count": len(new_hosts),
                "removed_hosts_count": len(removed_hosts),
                "new_endpoints_count": len(cur_eps - base_eps),
                "new_open_ports_count": len(cur_ports - base_ports),
                "new_technologies_count": len(cur_techs - base_techs),
                "new_findings_count": len(new_findings),
                "resolved_findings_count": resolved_count,
            },
            "new_hosts": new_hosts,
            "removed_hosts": removed_hosts,
            "new_endpoints": new_endpoints,
            "new_open_ports": new_open_ports,
            "new_technologies": new_technologies,
            "new_findings": new_findings,
        }

    def _ai_triage_summary(self, verified_art: dict[str, Any]) -> dict[str, Any]:
        relative = "analysis/ai_triage_decision.json"
        if self.workspace.resolve_path(relative).is_file():
            summary = self._read_validated_json("ai_triage", relative).get("summary")
            if summary:
                return summary
        return (verified_art.get("summary") or {}).get("ai_triage", {"executed": False})

    def build(self, *, stage_id: str = "consolidated_reporting") -> dict[str, Any]:
        self._read_warnings = []
        scan_state = self._read_optional_json("scan_state.json")
        target_snapshot = self._read_optional_json("target_snapshot.json")
        coverage_summary = self._read_optional_json("coverage_summary.json")
        try:
            endpoint_coverage = get_endpoint_coverage_registry(self.workspace).snapshot()
        except STORE_ERRORS as exc:
            endpoint_coverage = {
                "schema_version": "1.0",
                "scan_id": self.workspace.scan_id,
                "summary": {},
                "matrix": [],
                "gaps": [{
                    "kind": "coverage_registry_unavailable",
                    "reason": type(exc).__name__,
                }],
            }
            self._read_warnings.append({
                "artifact": "coverage/endpoint_coverage.json",
                "warning": f"Endpoint coverage registry unavailable ({type(exc).__name__})",
            })
        config_snapshot = self._read_optional_json("meta/config_snapshot.json")
        environment_snapshot = self._read_optional_json("meta/environment_snapshot.json")
        inventory = self._read_validated_json(
            "api_js_intelligence",
            "inventory/unified_endpoints.json",
            allowed_stage_ids=("domain_enumeration", "browser_capture", "directory_discovery", "http_probing", "redirect_analysis", "api_js_intelligence", "ai_agent_investigation"),
        )
        auth_sessions = self._read_validated_json(
            "auth_session_lifecycle", "analysis/auth_sessions.json"
        )
        tls_posture = self._read_validated_json(
            "online_security_checks", "analysis/tls_posture.json"
        )
        dns_infra = self._read_validated_json(
            "dns_intelligence_validation", "analysis/dns_infrastructure.json"
        )
        cloud_artifact_path = self.workspace.resolve_path("analysis/cloud_assessment.json")
        cloud_infra = (
            self._read_validated_json("network_service_mapping", "analysis/cloud_assessment.json")
            if cloud_artifact_path.is_file() else {}
        )
        verified_art = self._read_validated_json(
            "evidence_verification", "verification/verified_findings.json"
        )
        adaptive_art = self._read_validated_json(
            "ai_agent_investigation", "analysis/adaptive_investigation.json"
        )

        optional_candidates = verified_art.get("candidates")
        if isinstance(optional_candidates, list) and optional_candidates:
            candidates = [dict(row) for row in optional_candidates if isinstance(row, dict)]
        else:
            candidates = []
        source_findings: list[dict[str, Any]] = []
        scan_state = self._read_optional_json("scan_state.json")
        stage_state = scan_state.get("stages") if isinstance(scan_state.get("stages"), dict) else {}
        source_payload = None
        source_info = stage_state.get("source_intake_analysis")
        if isinstance(source_info, dict) and source_info.get("status") in {"SUCCESS", "PARTIAL"}:
            try:
                candidate_source = self.workspace.read_json("analysis/source_intake.json")
                if candidate_source.get("scan_id") == self.workspace.scan_id \
                        and candidate_source.get("stage_id") == "source_intake_analysis":
                    source_payload = candidate_source
            except IO_ERRORS:
                source_payload = None
        if source_payload:
            for item in (source_payload.get("findings") or []):
                if not isinstance(item, dict):
                    continue
                raw_path = str(item.get("path") or "")
                path_obj = PurePosixPath(raw_path.replace("\\", "/"))
                safe_path = path_obj.name if path_obj.is_absolute() or ".." in path_obj.parts else str(path_obj)
                line = item.get("line")
                source_findings.append({"path": safe_path,
                                        "line": line if isinstance(line, int) and line > 0 else None})

        ai_usage = None
        usage_path = self.workspace.resolve_path("agent_runtime/llm_requests.jsonl")
        if usage_path.is_file():
            from security_analyzer.reporting.usage_tracker import UsageTracker
            ai_usage = UsageTracker().summarize(self.workspace)

        all_findings: list[dict[str, Any]] = [
            f for f in (verified_art.get("findings") or []) if isinstance(f, dict)
        ]
        evidence_by_id: dict[str, dict[str, Any]] = {}
        for ev in verified_art.get("evidence_records") or []:
            if isinstance(ev, dict) and ev.get("evidence_id"):
                ev_copy = dict(ev)
                rel_art = str(ev_copy.get("artifact_path", ""))
                if rel_art:
                    try:
                        art_path = self.workspace.resolve_path(rel_art)
                        ev_copy["artifact_exists"] = art_path.is_file()
                        if art_path.is_file():
                            observed_sha = self.workspace.file_sha256(rel_art)
                            artifact_payload = self.workspace.read_json(rel_art)
                            digest_matches = observed_sha == str(ev_copy.get("sha256", ""))
                            scan_matches = artifact_payload.get("scan_id") == self.workspace.scan_id
                            evidence_id = str(ev_copy.get("evidence_id", ""))
                            evidence_id_matches = (
                                not evidence_id
                                or not artifact_payload.get("evidence_id")
                                or artifact_payload.get("evidence_id") == evidence_id
                            )
                            ev_copy["verified_sha256"] = observed_sha
                            ev_copy["integrity_verified"] = bool(
                                digest_matches and scan_matches and evidence_id_matches
                            )
                            ev_copy["integrity_reason"] = (
                                "verified"
                                if ev_copy["integrity_verified"]
                                else "digest_or_envelope_mismatch"
                            )
                        else:
                            ev_copy["integrity_verified"] = False
                            ev_copy["integrity_reason"] = "artifact_missing"
                    except IO_ERRORS:
                        ev_copy["artifact_exists"] = False
                        ev_copy["integrity_verified"] = False
                        ev_copy["integrity_reason"] = "artifact_unreadable"
                ev_copy["artifact_path"] = self._safe_report_artifact_ref(rel_art) if rel_art else None
                evidence_by_id[str(ev_copy["evidence_id"])] = ev_copy

        unified_evidence_by_id: dict[str, dict[str, Any]] = {}
        try:
            from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

            unified_db_path = self.workspace.resolve_path(UnifiedEvidenceStore.DB_RELATIVE_PATH)
            if unified_db_path.is_file():
                unified_store = UnifiedEvidenceStore(self.workspace)
                try:
                    wanted_ids: set[str] = set()
                    for finding in all_findings:
                        metadata = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
                        raw_ids = metadata.get("unified_evidence_ids")
                        if isinstance(raw_ids, list):
                            wanted_ids.update(str(item) for item in raw_ids if isinstance(item, str))
                    for evidence_id in sorted(wanted_ids):
                        try:
                            envelope = unified_store.get(evidence_id)
                            integrity = unified_store.verify(evidence_id)
                            unified_evidence_by_id[evidence_id] = {
                                "evidence_id": envelope.evidence_id,
                                "source": envelope.source,
                                "evidence_type": envelope.evidence_type,
                                "summary": envelope.summary,
                                "artifact_path": envelope.normalized_artifact,
                                "sha256": envelope.payload_sha256,
                                "verified_sha256": integrity.get("observed_sha256", ""),
                                "integrity_verified": bool(integrity.get("valid")),
                                "integrity_reason": integrity.get("reason", ""),
                                "producer_id": envelope.producer_id,
                                "stage_id": envelope.stage_id,
                                "endpoint_id": envelope.endpoint_id,
                                "agent_id": envelope.agent_id,
                                "task_id": envelope.task_id,
                                "finding_id": envelope.finding_id,
                                "parent_evidence_id": envelope.parent_evidence_id,
                                "replay_of": envelope.replay_of,
                                "target_url": envelope.target_url,
                                "method": envelope.method,
                                "correlation_key": envelope.correlation_key,
                            }
                        except STORE_ERRORS:
                            continue
                finally:
                    unified_store.close()
        except STORE_ERRORS:
            # Legacy reports remain available if the additive evidence index
            # is absent or unreadable; the Stage-19 summary still records it.
            unified_evidence_by_id = {}

        confirmed: list[dict[str, Any]] = []
        enriched_findings: list[dict[str, Any]] = []
        remediation_by_id: dict[str, dict[str, Any]] = {}
        try:
            remediation_artifact = self.workspace.read_json("remediation/remediation.json")
            for remediation_row in remediation_artifact.get("findings", []):
                if isinstance(remediation_row, dict) and remediation_row.get("finding_id"):
                    remediation_by_id[str(remediation_row["finding_id"])] = remediation_row
        except (OSError, ValueError, KeyError, TypeError):
            remediation_by_id = {}
        final_review_artifact: dict[str, Any] = {}
        final_review_by_id: dict[str, dict[str, Any]] = {}
        final_review_path = "analysis/ai_final_review.json"
        if self.workspace.resolve_path(final_review_path).is_file():
            final_review_artifact = self._read_validated_json(
                "ai_final_review", final_review_path
            )
            final_review_by_id = {
                str(row.get("finding_id")): row
                for row in (final_review_artifact.get("findings") or [])
                if isinstance(row, dict) and row.get("finding_id")
            }
        reruns_by_finding: dict[str, list[dict[str, Any]]] = defaultdict(list)
        step4_decision_artifact = self._read_optional_json(
            "analysis/ai_triage_decision.json"
        )
        rerun_sources = (
            list(step4_decision_artifact.get("rerun_requests") or [])
            + list(step4_decision_artifact.get("rejected_requests") or [])
            + list(final_review_artifact.get("rerun_requests") or [])
            + list(final_review_artifact.get("rejected_requests") or [])
        )
        for event in rerun_sources:
            if not isinstance(event, dict):
                continue
            finding_id = str(event.get("finding_id") or "")
            if finding_id:
                reruns_by_finding[finding_id].append(event)
        filtered_findings_audit_index: list[dict[str, Any]] = []
        for finding in all_findings:
            enriched = dict(finding)
            final_review = final_review_by_id.get(
                str(enriched.get("finding_id") or "")
            )
            if not self._apply_final_review(enriched, final_review):
                filtered_findings_audit_index.append({
                    "finding_id": str(enriched.get("finding_id") or ""),
                    "verification_badge": enriched.get("verification_badge"),
                    "final_confidence": enriched.get("ai_final_confidence"),
                })
                continue
            remediation_row = remediation_by_id.get(str(enriched.get("finding_id") or ""))
            if remediation_row:
                enriched["fix_status"] = remediation_row.get("fix_status", "fix_unverified")
                enriched["patch_path"] = remediation_row.get("patch_path")
                enriched["fix_explanation"] = remediation_row.get("fix_explanation", "")
            attached_evidence = [
                evidence_by_id[eid]
                for eid in (enriched.get("evidence_ids") or [])
                if eid in evidence_by_id
            ]
            metadata = enriched.get("metadata") if isinstance(enriched.get("metadata"), dict) else {}
            unified_ids = metadata.get("unified_evidence_ids")
            if isinstance(unified_ids, list):
                attached_evidence.extend(
                    unified_evidence_by_id[evidence_id]
                    for evidence_id in unified_ids
                    if isinstance(evidence_id, str) and evidence_id in unified_evidence_by_id
                )
            enriched["resolved_evidence"] = attached_evidence
            enriched["provenance"] = self._build_finding_provenance(
                enriched,
                final_review_artifact=final_review_artifact,
                reruns_by_finding=reruns_by_finding,
            )
            enriched["risk_assessment"] = metadata.get("severity_assessment", {})
            enriched["cvss_assessment"] = (
                metadata.get("cvss_assessment")
                or metadata.get("cvss")
                or (enriched["risk_assessment"].get("cvss") if isinstance(enriched["risk_assessment"], dict) else None)
            )
            enriched["severity_rationale"] = (
                metadata.get("severity_rationale")
                or (enriched["risk_assessment"].get("rationale") if isinstance(enriched["risk_assessment"], dict) else None)
            )
            enriched["reproduction_steps"] = (
                metadata.get("reproduction_steps")
                or metadata.get("reproduction")
                or []
            )

            for text_field in ("title", "description", "remediation", "ai_final_rationale"):
                if text_field in enriched:
                    enriched[text_field] = self._sanitize_report_value(enriched[text_field], key=text_field)
            enriched["metadata"] = self._sanitize_report_value(metadata, key="metadata")
            enriched["resolved_evidence"] = self._sanitize_report_value(
                attached_evidence, key="resolved_evidence"
            )
            enriched["reproduction_steps"] = self._sanitize_report_value(
                enriched["reproduction_steps"], key="reproduction_steps"
            )

            enriched_findings.append(enriched)
            verdict_str = str(enriched.get("verdict", Verdict.NEEDS_HUMAN_REVIEW.value)).upper()
            if verdict_str == Verdict.CONFIRMED.value:
                confirmed.append(enriched)

        potential_findings, needs_human_review, false_positives = self._classify_findings(enriched_findings)
        confirmed = self._sort_findings(confirmed)
        potential_findings = self._sort_findings(potential_findings)
        needs_human_review = self._sort_findings(needs_human_review)
        review_queue = self._sort_findings(potential_findings + needs_human_review)
        confirmed_config = [f for f in confirmed if self._is_config_observation(f)]
        confirmed_vulns = [f for f in confirmed if not self._is_config_observation(f)]
        review_queue = self._sort_findings(review_queue)
        false_positives = self._sort_findings(false_positives)

        resolved_baseline_id = (
            self.baseline_scan_id
            or str(scan_state.get("baseline_scan_id") or "").strip()
            or str(config_snapshot.get("baseline_scan_id") or "").strip()
            or None
        )
        baseline_diff = self._compute_baseline_diff(
            baseline_id=resolved_baseline_id,
            current_inventory=inventory,
            current_findings=enriched_findings,
        )

        stages_state = {
            key: (dict(value) if isinstance(value, dict) else value)
            for key, value in (scan_state.get("stages") or {}).items()
        }
        own_state = stages_state.get(stage_id)
        if isinstance(own_state, dict) and own_state.get("status") in {
            StageStatus.RUNNING.value,
            StageStatus.PENDING.value,
        }:
            own_state["status"] = StageStatus.SUCCESS.value
        final_overall = (
            compute_overall_status(
                entry.get("status", StageStatus.PENDING.value)
                for entry in stages_state.values()
                if isinstance(entry, dict)
            ).value
            if stages_state
            else scan_state.get("overall_status", "UNKNOWN")
        )
        stage_execution_table: list[dict[str, Any]] = []
        for s_id, s_info in stages_state.items():
            if not isinstance(s_info, dict):
                continue
            cov_info = (coverage_summary.get("stages") or {}).get(s_id, {})
            stage_execution_table.append(
                {
                    "stage_id": s_id,
                    "status": s_info.get("status", "UNKNOWN"),
                    "summary": s_info.get("summary", ""),
                    "error": s_info.get("error", ""),
                    "targets_total": cov_info.get("targets_total", 0),
                    "targets_tested": cov_info.get("targets_tested", 0),
                    "targets_skipped": cov_info.get("targets_skipped", 0),
                }
            )

        inv_summary = inventory.get("summary") or {}
        coverage_ledger: list[dict[str, Any]] = []
        for row in stage_execution_table:
            if row["status"] != StageStatus.SUCCESS.value:
                coverage_ledger.append({
                    "kind": "stage_incomplete",
                    "stage_id": row["stage_id"],
                    "status": row["status"],
                    "reason": row["error"] or row["summary"] or "Stage did not complete successfully",
                })
        for skipped in coverage_summary.get("skipped_checks") or []:
            if isinstance(skipped, dict):
                coverage_ledger.append({
                    "kind": "check_skipped",
                    "stage_id": skipped.get("stage_id", ""),
                    "check_name": skipped.get("check_name", ""),
                    "reason": skipped.get("reason", "No reason recorded"),
                })
        for gap in endpoint_coverage.get("gaps") or []:
            if isinstance(gap, dict):
                coverage_ledger.append({"kind": "endpoint_coverage_gap", **gap})
        unprobed = int(inv_summary.get("unprobed_endpoints", 0) or 0)
        if unprobed:
            coverage_ledger.append({
                "kind": "endpoints_unprobed",
                "count": unprobed,
                "reason": "Endpoints exist in inventory but have no completed probe result",
            })
        tool_versions = environment_snapshot.get("tools") or {}
        report_environment = {
            "schema_version": environment_snapshot.get("schema_version", ""),
            "python": environment_snapshot.get("python", ""),
            "implementation": environment_snapshot.get("implementation", ""),
            "platform": environment_snapshot.get("platform", ""),
            "packages": environment_snapshot.get("packages", {}),
            "installed_packages": environment_snapshot.get("installed_packages", {}),
            "tools": {
                name: {
                    "version": info.get("version", "unknown"),
                    "binary_found_on_path": bool(info.get("path")),
                }
                for name, info in tool_versions.items()
                if isinstance(info, dict)
            },
            "nuclei_templates": {
                "file_count": (environment_snapshot.get("nuclei_templates") or {}).get("file_count", 0),
                "content_sha256": (environment_snapshot.get("nuclei_templates") or {}).get("content_sha256", "absent"),
                "complete": (environment_snapshot.get("nuclei_templates") or {}).get("complete", False),
            },
            "settings_sha256": environment_snapshot.get("settings_sha256", ""),
        }
        for tool_name, tool_info in tool_versions.items():
            if isinstance(tool_info, dict) and (
                not tool_info.get("path") or str(tool_info.get("version", "")).startswith("not-installed")
            ):
                coverage_ledger.append({
                    "kind": "tool_unavailable",
                    "tool": tool_name,
                    "reason": tool_info.get("version", "not-installed"),
                })

        report: dict[str, Any] = {
            "schema_version": "1.0",
            "scan_id": self.workspace.scan_id,
            "stage_id": stage_id,
            "generated_at": datetime.now(UTC).isoformat(),
            "target": self._sanitize_report_value(scan_state.get("target", ""), key="target"),
            "overall_pipeline_status": final_overall,
            "configuration": {
                "schema_version": config_snapshot.get("schema_version", ""),
                "config_hash": config_snapshot.get("config_hash", ""),
                "target_fingerprint": config_snapshot.get("target_fingerprint", ""),
                "snapshot_available": bool(config_snapshot),
            },
            "environment": report_environment,
            "report_warnings": list(self._read_warnings),
            "target_policy": {
                "root_host": target_snapshot.get("root_host", ""),
                "include_subdomains": target_snapshot.get("include_subdomains", True),
                "fingerprint": target_snapshot.get("fingerprint", ""),
            },
            "coverage": {
                "total_assets": inv_summary.get("total_assets", 0),
                "total_endpoints": inv_summary.get("total_endpoints", 0),
                "unique_urls": inv_summary.get("unique_urls", 0),
                "unprobed_endpoints": inv_summary.get("unprobed_endpoints", 0),
                "reachable_endpoints": inv_summary.get("reachable_endpoints", 0),
                "authenticated_endpoints": inv_summary.get("authenticated_endpoints", 0),
                "identities_evaluated": auth_sessions.get("total_identities", 0),
                "authenticated_identities": auth_sessions.get("authenticated_identities", 0),
                "request_failures_count": len(coverage_summary.get("request_failures") or []),
                "skipped_checks": coverage_summary.get("skipped_checks") or [],
                "stages": stage_execution_table,
                "endpoint_coverage": endpoint_coverage.get("summary", {}),
                "endpoint_matrix": endpoint_coverage.get("matrix", []),
                "agent_tasks": (endpoint_coverage.get("summary") or {}).get("agent_task_coverage", {}),
                "coverage_gaps": endpoint_coverage.get("gaps", []),
            },
            "summary": {
                "confirmed_count": len(confirmed),
                "confirmed_vulnerability_count": len(confirmed_vulns),
                "confirmed_configuration_count": len(confirmed_config),
                "confirmed_by_severity": self._severity_breakdown(confirmed),
                "potential_findings_count": len(potential_findings),
                "potential_findings_by_severity": self._severity_breakdown(potential_findings),
                "needs_human_review_count": len(needs_human_review),
                "needs_human_review_by_severity": self._severity_breakdown(needs_human_review),
                "review_queue_count": len(review_queue),
                "review_queue_by_severity": self._severity_breakdown(review_queue),
                "suppressed_false_positives_count": len(false_positives),
                "evidence_records_count": len(evidence_by_id) + len(unified_evidence_by_id),
                "evidence_verified_count": (
                    sum(1 for item in evidence_by_id.values() if item.get("integrity_verified") is True)
                    + sum(1 for item in unified_evidence_by_id.values() if item.get("integrity_verified") is True)
                ),
                "evidence_invalid_count": (
                    sum(1 for item in evidence_by_id.values() if item.get("integrity_verified") is not True)
                    + sum(1 for item in unified_evidence_by_id.values() if item.get("integrity_verified") is not True)
                ),
                "evidence_store": (verified_art.get("summary") or {}).get("evidence_store", {}),
                "unified_evidence_store": (verified_art.get("summary") or {}).get("unified_evidence", {}),
                "ai_triage": self._ai_triage_summary(verified_art),
                "ai_final_review": (
                    {
                        **final_review_artifact.get("summary", {}),
                        "executed": True,
                    }
                    if final_review_artifact else {"executed": False}
                ),
            },
            "adaptive_investigation": {
                "summary": adaptive_art.get("summary", {}),
                "tasks": [self._sanitize_report_value(row) for row in list((adaptive_art.get("tasks") or {}).values())]
                if isinstance(adaptive_art.get("tasks"), dict) else [],
                "stop_reason": adaptive_art.get("stop_reason", ""),
            },
            "baseline_diff": baseline_diff,
            "confirmed_findings": confirmed,
            "confirmed_vulnerabilities": confirmed_vulns,
            "confirmed_configuration_issues": confirmed_config,
            "potential_findings": potential_findings,
            "needs_human_review": needs_human_review,
            "review_queue": review_queue,
            "suppressed_false_positives": false_positives,
            "filtered_findings_audit_index": filtered_findings_audit_index,
            "filtered_findings_audit_log": (
                "agent_runtime/ai_final_review_audit.jsonl"
                if final_review_artifact else None
            ),
            "coverage_ledger": coverage_ledger,
            "endpoint_coverage": endpoint_coverage,
            "incomplete_coverage": [
                {"stage_id": row["stage_id"], "status": row["status"], "reason": row["error"] or row["summary"]}
                for row in stage_execution_table
                if row["status"] not in {"SUCCESS"}
            ],
            "posture_snapshots": {
                "tls_endpoints_checked": len(tls_posture.get("results") or []),
                "dns_assets_checked": len(dns_infra.get("records") or []),
            },
            "cloud_infrastructure": {
                "assessment_status": cloud_infra.get("assessment_status", "NOT_RUN"),
                "providers": cloud_infra.get("providers", {}),
                "asset_count": len(cloud_infra.get("assets") or []),
                "assets": (cloud_infra.get("assets") or []),
                "iac": {
                    "status": (cloud_infra.get("iac") or {}).get("status", "NOT_RUN"),
                    "files_scanned": (cloud_infra.get("iac") or {}).get("files_scanned", 0),
                    "parse_errors": (cloud_infra.get("iac") or {}).get("parse_errors", []),
                },
                "evidence": cloud_infra.get("evidence", {}),
                "errors": cloud_infra.get("errors", []),
            },
        }
        # Step 8: deterministic root-cause, endpoint/parameter and attack-path
        # correlation. This is grouping metadata only; it never changes verdicts.
        try:
            from security_analyzer.reporting.finding_correlator import correlate_findings

            correlation = correlate_findings(enriched_findings)
            attack_graph = self._read_optional_json("analysis/attack_surface_graph.json")
            paths = attack_graph.get("paths") if isinstance(attack_graph.get("paths"), list) else []
            path_by_node: dict[str, list[str]] = {}
            for path_row in paths:
                if not isinstance(path_row, dict) or path_row.get("status") != "verified_finding_link":
                    continue
                path_id = str(path_row.get("path_id") or "")
                for node_id in path_row.get("node_ids") or []:
                    path_by_node.setdefault(str(node_id), []).append(path_id)
            if path_by_node:
                correlation["attack_graph_path_index"] = {
                    key: sorted(set(value)) for key, value in list(path_by_node.items())
                }
            report["finding_correlations"] = correlation
            report["summary"]["root_cause_groups"] = correlation["summary"]["root_cause_groups"]
            report["summary"]["multi_finding_root_causes"] = correlation["summary"]["multi_finding_root_causes"]
        except Exception as exc:  # noqa: BLE001 - reporting must survive optional correlation failures
            report["finding_correlations"] = {
                "schema_version": "1.0",
                "error": type(exc).__name__,
                "root_cause_groups": [],
                "finding_mappings": [],
            }

        try:
            _rec = self._read_optional_json("reconciliation/reconciliation_summary.json")
            _man = self._read_optional_json("reconciliation/reconciliation_manifest.json")
            if isinstance(_rec.get("data"), dict):
                report["reconciliation"] = {"counts": _rec["data"], "manifest_sha256": (_man.get("files") or {}),
                                            "note": "merged observations are counted once as reconciled findings"}
        except Exception:  # noqa: BLE001
            logging.getLogger(__name__).debug("could not add reconciliation summary", exc_info=True)

        if candidates:
            by_origin = Counter(str(row.get("origin") or "unknown") for row in candidates)
            by_status = Counter(str(row.get("verification_status") or "candidate") for row in candidates)
            for row in candidates:
                endpoint = str(row.get("endpoint") or row.get("runtime_url") or "")
                parsed_endpoint = urlsplit(endpoint)
                if parsed_endpoint.scheme in {"http", "https"} and parsed_endpoint.hostname:
                    host = f"[{parsed_endpoint.hostname}]" if ":" in parsed_endpoint.hostname else parsed_endpoint.hostname
                    try:
                        port = parsed_endpoint.port
                    except ValueError:
                        port = None
                    default_port = 443 if parsed_endpoint.scheme == "https" else 80
                    netloc = host if port in (None, default_port) else f"{host}:{port}"
                    row["endpoint"] = urlunsplit((parsed_endpoint.scheme, netloc, parsed_endpoint.path or "/", "", ""))
                else:
                    row.pop("endpoint", None)
                row.pop("runtime_url", None)
            report["candidates"] = {
                "count": len(candidates), "by_origin": dict(by_origin),
                "by_status": dict(by_status),
                "items": [self._sanitize_report_value(row) for row in candidates],
            }
        if ai_usage is not None:
            report["ai_usage"] = ai_usage
        if source_findings:
            report["source_findings"] = source_findings

        # Step 9: calculate a transparent operational run-quality score. Policy
        # compliance is excluded unless the scan's append-only audit log exists.
        governance_events = None
        try:
            audit_path = self.workspace.resolve_path("agent_runtime/governance_audit.jsonl")
            if audit_path.is_file():
                governance_events = []
                for line in audit_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(row, dict) and row.get("scan_id") == self.workspace.scan_id:
                        governance_events.append(row)
        except (OSError, ValueError):
            governance_events = None
        try:
            from security_analyzer.reporting.run_quality import calculate_run_quality

            report["run_quality"] = calculate_run_quality(report, governance_events)
            report["summary"]["run_quality_score"] = report["run_quality"]["score"]
        except Exception as exc:  # noqa: BLE001 - reporting must survive optional quality telemetry failures
            report["run_quality"] = {
                "schema_version": "1.0",
                "score": None,
                "error": type(exc).__name__,
                "classification": "operational_run_quality_not_detection_accuracy",
            }

        usage = ai_usage if isinstance(ai_usage, dict) else {}
        usage_calls = int(usage.get("calls", 0) or 0)
        unknown_cost_calls = int(usage.get("unknown_cost_calls", 0) or 0)
        known_cost = usage.get("known_cost_usd")
        if usage_calls and unknown_cost_calls >= usage_calls:
            known_cost = None
        usage_summary = {
            "calls": usage_calls,
            "input_tokens": int(usage.get("input_tokens", 0) or 0),
            "output_tokens": int(usage.get("output_tokens", 0) or 0),
            "total_tokens": int(usage.get("total_tokens", 0) or 0),
            "known_cost_usd": known_cost,
            "unknown_cost_calls": unknown_cost_calls,
            "cost_is_partial": bool(unknown_cost_calls),
        }
        all_rerun_events = [row for row in rerun_sources if isinstance(row, dict)]
        report["summary"]["ai_reruns"] = {
            "requested": len(all_rerun_events),
            "approved_or_executed": sum(
                str(row.get("outcome") or row.get("status") or "").lower()
                in {"executed", "approved"}
                for row in all_rerun_events
            ),
            "denied": sum(
                str(row.get("outcome") or row.get("status") or "").lower() == "denied"
                for row in all_rerun_events
            ) + sum(
                1 for row in all_rerun_events
                if row in (step4_decision_artifact.get("rejected_requests") or [])
                or row in (final_review_artifact.get("rejected_requests") or [])
            ),
            "pending_approval": sum(
                str(row.get("outcome") or row.get("status") or "").lower()
                == "pending_approval"
                for row in all_rerun_events
            ),
        }
        report["summary"]["ai_usage"] = usage_summary

        from security_analyzer.reporting.agent_activity_report import AgentActivityReport

        activity = AgentActivityReport().build(self.workspace)
        report["agent_activity"] = activity
        event_counts = activity.get("event_counts", {})
        report["summary"]["agent_activity"] = {
            "event_total": sum(
                int(value) for value in event_counts.values()
                if isinstance(value, (int, float)) and not isinstance(value, bool)
            ) if isinstance(event_counts, dict) else 0,
            "error_event_total": len(activity.get("error_events") or []),
        }

        return report

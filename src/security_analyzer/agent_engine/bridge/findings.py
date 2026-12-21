# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Convert untrusted agent reports into human-review-only pipeline findings."""
from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from security_analyzer.models.finding import FindingRecord, Severity, Verdict

_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def to_finding(
    report: dict[str, Any], *, asset_id: str, endpoint_id: str,
    evidence_ids: list[str] | None = None,
) -> FindingRecord:
    """Map report fields without trusting model verdict or confidence claims."""
    if not isinstance(report, dict) or not str(report.get("title") or "").strip():
        raise ValueError("agent report must include a title")
    exchange_ids = report.get("http_exchange_ids")
    if not isinstance(exchange_ids, list):
        exchange_ids = []
    return FindingRecord(
        title=str(report["title"]).strip()[:300],
        category=str(report.get("finding_class") or "dynamic").strip().lower()[:120],
        severity=_SEVERITY.get(str(report.get("severity") or "info").lower(), Severity.INFO),
        verdict=Verdict.NEEDS_HUMAN_REVIEW,
        confidence=0.0,
        asset_id=asset_id,
        endpoint_id=endpoint_id,
        description=str(report.get("description") or "")[:12000],
        remediation=str(report.get("remediation_steps") or "")[:12000],
        evidence_ids=list(evidence_ids or [])[:100],
        scanner_source="agent_engine",
        stage_id="ai_agent_investigation",
        tool="agent_engine",
        invocation_id=str(report.get("invocation_id") or "")[:128] or None,
        metadata={
            "origin": "agent_engine",
            "agent_report_id": str(report.get("id") or "")[:128] or None,
            "agent_id": str(report.get("agent_id") or "")[:128] or None,
            "target_url": str(report.get("endpoint") or report.get("target") or "")[:2048] or None,
            "http_exchange_ids": [str(item)[:128] for item in exchange_ids[:100]],
            # Preserve only the structured, bounded patch proposal fields needed by
            # the remediation stage. They remain untrusted until source anchoring.
            "code_locations": [
                {
                    "file_path": str(item.get("file_path") or item.get("path") or "")[:512],
                    "start_line": item.get("start_line"),
                    "end_line": item.get("end_line"),
                    "fix_before": str(item.get("fix_before") or "")[:65536],
                    "fix_after": str(item.get("fix_after") or "")[:65536],
                }
                for item in (report.get("code_locations") or [])[:5]
                if isinstance(item, dict)
            ] if isinstance(report.get("code_locations"), list) else [],
            "fix_verification": str(report.get("fix_verification") or "")[:8000],
        },
    )


def write_findings_artifact(workspace, reports: list[dict[str, Any]]) -> list[FindingRecord]:
    """Write pipeline-shaped agent findings with stage provenance for verification."""
    from security_analyzer.models.asset import make_asset_id

    if not isinstance(reports, list) or len(reports) > 5000:
        raise ValueError("reports must be a list of at most 5000 entries")
    findings: list[FindingRecord] = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        target = str(report.get("endpoint") or report.get("target") or "unknown")[:2048]
        endpoint_id = str(report.get("endpoint_id") or "agent_ep_" + hashlib.sha256(target.encode()).hexdigest()[:12])
        finding = to_finding(report, asset_id=make_asset_id(target), endpoint_id=endpoint_id)
        finding.metadata["source_artifact"] = "analysis/agent_engine_findings.json"
        findings.append(finding)
    write_finding_records_artifact(workspace, findings)
    return findings


def write_finding_records_artifact(workspace, findings: list[FindingRecord]) -> None:
    """Persist pipeline-shaped records for evidence verification and reports."""
    for finding in findings:
        finding.metadata["source_artifact"] = "analysis/agent_engine_findings.json"
    payload = {
        "schema_version": "1.0", "scan_id": workspace.scan_id,
        "stage_id": "ai_agent_investigation",
        "scanner_source": "agent_engine",
        "findings": [finding.to_dict() for finding in findings],
    }
    workspace.write_json_atomic("analysis/agent_engine_findings.json", payload)


async def attach_proxy_evidence(
    report: dict[str, Any], finding: FindingRecord, *, backend, workspace, evidence_store,
) -> list[str]:
    """Bind captured exchange digests to a finding in both evidence registries."""
    from security_analyzer.agent_engine.core.scope_guard import current_scope_engine
    from security_analyzer.models.evidence import EvidenceRecord
    from security_analyzer.verification.evidence_adapters import ingest_agent_proxy_digest
    from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

    request_ids = report.get("http_exchange_ids")
    if not isinstance(request_ids, list):
        return []
    engine = current_scope_engine()
    attached: list[str] = []
    try:
        unified_store = UnifiedEvidenceStore(workspace)
    except Exception as exc:
        unified_store = None
        finding.metadata["unified_evidence_ingestion_error"] = type(exc).__name__
    try:
        for index, request_id in enumerate(request_ids[:100]):
            item = await backend.get_request(str(request_id))
            url = str(item.get("url") or "")
            engine.enforce_url(url, check_dns=True)
            request_raw = base64.b64decode(item["request_raw_b64"], validate=True)
            response_raw = (
                base64.b64decode(item["response_raw_b64"], validate=True)
                if item.get("response_raw_b64") else b""
            )
            response_body = response_raw.partition(b"\r\n\r\n")[2] if response_raw else b""
            response_head = response_raw.partition(b"\r\n\r\n")[0] if response_raw else b""
            response_parts = response_head.decode("iso-8859-1", errors="replace").split(" ", 2)
            response_status = (
                int(response_parts[1]) if len(response_parts) > 1 and response_parts[1].isdigit()
                else None
            )
            digest_payload = {
                "finding_id": finding.finding_id,
                "scanner_source": "agent_engine",
                "request_sha256": hashlib.sha256(request_raw).hexdigest(),
                "response_sha256": hashlib.sha256(response_raw).hexdigest() if response_raw else None,
                "response_body_sha256": hashlib.sha256(response_body).hexdigest() if response_raw else None,
                "status_code": response_status,
                "url": _safe_evidence_url(url),
                "method": str(item.get("method") or "")[:16],
            }
            evidence = EvidenceRecord(
                artifact_path=f"verification/evidence/{finding.finding_id}_agent_{index}.json",
                evidence_type="agent_proxy_exchange_digest",
                summary="Scoped Burp exchange digest; raw bytes remain in the configured proxy history.",
                request_id=str(request_id)[:128],
                metadata=digest_payload,
            )
            workspace.write_json_atomic(evidence.artifact_path, {
                "schema_version": "1.1", "scan_id": workspace.scan_id,
                "finding_id": finding.finding_id, "evidence_id": evidence.evidence_id,
                "evidence_type": evidence.evidence_type, "recorded_at": evidence.created_at,
                "summary": evidence.summary, "telemetry": evidence.metadata,
            })
            evidence.sha256 = workspace.file_sha256(evidence.artifact_path)
            integrity = evidence_store.verify_record(evidence, finding_id=finding.finding_id)
            evidence_store.record_evidence(evidence, finding_id=finding.finding_id, integrity=integrity)
            if integrity.get("valid"):
                finding.evidence_ids.append(evidence.evidence_id)
                attached.append(evidence.evidence_id)
                if unified_store is not None:
                    try:
                        unified_record_id = ingest_agent_proxy_digest(
                            unified_store,
                            request_id=str(request_id)[:128],
                            finding_id=finding.finding_id,
                            endpoint_id=finding.endpoint_id,
                            digest_payload=digest_payload,
                            agent_id=str(report.get("agent_id") or "")[:128] or None,
                        )
                        finding.metadata.setdefault("unified_evidence_ids", []).append(unified_record_id)
                    except Exception as exc:
                        finding.metadata["unified_evidence_ingestion_error"] = type(exc).__name__
    finally:
        if unified_store is not None:
            unified_store.close()
    return attached


def _safe_evidence_url(url: str) -> str:
    parsed = urlsplit(url)
    if not parsed.scheme or not parsed.hostname:
        return "[invalid-url]"
    host = parsed.hostname
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return urlunsplit((parsed.scheme, host, parsed.path or "/", "", ""))[:2048]

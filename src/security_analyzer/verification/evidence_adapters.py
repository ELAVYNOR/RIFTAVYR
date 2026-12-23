"""Adapters that normalize existing RIFTAVYR stage artifacts and proxy exchanges."""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from security_analyzer.models.evidence_contract import enforce_evidence_contract
from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

_COLLECTION_KEYS = (
    "findings", "results", "endpoints", "operations", "apis", "routes", "hypotheses",
    "requests", "entries", "assets", "correlations", "candidates", "tasks", "tests", "workflows", "records", "hosts", "paths", "probes", "chains", "bundles", "sink_map",
    "components", "dependencies", "vulnerabilities", "validations",
)
_SOURCE_BY_PATH = {
    "analysis/authorization_matrix.json": "verification",
    "analysis/business_logic.json": "verification",
    "analysis/nuclei_findings.json": "nuclei",
    "analysis/sqlmap_assessment.json": "sqlmap",
    "analysis/sqlmap_findings.json": "sqlmap",
    "analysis/metasploit_validation.json": "metasploit",
    "analysis/security_headers.json": "scanner",
    "analysis/tls_posture.json": "scanner",
    "analysis/dns_infrastructure.json": "recon",
    "analysis/api_catalog.json": "api_intelligence",
    "analysis/javascript_intel.json": "api_intelligence",
    "analysis/agent_engine_findings.json": "agent",
    "analysis/agent_investigation.json": "agent",
    "analysis/source_intake.json": "sast",
    "analysis/source/sbom.cyclonedx.json": "sast",
    "analysis/source/dependency_graph.json": "sast",
    "analysis/source_runtime_correlation.json": "verification",
    "analysis/auth_sessions.json": "verification",
    "analysis/threat_model.json": "agent",
    "analysis/agent_plan.json": "agent",
    "discovery/subdomains.json": "recon",
    "discovery/directories.json": "recon",
    "discovery/http_probes.json": "recon",
    "discovery/redirects.json": "recon",
    "browser/crawl_routes.json": "browser",
    "browser/proxy_history_summary.json": "browser",
}
_STAGE_BY_PATH = {
    "analysis/authorization_matrix.json": "authorization_idor",
    "analysis/business_logic.json": "business_logic_checks",
    "analysis/nuclei_findings.json": "nuclei_assessment",
    "analysis/zap_assessment.json": "zap_assessment",
    "analysis/zap_findings.json": "zap_assessment",
    "analysis/sqlmap_assessment.json": "sqlmap_assessment",
    "analysis/sqlmap_findings.json": "sqlmap_assessment",
    "analysis/metasploit_validation.json": "metasploit_validation",
    "analysis/security_headers.json": "security_review",
    "analysis/tls_posture.json": "online_security_checks",
    "analysis/dns_infrastructure.json": "dns_intelligence_validation",
    "analysis/api_catalog.json": "api_js_intelligence",
    "analysis/javascript_intel.json": "api_js_intelligence",
    "analysis/agent_engine_findings.json": "ai_agent_investigation",
    "analysis/agent_investigation.json": "ai_agent_investigation",
    "analysis/source_intake.json": "source_intake_analysis",
    "analysis/source/sbom.cyclonedx.json": "source_intake_analysis",
    "analysis/source/dependency_graph.json": "source_intake_analysis",
    "analysis/source_runtime_correlation.json": "source_runtime_correlation",
    "analysis/auth_sessions.json": "auth_session_lifecycle",
    "analysis/threat_model.json": "threat_model_planning",
    "analysis/agent_plan.json": "threat_model_planning",
    "discovery/subdomains.json": "domain_enumeration",
    "discovery/directories.json": "directory_discovery",
    "discovery/http_probes.json": "http_probing",
    "discovery/redirects.json": "redirect_analysis",
    "browser/crawl_routes.json": "browser_capture",
    "browser/proxy_history_summary.json": "browser_capture",
}


def _contract_metadata(store: UnifiedEvidenceStore, *, producer_id: str,
                       task_id: str | None, stage_id: str | None,
                       invocation_id: str | None = None,
                       created_at: str | None = None) -> dict[str, str]:
    contract = {
        "task_id": task_id or stage_id or "evidence_ingest",
        "producer_id": producer_id,
        "invocation_id": invocation_id or producer_id,
        "scan_id": store.scan_id,
        "created_at": created_at or datetime.now(UTC).isoformat(),
    }
    enforce_evidence_contract(contract, producer_name=producer_id[:128])
    return contract


def _first_text(item: dict[str, Any], names: tuple[str, ...]) -> str | None:
    for name in names:
        value = item.get(name)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value).strip()[:2048]
    return None


def _row_identity(row: dict[str, Any], index: int) -> str:
    # Do not place target-controlled URLs or values in the persistent producer ID.
    digest = hashlib.sha256(
        json.dumps(row, sort_keys=True, default=str).encode("utf-8", errors="replace")
    ).hexdigest()[:24]
    return f"row-{index}-{digest}"


def ingest_validated_artifacts(
    store: UnifiedEvidenceStore,
    validated_artifacts: dict[str, dict[str, Any]],
    *,
    max_records: int | None = None,
) -> dict[str, Any]:
    """Ingest only artifacts already accepted by RIFTAVYR's stage provenance validator.

    The caller must pass artifacts returned by load_validated_stage_artifact;
    this helper deliberately does not open arbitrary workspace paths itself.
    """
    if max_records is not None and (
        isinstance(max_records, bool) or not isinstance(max_records, int) or max_records < 1
    ):
        raise ValueError("max_records must be a positive integer when explicitly supplied")
    ingested: list[str] = []
    skipped: list[dict[str, str]] = []
    for artifact_path in sorted(validated_artifacts):
        if max_records is not None and len(ingested) >= max_records:
            skipped.append({"artifact": artifact_path, "reason": "global_record_limit"})
            break
        payload = validated_artifacts[artifact_path]
        if not isinstance(payload, dict):
            skipped.append({"artifact": artifact_path, "reason": "not_object"})
            continue
        source = _SOURCE_BY_PATH.get(artifact_path, "scanner")
        stage_id = str(payload.get("stage_id") or _STAGE_BY_PATH.get(artifact_path) or "unknown_stage")
        collections = [key for key in _COLLECTION_KEYS if isinstance(payload.get(key), list)]
        if not collections:
            collections = [""]
        for collection_key in collections:
            rows = (payload.get(collection_key) or []) if collection_key else [payload]
            for index, row in enumerate(rows):
                if max_records is not None and len(ingested) >= max_records:
                    skipped.append({"artifact": artifact_path, "reason": "global_record_limit"})
                    break
                if not isinstance(row, dict):
                    if isinstance(row, (str, int, float, bool)):
                        row = {"value": row}
                    else:
                        continue
                endpoint_id = _first_text(row, ("endpoint_id", "endpointId"))
                finding_id = _first_text(row, ("finding_id", "findingId"))
                target_url = _first_text(row, ("url", "target_url", "endpoint", "location", "matched_at", "runtime_url"))
                method = _first_text(row, ("method", "http_method"))
                evidence_type = (
                    "threat_model_hypothesis"
                    if artifact_path == "analysis/threat_model.json" and collection_key == "hypotheses"
                    else "agent_plan_task"
                    if artifact_path == "analysis/agent_plan.json" and collection_key == "tasks"
                    else "stage_artifact_record" if collection_key else "stage_artifact"
                )
                producer_id = f"{artifact_path}#{collection_key or 'root'}:{_row_identity(row, index)}"
                try:
                    contract = _contract_metadata(
                        store, producer_id=producer_id,
                        task_id=_first_text(row, ("task_id", "taskId")),
                        stage_id=stage_id,
                        invocation_id=_first_text(row, ("invocation_id", "invocationId")),
                        created_at=_first_text(row, ("created_at", "createdAt")),
                    )
                    record = store.ingest(
                        source=source, evidence_type=evidence_type, payload=row,
                        producer_id=producer_id, stage_id=stage_id,
                        endpoint_id=endpoint_id, finding_id=finding_id,
                        agent_id=_first_text(row, ("agent_id", "agentId")),
                        task_id=_first_text(row, ("task_id", "taskId")),
                        target_url=target_url, method=method,
                        summary=f"Validated {source} record from {artifact_path}"[:2000],
                        metadata={
                            "evidence_contract": contract,
                            "artifact_path": artifact_path,
                            "collection": collection_key or None,
                            "record_index": index,
                            "producer_provenance": "validated_stage_artifact",
                        },
                    )
                    ingested.append(record.evidence_id)
                except Exception as exc:  # noqa: BLE001
                    skipped.append({
                        "artifact": artifact_path,
                        "collection": collection_key or "root",
                        "record": str(index),
                        "reason": type(exc).__name__,
                    })
            if max_records is not None and len(ingested) >= max_records:
                break
    return {
        "ingested": len(ingested),
        "evidence_ids": ingested,
        "skipped": skipped,
        "truncated": max_records is not None and len(ingested) >= max_records,
    }



# Stage artifacts that can be independently validated at `evidence_verification`. Optional
# producers are loaded only when their recorded stage state and artifact
# provenance pass load_validated_stage_artifact().
_STAGE19_ARTIFACTS = {
    "analysis/authorization_matrix.json": "authorization_idor",
    "analysis/business_logic.json": "business_logic_checks",
    "analysis/nuclei_findings.json": "nuclei_assessment",
    "analysis/zap_assessment.json": "zap_assessment",
    "analysis/zap_findings.json": "zap_assessment",
    "analysis/sqlmap_assessment.json": "sqlmap_assessment",
    "analysis/sqlmap_findings.json": "sqlmap_assessment",
    "analysis/metasploit_validation.json": "metasploit_validation",
    "analysis/security_headers.json": "security_review",
    "analysis/tls_posture.json": "online_security_checks",
    "analysis/dns_infrastructure.json": "dns_intelligence_validation",
    "analysis/api_catalog.json": "api_js_intelligence",
    "analysis/javascript_intel.json": "api_js_intelligence",
    "analysis/agent_engine_findings.json": "ai_agent_investigation",
    "analysis/agent_investigation.json": "ai_agent_investigation",
    "analysis/source_intake.json": "source_intake_analysis",
    "analysis/source/sbom.cyclonedx.json": "source_intake_analysis",
    "analysis/source/dependency_graph.json": "source_intake_analysis",
    "analysis/source_runtime_correlation.json": "source_runtime_correlation",
    "analysis/source_runtime_correlations.json": "source_runtime_correlation",  # legacy artifact read compatibility
    "analysis/auth_sessions.json": "auth_session_lifecycle",
    "analysis/threat_model.json": "threat_model_planning",
    "analysis/agent_plan.json": "threat_model_planning",
    "discovery/subdomains.json": "domain_enumeration",
    "discovery/directories.json": "directory_discovery",
    "discovery/http_probes.json": "http_probing",
    "discovery/redirects.json": "redirect_analysis",
    "browser/crawl_routes.json": "browser_capture",
    "browser/proxy_history_summary.json": "browser_capture",
}


def ingest_stage19_artifacts(
    workspace: Any,
    store: UnifiedEvidenceStore,
    *,
    max_records: int | None = None,
) -> dict[str, Any]:
    """Load only provenance-validated producer artifacts and normalize them."""
    from security_analyzer.core.stage_registry import load_validated_stage_artifact

    validated: dict[str, dict[str, Any]] = {}
    unavailable: list[dict[str, str]] = []
    for artifact_path, producer_stage in _STAGE19_ARTIFACTS.items():
        try:
            payload = load_validated_stage_artifact(workspace, producer_stage, artifact_path)
        except Exception as exc:  # noqa: BLE001
            unavailable.append({"artifact": artifact_path, "reason": type(exc).__name__})
            continue
        if payload is not None:
            validated[artifact_path] = payload
    result = ingest_validated_artifacts(store, validated, max_records=max_records)
    result["artifacts_validated"] = len(validated)
    result["artifacts_unavailable"] = unavailable[:100]
    return result


def ingest_verified_replay(
    store: UnifiedEvidenceStore,
    *,
    evidence_record: Any,
    finding: Any,
    stage_id: str,
) -> str:
    """Attach an existing deterministic Stage-19 EvidenceRecord to the new contract."""
    payload = evidence_record.to_dict() if hasattr(evidence_record, "to_dict") else evidence_record
    if not isinstance(payload, dict):
        raise ValueError("verification evidence record must be an object")
    metadata = getattr(finding, "metadata", {}) or {}
    finding_id = str(getattr(finding, "finding_id", "") or "") or None
    producer_id = f"stage19:{finding_id or 'unknown'}:{payload.get('evidence_id', '')}"
    contract = _contract_metadata(
        store, producer_id=producer_id,
        task_id=str(payload["task_id"]) if payload.get("task_id") else None, stage_id=stage_id,
        invocation_id=str(payload.get("invocation_id") or payload.get("evidence_id") or producer_id),
        created_at=str(payload.get("created_at") or "") or None,
    )
    record = store.ingest(
        source="verification",
        evidence_type="verification_replay",
        producer_id=producer_id,
        payload=payload,
        stage_id=stage_id,
        finding_id=finding_id,
        task_id=contract["task_id"],
        endpoint_id=str(getattr(finding, "endpoint_id", "") or "") or None,
        target_url=str(metadata.get("target_url") or metadata.get("url") or "") or None,
        method=str(metadata.get("method") or "") or None,
        summary=str(payload.get("summary") or "Deterministic verification evidence"),
        metadata={"legacy_evidence_id": payload.get("evidence_id"), "verification_authority": "stage19",
                  "evidence_contract": contract},
    )
    if finding_id:
        for supporting in store.query(finding_id=finding_id, limit=500):
            if supporting.evidence_id != record.evidence_id:
                store.link(supporting.evidence_id, record.evidence_id, "supports")
    return record.evidence_id


def _response_digest(raw_b64: str | None) -> tuple[int | None, str | None, int]:
    if not raw_b64:
        return None, None, 0
    raw = base64.b64decode(raw_b64, validate=True)
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return None, hashlib.sha256(raw).hexdigest(), len(raw)
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ", 2) if lines else []
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    return status, hashlib.sha256(body).hexdigest(), len(body)


async def record_burp_replay(
    store: UnifiedEvidenceStore,
    backend: Any,
    scope_engine: Any,
    *,
    request_id: str,
    replay_response: dict[str, Any],
    replay_request: dict[str, Any] | None = None,
    stage_id: str,
    finding_id: str | None = None,
    agent_id: str | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Persist original Burp exchange, replay response, and their comparison.

    The caller must invoke this only after its normal replay approval and scope
    checks. This adapter performs an additional scope check on the captured URL.
    """
    if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
        raise ValueError("Invalid Burp request ID")
    original = await backend.get_request(request_id)
    url = str(original.get("url") or "")
    if not url:
        raise PermissionError("Original Burp exchange has no URL")
    scope_engine.enforce_url(url, check_dns=True)
    original_req = original.get("request_raw_b64")
    original_resp = original.get("response_raw_b64")
    if not isinstance(original_req, str):
        raise ValueError("Burp bridge did not return original request bytes")
    original_status, original_body_hash, original_body_bytes = _response_digest(original_resp)
    request_raw = base64.b64decode(original_req, validate=True)
    request_digest = hashlib.sha256(request_raw).hexdigest()
    replay_body = replay_response.get("body", b"")
    if not isinstance(replay_body, bytes):
        raise ValueError("Replay response body must be bytes")
    replay_body_hash = hashlib.sha256(replay_body).hexdigest()
    replay_request = replay_request or {
        "method": original.get("method") or "GET",
        "url": url,
        "headers": {},
        "body": b"",
    }
    replay_url = str(replay_request.get("url") or url)
    scope_engine.enforce_url(replay_url, check_dns=True)
    replay_method = str(replay_request.get("method") or original.get("method") or "GET").upper()
    replay_headers = replay_request.get("headers") or {}
    replay_request_body = replay_request.get("body", b"")
    if not isinstance(replay_headers, dict) or not isinstance(replay_request_body, bytes):
        raise ValueError("Replay request headers/body have invalid types")
    replay_request_material = {
        "method": replay_method, "url": replay_url,
        "headers": replay_headers,
        "body_sha256": hashlib.sha256(replay_request_body).hexdigest(),
        "body_bytes": len(replay_request_body),
    }
    replay_request_hash = hashlib.sha256(
        json.dumps(replay_request_material, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    original_record = store.ingest(
        source="burp", evidence_type="http_exchange",
        producer_id=f"burp-request:{request_id}",
        payload={
            "request_id": request_id, "url": url,
            "method": str(original.get("method") or ""),
            "request_sha256": request_digest,
            "response_body_sha256": original_body_hash,
            "status_code": original_status,
            "request_raw_b64": original_req,
            "response_raw_b64": original_resp,
        },
        stage_id=stage_id, finding_id=finding_id, agent_id=agent_id,
        task_id=task_id, target_url=url, method=str(original.get("method") or ""),
        summary="Original captured Burp HTTP exchange",
        metadata={"request_id": request_id, "capture_source": "burp_history",
                  "evidence_contract": _contract_metadata(store, producer_id=f"burp-request:{request_id}",
                      task_id=task_id, stage_id=stage_id, invocation_id=request_id)},
    )
    replay_record = store.ingest(
        source="burp", evidence_type="replay_exchange",
        producer_id=f"burp-replay:{request_id}:{replay_body_hash}",
        payload={
            "original_request_id": request_id,
            "url": replay_url, "method": replay_method,
            "request_sha256": replay_request_hash,
            "request": {
                "method": replay_method,
                "url": replay_url,
                "headers": replay_headers,
                "body_b64": base64.b64encode(replay_request_body).decode("ascii"),
                "body_sha256": hashlib.sha256(replay_request_body).hexdigest(),
                "body_bytes": len(replay_request_body),
            },
            "status_code": replay_response.get("status_code"),
            "response_body_sha256": replay_body_hash,
            "headers": replay_response.get("headers") or {},
            "body_b64": base64.b64encode(replay_body).decode("ascii"),
            "body_sha256": replay_body_hash,
            "body_bytes": len(replay_body),
            "body_truncated": bool(replay_response.get("body_truncated")),
        },
        stage_id=stage_id, finding_id=finding_id, agent_id=agent_id,
        task_id=task_id, replay_of=original_record.evidence_id,
        target_url=replay_url, method=replay_method,
        summary="Scope-approved replay response",
        metadata={"original_request_id": request_id, "replay_transport": "riftavyr_scope_proxy",
                  "evidence_contract": _contract_metadata(store, producer_id=f"burp-replay:{request_id}:{replay_body_hash}",
                      task_id=task_id, stage_id=stage_id, invocation_id=request_id)},
    )
    comparison = {
        "original_status": original_status,
        "replay_status": replay_response.get("status_code"),
        "status_changed": original_status != replay_response.get("status_code"),
        "original_response_sha256": original_body_hash,
        "replay_response_sha256": replay_body_hash,
        "body_hash_changed": original_body_hash != replay_body_hash,
        "original_response_bytes": original_body_bytes,
        "replay_response_bytes": len(replay_body),
        "replay_body_truncated": bool(replay_response.get("body_truncated")),
    }
    comparison_record = store.ingest(
        source="verification", evidence_type="replay_comparison",
        producer_id=f"replay-comparison:{request_id}:{replay_body_hash}",
        payload=comparison, stage_id=stage_id, finding_id=finding_id,
        agent_id=agent_id, task_id=task_id,
        parent_evidence_id=original_record.evidence_id,
        target_url=url, method=str(original.get("method") or ""),
        summary="Original-versus-replay response comparison",
        metadata={"comparison_is_observation_not_vulnerability_verdict": True,
                  "evidence_contract": _contract_metadata(store, producer_id=f"replay-comparison:{request_id}:{replay_body_hash}",
                      task_id=task_id, stage_id=stage_id, invocation_id=request_id)},
    )
    store.link(replay_record.evidence_id, comparison_record.evidence_id, "supports")
    return {
        "original_evidence_id": original_record.evidence_id,
        "replay_evidence_id": replay_record.evidence_id,
        "comparison_evidence_id": comparison_record.evidence_id,
        "comparison": comparison,
    }


def ingest_agent_proxy_digest(
    store: UnifiedEvidenceStore,
    *,
    request_id: str,
    finding_id: str,
    endpoint_id: str,
    digest_payload: dict[str, Any],
    stage_id: str = "ai_agent_investigation",
    agent_id: str | None = None,
) -> str:
    """Normalize the existing agent/Burp digest record without copying raw traffic."""
    record = store.ingest(
        source="burp", evidence_type="http_exchange_digest",
        producer_id=f"agent-burp-digest:{request_id}",
        payload=digest_payload, stage_id=stage_id,
        finding_id=finding_id, endpoint_id=endpoint_id,
        agent_id=agent_id, summary="Agent-linked Burp request/response digest",
        target_url=str(digest_payload.get("url") or ""),
        method=str(digest_payload.get("method") or ""),
        metadata={"request_id": request_id, "raw_exchange_retained_by_burp": True,
                  "evidence_contract": _contract_metadata(store, producer_id=f"agent-burp-digest:{request_id}",
                      task_id=None, stage_id=stage_id, invocation_id=request_id)},
    )
    return record.evidence_id

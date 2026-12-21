"""Deterministic finding-to-root-cause and attack-path correlation."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit, urlunsplit


def _safe_endpoint(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return raw
        host = parsed.hostname.lower()
        if ":" in host:
            host = f"[{host}]"
        port = parsed.port
        default = 443 if parsed.scheme == "https" else 80
        netloc = host if port in (None, default) else f"{host}:{port}"
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    except ValueError:
        return ""


def _root_key(finding: dict[str, Any]) -> str:
    from security_analyzer.root_cause import root_cause_id_for_finding
    return root_cause_id_for_finding(finding)


def root_cause_id_for_finding(finding: dict[str, Any]) -> str:
    """Canonical root-cause identity shared by verification and reconciliation."""
    return _root_key(finding)


def correlate_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    mappings: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        endpoint = _safe_endpoint(meta.get("target_url") or meta.get("url") or meta.get("mutated_url"))
        parameter = str(meta.get("parameter_location") or meta.get("parameter") or "")
        source = meta.get("source_location") if isinstance(meta.get("source_location"), dict) else {}
        attack_paths = meta.get("attack_path_ids") if isinstance(meta.get("attack_path_ids"), list) else []
        evidence_ids = finding.get("evidence_ids") if isinstance(finding.get("evidence_ids"), list) else []
        row = {
            "finding_id": str(finding.get("finding_id") or ""),
            "original_evidence_ids": [str(value) for value in evidence_ids if value],
            "stage_id": str(finding.get("stage_id") or ""),
            "tool": str(finding.get("tool") or finding.get("scanner_source") or ""),
            "invocation_id": str(finding.get("invocation_id") or ""),
            "category": str(finding.get("category") or "unknown"),
            "endpoint": endpoint,
            "parameter": parameter,
            "source_location": {
                "path": str(source.get("path") or meta.get("source_path") or ""),
                "line": source.get("start_line") or source.get("line") or meta.get("line_number"),
            },
            "attack_path_ids": [str(x) for x in attack_paths if x],
            "verification_status": str(finding.get("verification_status") or finding.get("status") or "").upper(),
            "exploitation_task_id": str(meta.get("exploitation_task_id") or ""),
        }
        mappings.append(row)
        groups[_root_key(finding)].append(row)

    root_causes = []
    for key, rows in sorted(groups.items()):
        unique_findings = sorted({r["finding_id"] for r in rows if r["finding_id"]})
        if not unique_findings:
            continue
        root_causes.append({
            "root_cause_id": key,
            "finding_ids": unique_findings,
            "finding_count": len(unique_findings),
            "original_evidence_ids": sorted({evidence_id for row in rows for evidence_id in row["original_evidence_ids"]}),
            "categories": sorted({r["category"] for r in rows}),
            "endpoints": sorted({r["endpoint"] for r in rows if r["endpoint"]}),
            "parameters": sorted({r["parameter"] for r in rows if r["parameter"]}),
            "source_locations": [
                r["source_location"] for r in rows
                if r["source_location"]["path"]
            ],
            "attack_path_ids": sorted({p for r in rows for p in r["attack_path_ids"]}),
        })
    by_target: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in mappings:
        by_target[(r["category"], r["endpoint"], r["parameter"])].append(r)
    contradictions = []
    for (category, endpoint, parameter), rows in sorted(by_target.items()):
        statuses = {r["verification_status"] for r in rows}
        if "CONFIRMED" in statuses and "FALSE_POSITIVE" in statuses:
            contradictions.append({
                "category": category, "endpoint": endpoint, "parameter": parameter,
                "confirmed_finding_ids": sorted(r["finding_id"] for r in rows if r["verification_status"] == "CONFIRMED"),
                "false_positive_finding_ids": sorted(r["finding_id"] for r in rows
                                                     if r["verification_status"] == "FALSE_POSITIVE"),
                "evidence_ids": sorted({e for r in rows for e in r["original_evidence_ids"]}),
            })
    return {
        "schema_version": "1.0",
        "contradictions": contradictions,
        "root_cause_groups": root_causes,
        "finding_mappings": mappings,
        "summary": {
            "findings_correlated": len(mappings),
            "root_cause_groups": len(root_causes),
            "multi_finding_root_causes": sum(1 for row in root_causes if row["finding_count"] > 1),
            "attack_path_links": sum(len(row["attack_path_ids"]) for row in mappings),
            "contradictions": len(contradictions),
        },
    }


def ai_decision_trail(workspace: Any, finding_id: str) -> list[dict[str, Any]]:
    """Return the privacy-minimized decision history for a report finding."""
    from security_analyzer.intelligence.llm_logger import AIDecisionLogger

    return AIDecisionLogger(workspace).decision_trail_for_finding(finding_id)

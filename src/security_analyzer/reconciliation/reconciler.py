from __future__ import annotations

from typing import Any

from security_analyzer.reconciliation.contracts import SEVERITY_POLICY, SEVERITY_RANK
from security_analyzer.reconciliation.correlator import correlate
from security_analyzer.reconciliation.deduplicator import drop_exact_duplicates, duplicate_groups
from security_analyzer.reconciliation.intake import collect_observations
from security_analyzer.reconciliation.validator import split_valid

_VERDICT_ORDER = ("FALSE_POSITIVE", "INCONCLUSIVE", "NEEDS_HUMAN_REVIEW", "LIKELY", "CONFIRMED")


def _merge_group(key: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    rows = sorted(rows, key=lambda r: (r["stage_id"], r["tool"], r["observation_id"]))
    first = rows[0]
    sev = max((r["severity"] for r in rows), key=lambda s: SEVERITY_RANK[s])
    evidence = sorted({e for r in rows for e in r["evidence_ids"]})
    has_evidence = bool(evidence)
    verdicts = [r["verdict"] for r in rows if r["verdict"] in _VERDICT_ORDER]
    verdict = max(verdicts, key=_VERDICT_ORDER.index) if verdicts else "LIKELY"
    status = "accepted"
    if not has_evidence:
        # Missing evidence: never silently upgrade to CONFIRMED.
        if verdict == "CONFIRMED":
            verdict = "LIKELY"
        status = "inconclusive" if verdict in ("INCONCLUSIVE", "NEEDS_HUMAN_REVIEW") else "accepted"
    return {
        "reconciliation_id": key,
        "finding_id": "rf_" + key[4:],
        "scan_id": first["scan_id"],
        "category": first["category"],
        "original_categories": sorted({r["original_category"] for r in rows if r["original_category"]}),
        "cwe": next((r["cwe"] for r in rows if r["cwe"]), ""),
        "title": first["title"],
        "endpoint": first["endpoint"], "method": first["method"], "parameter": first["parameter"],
        "identity_id": first["identity_id"], "asset": first["asset"],
        "source_file": first["source_file"], "source_line": first["source_line"],
        "severity": sev,
        "severity_resolution": {"policy": SEVERITY_POLICY,
                                "originals": sorted({f"{r['tool']}:{r['original_severity']}" for r in rows})},
        "confidence": round(max(r["confidence"] for r in rows), 4),
        "verdict": verdict, "status": status,
        "evidence_ids": evidence, "evidence_complete": has_evidence,
        "original_finding_ids": sorted({r["original_finding_id"] for r in rows if r["original_finding_id"]}),
        "observation_count": len(rows),
        "provenance": [{k: r[k] for k in ("observation_id", "original_finding_id", "stage_id", "producer_id", "tool",
                                           "invocation_id", "timestamp", "artifact_path", "artifact_sha256",
                                           "raw_sha256", "original_severity", "evidence_ids")} for r in rows],
    }


def reconcile_findings(scan_id: str, raws: list[dict[str, Any]], observations: list[dict[str, Any]],
                       quarantine: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    valid, rejected = split_valid(observations)
    unique, exact_dups = drop_exact_duplicates(valid)
    groups = correlate(unique)
    reconciled = [_merge_group(k, rows) for k, rows in sorted(groups.items())]
    merged_ids = {o["observation_id"] for rows in groups.values() if len(rows) > 1 for o in rows}
    status_by_obs = {}
    for f in reconciled:
        for p in f["provenance"]:
            status_by_obs[p["observation_id"]] = "merged" if p["observation_id"] in merged_ids else f["status"]
    queue = [f for f in reconciled if f["status"] == "accepted" and f["verdict"] != "FALSE_POSITIVE"]
    return {
        "scan_id": scan_id, "raws": raws, "observations": observations, "valid": unique,
        "rejected": rejected, "quarantine": quarantine or [], "exact_duplicates": exact_dups,
        "duplicate_groups": duplicate_groups(groups), "reconciled": reconciled, "queue": queue,
        "observation_status": status_by_obs,
        "counts": {
            "observations_total": len(observations), "accepted": len(unique), "rejected": len(rejected),
            "exact_duplicates": len(exact_dups), "merged_observations": len(merged_ids),
            "reconciled_findings": len(reconciled), "queued_for_exploitation": len(queue),
            "inconclusive": sum(1 for f in reconciled if f["status"] == "inconclusive"),
            "quarantined_artifacts": len(quarantine or []),
        },
    }


def reconcile_workspace(workspace: Any, scan_id: str | None = None,
                        extra_raw: list[dict[str, Any]] | None = None, publish: bool = True) -> dict[str, Any]:
    scan_id = scan_id or str(getattr(workspace, "scan_id", "") or "unknown")
    raws, obs, quarantine = collect_observations(workspace, scan_id, extra_raw)
    result = reconcile_findings(scan_id, raws, obs, quarantine)
    if publish:
        from security_analyzer.reconciliation.publisher import publish_reconciliation
        result["manifest"] = publish_reconciliation(workspace, result)
    return result

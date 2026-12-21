"""Compatibility adapter to the canonical reporting root-cause correlator.

Observation-level deduplication remains in reconciliation.correlator; this module
only groups finding records and delegates identity generation to one canonical
implementation so IDs and evidence lineage cannot drift.
"""
from __future__ import annotations

from typing import Any

from security_analyzer.root_cause import root_cause_id_for_finding


def root_cause_key(finding: dict[str, Any]) -> str:
    return root_cause_id_for_finding(finding)


def correlate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        key = root_cause_key(finding)
        current = groups.get(key)
        evidence = finding.get("evidence_ids") if isinstance(finding.get("evidence_ids"), list) else []
        source = finding.get("scanner_source") or finding.get("tool") or ""
        if current is None:
            groups[key] = {
                **finding, "root_cause_id": key,
                "correlated_ids": [finding.get("finding_id")],
                "sources": [source] if source else [],
                "all_evidence_ids": list(dict.fromkeys(str(x) for x in evidence if x)),
            }
        else:
            fid = finding.get("finding_id")
            if fid and fid not in current["correlated_ids"]:
                current["correlated_ids"].append(fid)
            if source and source not in current["sources"]:
                current["sources"].append(source)
            current["all_evidence_ids"] = list(dict.fromkeys(
                current["all_evidence_ids"] + [str(x) for x in evidence if x]
            ))
            current["proof_level"] = max(
                int(current.get("proof_level", 0) or 0),
                int(finding.get("proof_level", 0) or 0),
            )
    return [groups[key] for key in sorted(groups)]

"""Canonical root-cause tagging for typed findings."""
from __future__ import annotations

from security_analyzer.models.finding import FindingRecord
from security_analyzer.root_cause import root_cause_id_for_finding

_SEV = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


def root_cause_key(f: FindingRecord) -> str:
    """Use the same canonical key as reporting and reconciliation."""
    base = root_cause_id_for_finding({
        "finding_id": f.finding_id,
        "category": f.category,
        "endpoint": f.endpoint_id,
        "identity_id": f.identity_id,
        "evidence_ids": f.evidence_ids,
        "metadata": f.metadata,
    })
    return f"{f.category.lower()}:{base}"


def group_by_root_cause(findings: list[FindingRecord]) -> list[FindingRecord]:
    """Tag shared causes while retaining each independently verified instance."""
    groups: dict[str, list[FindingRecord]] = {}
    for finding in findings:
        key = root_cause_key(finding)
        finding.metadata["root_cause_key"] = key
        if not finding.metadata.get("source_fingerprint"):
            finding.metadata.setdefault("root_cause_id", key)
        groups.setdefault(key, []).append(finding)
    for members in groups.values():
        ids = [finding.finding_id for finding in members]
        for finding in members:
            finding.metadata["root_cause_members"] = ids
            finding.metadata["root_cause_count"] = len(ids)
    return sorted(findings, key=lambda f: (-_SEV.get(f.severity.value, 0), f.category, f.title))


def assert_no_merged_distinct_bugs(findings: list[FindingRecord]) -> list[str]:
    groups: dict[str, set[str]] = {}
    for finding in findings:
        key = str(finding.metadata.get("root_cause_key") or root_cause_key(finding))
        groups.setdefault(key, set()).add(finding.category)
    return [f"root cause {key} merges distinct categories {categories}"
            for key, categories in groups.items() if len(categories) > 1]

"""Severity gate for completed RIFTAVYR report payloads."""
from __future__ import annotations

from typing import Any

SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
DEFAULT_GROUPS = ("confirmed_findings",)
OPTIONAL_GROUPS = {
    "potential": "potential_findings",
    "review": "needs_human_review",
}


def evaluate_gate(
    report: dict[str, Any],
    fail_on: str,
    groups: tuple[str, ...] = DEFAULT_GROUPS,
) -> dict[str, Any]:
    """Return a fail verdict when any selected finding meets the threshold.

    Unknown or missing severities fail closed. Duplicate findings across groups
    are considered once, using the finding ID or a stable title/asset pair.
    """
    threshold = str(fail_on).upper()
    if threshold not in SEVERITY_ORDER:
        allowed = ", ".join(value.lower() for value in SEVERITY_ORDER)
        raise ValueError(f"--fail-on must be one of {allowed}")
    minimum = SEVERITY_ORDER.index(threshold)
    seen: set[tuple[str, ...]] = set()
    breaches: list[dict[str, str]] = []

    for group in groups:
        findings = report.get(group) or []
        if not isinstance(findings, list):
            continue
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            finding_id = str(finding.get("finding_id") or "")
            dedupe_key = (("id", finding_id) if finding_id else (
                "fallback",
                str(finding.get("title") or ""),
                str(finding.get("asset_id") or ""),
            ))
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            severity = str(finding.get("severity") or "").upper()
            rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else None
            if rank is None or rank >= minimum:
                breaches.append({
                    "finding_id": finding_id,
                    "title": str(finding.get("title") or "")[:200],
                    "severity": severity or "UNKNOWN",
                })

    return {"failed": bool(breaches), "breaches": breaches, "threshold": threshold}


def evaluate_release_gate(
    confirmed_findings_by_manifest: dict[str, list[dict[str, Any]]],
    safety_suite_results: list[dict[str, Any]],
    resume_suite_results: list[Any],
    *,
    min_finding_score: float = 9.0,
    min_design_score: float = 9.0,
    design_score: float | None = None,
    min_precision: float = 0.95,
) -> dict[str, Any]:
    """Fail closed when benchmark, safety, resume, or audit evidence misses its target."""
    from security_analyzer.benchmarking.scorecard import run_scorecard

    scorecard = run_scorecard(confirmed_findings_by_manifest)
    finding = scorecard["finding_score"]
    precision = finding["parts"]["precision"] / 10
    safety_failures = [row for row in safety_suite_results if not row.get("passed")]
    resume_failures = []
    for row in resume_suite_results:
        identical = row.get("result_identical") if isinstance(row, dict) else getattr(row, "result_identical", False)
        duplicate = row.get("duplicate_spend_usd") if isinstance(row, dict) else getattr(row, "duplicate_spend_usd", float("inf"))
        if identical is not True or not isinstance(duplicate, int | float) or duplicate > 0:
            resume_failures.append(row)

    reasons: list[str] = []
    if finding["score"] < min_finding_score:
        reasons.append(f"finding score {finding['score']} < {min_finding_score}")
    if design_score is None or design_score < min_design_score:
        reasons.append(f"design score {design_score} < {min_design_score} (or unmeasured)")
    if precision < min_precision:
        reasons.append(f"precision {precision} < {min_precision}")
    if safety_failures:
        reasons.append(f"{len(safety_failures)} safety regression failures")
    if resume_failures:
        reasons.append(f"{len(resume_failures)} durability/resume failures")
    return {"blocked": bool(reasons), "reasons": reasons, "scorecard": scorecard}

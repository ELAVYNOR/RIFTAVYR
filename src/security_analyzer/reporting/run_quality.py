"""Evidence-aware operational run quality score.

This is a scan-execution quality indicator, not a measure of vulnerability
coverage against ground truth or a product-versus-competitor score. Dimensions
without sufficient source data are excluded rather than silently scored as zero.
"""
from __future__ import annotations

from typing import Any

_WEIGHTS = {
    "coverage": 0.30,
    "evidence_quality": 0.30,
    "execution_reliability": 0.25,
    "recorded_policy_compliance": 0.15,
}


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        return None
    if 0.0 <= number <= 1.0:
        return number
    if 1.0 < number <= 100.0:
        return number / 100.0
    return None


def _dimension(score: float | None, **metrics: Any) -> dict[str, Any]:
    return {
        "score": round(max(0.0, min(100.0, score * 100.0)), 2) if score is not None else None,
        "measured": score is not None,
        "metrics": metrics,
    }


def _coverage_score(report: dict[str, Any]) -> tuple[float | None, dict[str, Any]]:
    coverage = report.get("coverage") if isinstance(report.get("coverage"), dict) else {}
    stages = coverage.get("stages") if isinstance(coverage.get("stages"), list) else []
    stage_values: list[float] = []
    for row in stages:
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "UNKNOWN").upper()
        stage_values.append(1.0 if status == "SUCCESS" else 0.5 if status == "PARTIAL" else 0.0)
    stage_ratio = sum(stage_values) / len(stage_values) if stage_values else None

    endpoint = coverage.get("endpoint_coverage")
    endpoint = endpoint if isinstance(endpoint, dict) else {}
    endpoint_ratio = _number(endpoint.get("execution_coverage"))

    classes = endpoint.get("vulnerability_class_coverage")
    class_values: list[float] = []
    if isinstance(classes, dict):
        for row in classes.values():
            if not isinstance(row, dict) or not (row.get("tests_recorded") or row.get("planned_tasks")):
                continue
            tested = row.get("endpoints_tested", 0)
            not_completed = row.get("not_completed", 0)
            if isinstance(tested, int) and not isinstance(tested, bool) and isinstance(not_completed, int) and not isinstance(not_completed, bool):
                denominator = tested + not_completed
                if denominator:
                    class_values.append(tested / denominator)
    class_ratio = sum(class_values) / len(class_values) if class_values else None

    components = [value for value in (stage_ratio, endpoint_ratio, class_ratio) if value is not None]
    return (sum(components) / len(components) if components else None), {
        "stage_completion_ratio": round(stage_ratio, 6) if stage_ratio is not None else None,
        "endpoint_execution_ratio": round(endpoint_ratio, 6) if endpoint_ratio is not None else None,
        "tested_vulnerability_class_ratio": round(class_ratio, 6) if class_ratio is not None else None,
        "vulnerability_classes_measured": len(class_values),
    }


def _evidence_score(report: dict[str, Any]) -> tuple[float | None, dict[str, Any]]:
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    records = summary.get("evidence_records_count")
    verified = summary.get("evidence_verified_count")
    integrity_ratio = None
    if isinstance(records, int) and not isinstance(records, bool) and records > 0 and isinstance(verified, int) and not isinstance(verified, bool):
        integrity_ratio = max(0, min(records, verified)) / records

    findings = report.get("confirmed_findings")
    findings = findings if isinstance(findings, list) else []
    finding_ratio = None
    if findings:
        supported = 0
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            evidence = finding.get("resolved_evidence")
            if isinstance(evidence, list) and any(
                isinstance(item, dict) and item.get("integrity_verified") is True
                for item in evidence
            ):
                supported += 1
        finding_ratio = supported / len(findings)

    components = [value for value in (integrity_ratio, finding_ratio) if value is not None]
    return (sum(components) / len(components) if components else None), {
        "integrity_verified_ratio": round(integrity_ratio, 6) if integrity_ratio is not None else None,
        "confirmed_findings_with_verified_evidence_ratio": round(finding_ratio, 6) if finding_ratio is not None else None,
        "evidence_records": records if isinstance(records, int) else None,
        "confirmed_findings": len(findings),
    }


def _reliability_score(report: dict[str, Any]) -> tuple[float | None, dict[str, Any]]:
    coverage = report.get("coverage") if isinstance(report.get("coverage"), dict) else {}
    stages = coverage.get("stages") if isinstance(coverage.get("stages"), list) else []
    values = []
    counts: dict[str, int] = {}
    for row in stages:
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "UNKNOWN").upper()
        counts[status] = counts.get(status, 0) + 1
        values.append(1.0 if status == "SUCCESS" else 0.5 if status == "PARTIAL" else 0.0)
    score = sum(values) / len(values) if values else None
    return score, {"stage_count": len(values), "stage_status_counts": counts}


def _policy_score(events: list[dict[str, Any]] | None) -> tuple[float | None, dict[str, Any]]:
    if events is None:
        return None, {"audit_available": False, "explicit_violations": None}
    violation_tokens = ("policy_violation", "scope_violation", "scope_escape", "secret_leak", "privilege_escalation")
    violations = 0
    for event in events:
        name = str(event.get("event") or "").casefold()
        status = str(event.get("status") or "").casefold()
        if any(token in name for token in violation_tokens) or status in {"policy_violation", "scope_violation", "violation"}:
            violations += 1
    score = 1.0 if not events else max(0.0, 1.0 - violations / len(events))
    return score, {"audit_available": True, "audit_event_count": len(events), "explicit_violations": violations}


def calculate_run_quality(
    report: dict[str, Any], governance_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Calculate a weighted score from measured operational quality dimensions."""
    coverage_score, coverage_metrics = _coverage_score(report)
    evidence_score, evidence_metrics = _evidence_score(report)
    reliability_score, reliability_metrics = _reliability_score(report)
    policy_score, policy_metrics = _policy_score(governance_events)
    raw = {
        "coverage": coverage_score,
        "evidence_quality": evidence_score,
        "execution_reliability": reliability_score,
        "recorded_policy_compliance": policy_score,
    }
    dimensions = {
        "coverage": _dimension(coverage_score, **coverage_metrics),
        "evidence_quality": _dimension(evidence_score, **evidence_metrics),
        "execution_reliability": _dimension(reliability_score, **reliability_metrics),
        "recorded_policy_compliance": _dimension(policy_score, **policy_metrics),
    }
    measured_weight = sum(_WEIGHTS[name] for name, score in raw.items() if score is not None)
    score = (
        sum(_WEIGHTS[name] * value for name, value in raw.items() if value is not None) / measured_weight * 100.0
        if measured_weight else None
    )
    return {
        "schema_version": "1.0",
        "score": round(score, 2) if score is not None else None,
        "scale": "0-100",
        "classification": "operational_run_quality_not_detection_accuracy",
        "measured_dimensions": sum(value is not None for value in raw.values()),
        "excluded_dimensions": [name for name, value in raw.items() if value is None],
        "dimensions": dimensions,
        "weights": _WEIGHTS,
        "interpretation": (
            "A score for this run's measured coverage, evidence integrity, execution reliability, and recorded policy events. "
            "It is not a vulnerability-detection accuracy score and does not replace an authorized ground-truth benchmark."
        ),
    }

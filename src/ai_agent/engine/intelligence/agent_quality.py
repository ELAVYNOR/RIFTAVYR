"""Deterministic quality metrics for `authorization_idor` specialist investigations.

This evaluator measures task completion and evidence traceability. It does not
infer vulnerability truth from agent output; `evidence_verification` remains the only
verification authority.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable, Mapping

_TERMINAL = frozenset({
    "COMPLETED", "DONE", "SUCCEEDED", "PARTIAL",
    "FAILED", "BLOCKED", "SKIPPED", "CANCELLED",
})
_COMPLETED = frozenset({"COMPLETED", "DONE", "SUCCEEDED"})
_FAILED = frozenset({"FAILED", "BLOCKED", "CANCELLED"})


def _rows(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, Mapping):
        value = list(value.values())
    if not isinstance(value, (list, tuple)):
        return []
    return [dict(row) for row in value if isinstance(row, Mapping)]


def _refs(row: Mapping[str, Any]) -> set[str]:
    values: list[Any] = []
    for key in ("evidence_ids", "evidence_refs", "evidence_id"):
        value = row.get(key)
        if isinstance(value, str):
            values.append(value)
        elif isinstance(value, (list, tuple, set)):
            values.extend(value)
    return {item.strip() for item in values if isinstance(item, str) and item.strip()}


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _score(metrics: Mapping[str, float | None]) -> float | None:
    # Missing dimensions are excluded and the remaining weights are renormalized.
    weights = {
        "completion_rate": 0.40,
        "evidence_traceability_rate": 0.35,
        "report_traceability_rate": 0.25,
    }
    available = [(weights[key], value) for key, value in metrics.items()
                 if key in weights and value is not None]
    if not available:
        return None
    total_weight = sum(weight for weight, _ in available)
    return round(100.0 * sum(weight * float(value) for weight, value in available) / total_weight, 2)


def _evaluate_group(
    agent_id: str,
    tasks: list[dict[str, Any]],
    reports: list[dict[str, Any]],
) -> dict[str, Any]:
    terminal = [row for row in tasks if str(row.get("status", "")).upper() in _TERMINAL]
    completed = [row for row in tasks if str(row.get("status", "")).upper() in _COMPLETED]
    failed = [row for row in tasks if str(row.get("status", "")).upper() in _FAILED]
    evidence_backed = [row for row in completed if _refs(row)]
    traceable_reports = [
        row for row in reports
        if _refs(row) or any(
            isinstance(ref, str) and ref.strip()
            for ref in (row["http_exchange_ids"] if isinstance(row.get("http_exchange_ids"), list) else [])
        )
    ]
    metrics = {
        "completion_rate": _rate(len(completed), len(terminal)),
        "evidence_traceability_rate": _rate(len(evidence_backed), len(completed)),
        "report_traceability_rate": _rate(len(traceable_reports), len(reports)),
    }
    return {
        "agent_id": agent_id,
        "task_count": len(tasks),
        "terminal_task_count": len(terminal),
        "completed_task_count": len(completed),
        "failed_task_count": len(failed),
        "report_count": len(reports),
        "evidence_backed_completed_tasks": len(evidence_backed),
        "traceable_report_count": len(traceable_reports),
        **metrics,
        "quality_score": _score(metrics),
    }


def evaluate_agent_quality(
    *,
    tasks: Iterable[Any] = (),
    reports: Iterable[Any] = (),
    coverage: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate specialist execution from persisted task/report metadata.

    The score measures execution discipline and evidence traceability only.
    It is not a detection-accuracy score and must not be used to confirm a
    vulnerability or to change a finding's verification state.
    """
    task_rows = _rows(list(tasks))
    report_rows = _rows(list(reports))
    by_agent_tasks: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_agent_reports: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for row in task_rows:
        agent_id = row.get("assigned_agent_id") or row.get("agent_id")
        if isinstance(agent_id, str) and agent_id.strip():
            by_agent_tasks[agent_id.strip()].append(row)
    for row in report_rows:
        agent_id = row.get("agent_id")
        if isinstance(agent_id, str) and agent_id.strip():
            by_agent_reports[agent_id.strip()].append(row)

    agent_ids = sorted(set(by_agent_tasks) | set(by_agent_reports))
    agents = [
        _evaluate_group(agent_id, by_agent_tasks.get(agent_id, []), by_agent_reports.get(agent_id, []))
        for agent_id in agent_ids
    ]

    all_metrics = _evaluate_group("__all__", task_rows, report_rows)
    coverage_tests = (coverage or {}).get("tests", {}) if isinstance(coverage, Mapping) else {}
    if isinstance(coverage_tests, Mapping):
        verified_count = sum(
            1 for row in coverage_tests.values()
            if isinstance(row, Mapping)
            and row.get("verification_status") == "VERIFIED"
            and row.get("source") == "stage19_verification"
            and row.get("stage_id") == "evidence_verification"
            and row.get("status") == "COMPLETED"
        )
    else:
        verified_count = 0

    return {
        "schema_version": "1.0",
        "evaluator": "riftavyr.deterministic_agent_quality",
        "basis": [
            "terminal task completion",
            "evidence references attached to completed tasks",
            "traceable evidence references or HTTP exchange IDs on agent reports",
        ],
        "limitations": [
            "This is not a vulnerability detection accuracy or recall score.",
            "Agent-authored claims remain unverified until `evidence_verification`.",
            "A lack of findings is not treated as poor quality.",
        ],
        "overall": {
            key: value for key, value in all_metrics.items() if key != "agent_id"
        },
        "evidence_verification_verified_test_count": verified_count,
        "agent_count": len(agents),
        "agents": agents,
    }

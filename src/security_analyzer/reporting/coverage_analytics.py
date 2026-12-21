"""Coverage analytics that keep pipeline, endpoint, test-class and identity ratios separate."""
from __future__ import annotations

from typing import Any


class CoverageAnalytics:
    @staticmethod
    def _executed_work(stages: list[Any], report: dict[str, Any]) -> dict[str, Any]:
        rows = [r for r in stages if isinstance(r, dict)]

        def ids(*st: str) -> list[str]:
            return sorted(str(r.get("stage_id") or r.get("id") or "") for r in rows
                          if str(r.get("status", "")).upper() in st)
        activity = report.get("agent_activity") if isinstance(report.get("agent_activity"), dict) else {}
        classes = (report.get("endpoint_coverage") or {}).get("vulnerability_class_coverage") or {}
        return {
            "stages_not_run": ids("SKIPPED", "PENDING"),
            "stages_failed": ids("FAILED"),
            "stages_partial": ids("PARTIAL"),
            "tools_unavailable": list(activity.get("tools_unavailable") or []),
            "agents_failed": sorted(a for a, ev in (activity.get("by_agent") or {}).items()
                                    if any(k in ev for k in ("task_failed", "agent_error"))),
            "incomplete_vulnerability_categories": sorted(
                k for k, v in classes.items() if isinstance(v, dict) and not v.get("completed")),
            "unsupported_technologies": list(report.get("unsupported_technologies") or []),
            "source_parse_failures": list(report.get("source_parse_failures") or []),
            "coverage_basis": "executed_work",
        }

    def summarize(self, report: dict[str, Any]) -> dict[str, Any]:
        coverage = report.get("coverage") if isinstance(report.get("coverage"), dict) else {}
        stages = coverage.get("stages") or []
        counts = {
            "SUCCESS": 0, "PARTIAL": 0, "FAILED": 0, "SKIPPED": 0,
            "PENDING": 0, "RUNNING": 0, "UNKNOWN": 0,
        }
        for row in stages:
            status = str(row.get("status", "UNKNOWN")).upper() if isinstance(row, dict) else "UNKNOWN"
            counts[status if status in counts else "UNKNOWN"] += 1
        total = sum(counts.values())
        endpoint = coverage.get("endpoint_coverage")
        if not isinstance(endpoint, dict):
            endpoint = {}
        return {
            "stage_total": total,
            "stage_status_counts": counts,
            "successful_stage_ratio": round(counts["SUCCESS"] / total, 6) if total else 0.0,
            "coverage_metrics": {
                key: coverage.get(key, 0)
                for key in (
                    "total_assets", "total_endpoints", "unique_urls",
                    "unprobed_endpoints", "reachable_endpoints",
                    "authenticated_endpoints", "identities_evaluated",
                    "authenticated_identities", "request_failures_count",
                )
            },
            # These ratios are deliberately independent; none is a proxy for
            # vulnerability detection probability or overall security.
            "endpoint_coverage": {
                key: endpoint.get(key, 0)
                for key in (
                    "discovered_endpoints", "eligible_endpoints",
                    "endpoints_with_test_plan", "endpoints_with_completed_tests",
                    "endpoints_never_tested", "endpoint_discovery_coverage",
                    "test_plan_coverage", "execution_coverage",
                )
            },
            "vulnerability_class_coverage": endpoint.get("vulnerability_class_coverage", {}),
            "identity_coverage": endpoint.get("identity_coverage", {}),
            "agent_task_coverage": endpoint.get("agent_task_coverage", {}),
            "evidence_verification_coverage": endpoint.get("evidence_verification_coverage", {}),
            "executed_work": self._executed_work(stages, report),
            "incomplete_coverage": list(report.get("incomplete_coverage") or []),
            "coverage_ledger": list(report.get("coverage_ledger") or []),
            "coverage_gaps": list((report.get("endpoint_coverage") or {}).get("gaps") or []),
            "run_quality": report.get("run_quality", {}),
        }

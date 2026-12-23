"""Coverage gap analysis backed by RIFTAVYR's canonical endpoint coverage registry."""
from __future__ import annotations

from typing import Any

from security_analyzer.intelligence.coverage_registry import get_endpoint_coverage_registry


class CoverageEngine:
    """Summarize attempted, skipped, blocked, failed, verified and missing work."""

    def __init__(self, workspace) -> None:
        self.workspace = workspace
        self.registry = get_endpoint_coverage_registry(workspace)

    def analyze(self, *, max_endpoints: int | None = None) -> dict[str, Any]:
        """Return full coverage; ``max_endpoints`` is accepted but ignored for compatibility."""
        self.registry.flush()
        snapshot = self.registry.snapshot()
        summary = snapshot.get("summary", {})
        statuses = summary.get("test_status_counts", {})
        classes = summary.get("vulnerability_class_coverage", {})
        gaps = snapshot.get("gaps", [])
        try:
            raw_registry = self.workspace.read_json("coverage/endpoint_coverage.json")
        except Exception:  # noqa: BLE001
            raw_registry = {}
        raw_tests = raw_registry.get("tests", {}) if isinstance(raw_registry, dict) else {}
        test_rows = [dict(row) for row in raw_tests.values() if isinstance(row, dict)] if isinstance(raw_tests, dict) else []
        attempted = sum(int(statuses.get(k, 0)) for k in ("RUNNING", "COMPLETED", "FAILED", "SKIPPED", "BLOCKED", "CANCELLED"))
        result = {
            "schema_version": "1.0", "scan_id": self.workspace.scan_id,
            "generated_at": snapshot.get("generated_at"),
            "status": "coverage_observation_only",
            "counts": {
                "attempted": attempted,
                "planned": int(statuses.get("PLANNED", 0)),
                "running": int(statuses.get("RUNNING", 0)),
                "completed": int(statuses.get("COMPLETED", 0)),
                "failed": int(statuses.get("FAILED", 0)),
                "skipped": int(statuses.get("SKIPPED", 0)),
                "blocked": int(statuses.get("BLOCKED", 0)),
                "cancelled": int(statuses.get("CANCELLED", 0)),
                "not_applicable": int(statuses.get("NOT_APPLICABLE", 0)),
                "verified": int(summary.get("evidence_verification_coverage", {}).get("verified", 0)),
                "unresolved_hypotheses": int(summary.get("evidence_verification_coverage", {}).get("hypotheses_unresolved", 0)),
                "eligible_endpoints": int(summary.get("eligible_endpoints", 0)),
                "endpoints_never_tested": int(summary.get("endpoints_never_tested", 0)),
            },
            "coverage_by_class": classes,
            "identity_coverage": summary.get("identity_coverage", {}),
            "tests": test_rows,
            "hypotheses": snapshot.get("hypotheses", []),
            "gaps": gaps,
            "matrix": snapshot.get("matrix", []),
            "disclaimer": "Coverage describes recorded activity. Agent-reported activity is not independent verification.",
        }
        return result

    def persist(self, *, max_endpoints: int | None = None) -> dict[str, Any]:
        result = self.analyze()
        self.workspace.write_json_atomic("analysis/investigation_coverage.json", result)
        return result

"""Runs every audit and writes workspace/final_audit/*.json + final_acceptance_report.html."""
from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from security_analyzer.final_audit import audits
from security_analyzer.final_audit.html_report import render_html


def _timed(fn):
    start = time.perf_counter()
    result = fn()
    result["elapsed_sec"] = round(time.perf_counter() - start, 3)
    return result


def run_final_audit(scan_id: str, *, project_root: Path | None = None, output_root: str = "output",
                    test_results: dict[str, int] | None = None) -> dict[str, Any]:
    from security_analyzer.core.workspace import WorkspaceManager
    ws = WorkspaceManager(project_root=project_root, output_root_name=output_root)
    ws.init_scan("https://audit.invalid", scan_id=scan_id)
    sections = {
        "stage_integration": _timed(audits.stage_integration_audit),
        "tool_execution": _timed(audits.tool_execution_audit),
        "security": _timed(audits.security_audit),
        "agents": _timed(audits.agent_evaluation),
        "artifact_integrity": _timed(audits.artifact_integrity_audit),
        "reporting": _timed(audits.reporting_audit),
    }
    counts = {"PASS": 0, "FAIL": 0, "NOT_TESTED": 0}
    mandatory_nt: list[str] = []
    conditional_nt: list[str] = []
    for name, data in sections.items():
        for key, value in data["summary"].items():
            if key in counts:
                counts[key] += value
        for check in data.get("checks", []):
            if check.get("status") == "NOT_TESTED":
                kind = audits.classify_requirement(check)
                check["requires"] = kind
                check["mandatory"] = kind == "local"
                (mandatory_nt if kind == "local" else conditional_nt).append(f"{name}:{check['id']}({kind})")
    durability: dict[str, Any] = {}
    try:
        durability = ws.read_json("runtime/durability_health.json")
    except Exception:  # noqa: BLE001
        durability = {}
    tests = test_results or {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "reported": False}
    tests.setdefault("reported", True)
    reasons: list[str] = []
    blocked = False
    if counts["FAIL"]:
        blocked = True
        reasons.append(f"{counts['FAIL']} audit checks failed")
    if not tests["reported"]:
        blocked = True
        reasons.append("no test-suite results supplied")
    if tests.get("errors"):
        blocked = True
        reasons.append(f"{tests['errors']} test collection/runtime errors")
    if tests.get("failed"):
        blocked = True
        reasons.append(f"{tests['failed']} tests failed")
    if mandatory_nt:
        blocked = True
        reasons.append("mandatory checks NOT_TESTED: " + ", ".join(mandatory_nt[:20]))
    if durability.get("status") == "degraded":
        blocked = True
        reasons.append("durability degraded: " + ", ".join(durability.get("failed_writes", [])))
    if blocked:
        state = "not_ready"
    elif conditional_nt:
        state = "conditionally_ready"
        reasons.append("conditional checks NOT_TESTED: " + ", ".join(conditional_nt[:20]))
    else:
        state = "production_ready"
    ready = state == "production_ready"
    report = {"scan_id": scan_id, "generated_at": datetime.now(UTC).isoformat(), "sections": sections,
              "tests": tests,
              "verdict": {"state": state, "production_ready": ready, "counts": counts,
                          "mandatory_not_tested": mandatory_nt, "conditional_not_tested": conditional_nt,
                          "reason": "; ".join(reasons) or "all mandatory checks passed"}}
    base = "final_audit"
    ws.write_json_atomic(f"{base}/stage_integration_audit.json", sections["stage_integration"])
    ws.write_json_atomic(f"{base}/tool_execution_audit.json", sections["tool_execution"])
    ws.write_json_atomic(f"{base}/security_audit.json", sections["security"])
    ws.write_json_atomic(f"{base}/agent_evaluation.json", sections["agents"])
    ws.write_json_atomic(f"{base}/artifact_integrity_audit.json", sections["artifact_integrity"])
    ws.write_json_atomic(f"{base}/regression_results.json", {"tests": tests})
    ws.write_json_atomic(f"{base}/performance_results.json", {
        "audit_elapsed_sec": {k: v["elapsed_sec"] for k, v in sections.items()},
        "not_measured": ["memory", "cpu", "ai_tokens", "concurrent specialists under load"]})
    ws.write_json_atomic(f"{base}/end_to_end_results.json", {
        "status": "NOT_TESTED", "reason": "requires an explicitly authorized live target; run `riftavyr scan`"})
    ws.write_json_atomic(f"{base}/implementation_matrix.json", {
        "steps": {f"step{i}": {"integration": "see stage_integration_audit.json"} for i in range(1, 7)},
        "verdict": report["verdict"]})
    ws.write_text_atomic(f"{base}/final_acceptance_report.html", render_html(report))
    return report

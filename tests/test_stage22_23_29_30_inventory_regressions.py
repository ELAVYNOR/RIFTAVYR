from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest


def test_stage22_source_runtime_correlates_more_than_old_caps_and_long_routes():
    from security_analyzer.correlation.source_runtime import correlate_routes, correlate_source_runtime

    findings = [{"fingerprint": f"f-{index}", "path": "src/app.py", "line": 1} for index in range(10_001)]
    observations = [{"observation_id": "runtime-1", "source_path": "src/app.py", "route": "/"}]
    source_result = correlate_source_runtime(findings, observations)
    assert source_result["count"] == 10_001

    long_path = "/" + ("g" * 700)
    route_result = correlate_routes(
        [{"route": long_path, "method": "GET", "path": "src/app.py", "line": 1}],
        [],
        [{"canonical_url": f"https://example.test{long_path}", "method": "GET"}],
    )
    assert len(route_result["correlations"]) == 1
    assert route_result["correlations"][0]["runtime_url"].endswith(long_path)


def test_stage23_missing_hash_inventory_persists_skipped_artifact(tmp_path):
    from security_analyzer.core.stages.credential_audit import run_credential_security_audit

    class Workspace:
        scan_id = "scan-no-hashes"
        project_root = tmp_path

        def __init__(self):
            self.payloads = {}

        def write_json_atomic(self, path, payload):
            self.payloads[path] = payload

    workspace = Workspace()
    ctx = SimpleNamespace(config={}, workspace=workspace, target="https://example.test")
    result = run_credential_security_audit(ctx, SimpleNamespace(stage_id="credential_security_audit"))
    assert result.status.value == "SKIPPED"
    assert "analysis/credential_security_audit.json" in result.artifacts
    payload = workspace.payloads["analysis/credential_security_audit.json"]
    assert payload["reason_code"] == "HASH_INVENTORY_ABSENT"
    assert payload["summary"]["hashes_submitted"] == 0


def test_stage23_hash_inventory_validator_has_no_10mb_ceiling(tmp_path):
    from security_analyzer.runtime.tool_schemas import _approved_input_file

    path = tmp_path / "hashes.txt"
    with path.open("wb") as stream:
        stream.truncate(10 * 1024 * 1024 + 1)
    assert _approved_input_file(str(path), "approved hash inventory", max_bytes=None) == path.resolve()


def test_stage29_sanitizer_and_correlator_preserve_large_inventories():
    from security_analyzer.reporting.finding_correlator import correlate_findings
    from security_analyzer.reporting.report_builder import ReportBuilder

    large = {f"key-{index}": index for index in range(150)}
    values = list(range(700))
    sanitized = ReportBuilder._sanitize_report_value({"mapping": large, "values": values})
    assert len(sanitized["mapping"]) == 150
    assert len(sanitized["values"]) == 700

    findings = [
        {"finding_id": f"finding-{index}", "category": "test", "evidence_ids": [f"e-{j}" for j in range(101)],
         "metadata": {"root_cause_id": f"root-{index}"}}
        for index in range(5_001)
    ]
    result = correlate_findings(findings)
    assert len(result["finding_mappings"]) == 5_001
    assert len(result["finding_mappings"][0]["original_evidence_ids"]) == 101


def test_stage30_run_history_has_no_fixed_scan_or_stage_ceiling(tmp_path):
    from security_analyzer.reporting.run_history import RunHistory

    for index in range(105):
        scan_id = f"scan-{index:03d}"
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        stages = {f"stage-{stage}": {"status": "SUCCESS"} for stage in range(5_001)} if index == 0 else {}
        state = {"scan_id": scan_id, "target": "https://example.test", "stages": stages,
                 "updated_at": f"2026-12-{(index % 28) + 1:02d}T00:00:00Z"}
        if index == 0:
            state["padding"] = "x" * (2 * 1024 * 1024 + 1)
        (scan_dir / "scan_state.json").write_text(json.dumps(state), encoding="utf-8")

    history = RunHistory(tmp_path)
    all_rows = history.list_runs()
    assert len(all_rows) == 105
    large_state = next(row for row in all_rows if row["scan_id"] == "scan-000")
    assert large_state["stage_count"] == 5_001
    assert len(history.list_runs(limit=10, offset=5)) == 10


def test_stage22_missing_source_intake_still_persists_stage_artifact(tmp_path):
    from security_analyzer.integrations.sast.stage import run_source_runtime_correlation

    class Workspace:
        scan_id = "scan-no-source"
        project_root = tmp_path

        def __init__(self):
            self.payloads = {}

        def write_json_atomic(self, path, payload):
            self.payloads[path] = payload

    workspace = Workspace()
    ctx = SimpleNamespace(workspace=workspace, upstream_artifacts={}, config={})
    result = run_source_runtime_correlation(ctx, SimpleNamespace(stage_id="source_runtime_correlation"))
    assert result.status.value == "SKIPPED"
    assert "analysis/source_runtime_correlation.json" in result.artifacts
    assert workspace.payloads["analysis/source_runtime_correlation.json"]["reason"] == "source_intake_artifact_unavailable"

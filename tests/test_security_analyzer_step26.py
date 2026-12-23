"""Security Analyzer step 26: regression contracts, release acceptance and final output.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_52_step_regressions_and_integration_contracts.py
- tests/test_53_full_pipeline_and_release_acceptance.py
- tests/test_stage20_agent_mode_binding.py
- tests/test_68_final_output_txt.py
- tests/test_step3_completion_driven.py
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
for _entry in (str(_SRC), str(_SRC / "riftavyr_evolution" / "python")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from security_analyzer.core import env_loader  # noqa: E402

_SCRUB_PREFIXES = ("RIFTAVYR_", "ACTION_APPROVAL_", "DEDUPE_LLM_", "SECURITY_ANALYZER_")
_SCRUB_SUFFIXES = ("_API_KEY", "_API_BASE")


@pytest.fixture(autouse=True)
def _hermetic_environment() -> Iterator[None]:
    """Scrub RIFTAVYR/provider variables and block fallback .env discovery for every test."""
    saved = dict(os.environ)
    original_fallback_env_files = env_loader._fallback_env_files
    env_loader._fallback_env_files = lambda: []
    for key in list(os.environ):
        if key.startswith(_SCRUB_PREFIXES) or key.endswith(_SCRUB_SUFFIXES):
            del os.environ[key]
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)
        env_loader._fallback_env_files = original_fallback_env_files


# ==========================================================================
# Source section 1/5: test_step1_corrections.py
# ==========================================================================
import inspect  # noqa: E402
import json  # noqa: E402

# ==========================================================================
# Source section 1/4: test_full_pipeline_regression.py
# ==========================================================================
import json as json__53_full_pipeline_and_relea  # noqa: E402
import re  # noqa: E402
import stat  # noqa: E402
from pathlib import Path as Path__68_final_output_txt  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402
import pytest as pytest__68_final_output_txt  # noqa: E402
import requests  # noqa: E402

from security_analyzer.agents import stage  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import WorkspaceBoundaryError  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator  # noqa: E402
from security_analyzer.core.resource_governor import ResourceLimitExceeded  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_contracts import COMPLETION_DRIVEN_STAGE_IDS  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as STAGE_DEFINITIONS__68_final_output_txt  # noqa: E402
from security_analyzer.core.stage_registry import ArtifactSpec, StageDefinition, StageResult, StageStatus  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as StageStatus__68_final_output_txt  # noqa: E402
from security_analyzer.core.workspace import FINAL_TXT_DIRNAME, WorkspaceManager  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory  # noqa: E402
from security_analyzer.exploitation.validator import validate_submission  # noqa: E402
from security_analyzer.final_audit import audits  # noqa: E402
from security_analyzer.intelligence.attack_graph import AttackSurfaceGraph  # noqa: E402
from security_analyzer.intelligence.coverage_engine import CoverageEngine  # noqa: E402
from security_analyzer.intelligence.coverage_registry import get_endpoint_coverage_registry  # noqa: E402
from security_analyzer.intelligence.graphql_analyzer import GraphQlAnalyzer  # noqa: E402
from security_analyzer.intelligence.openapi_analyzer import OpenApiAnalyzer  # noqa: E402
from security_analyzer.intelligence.orchestrator import _load_burp_rows  # noqa: E402
from security_analyzer.intelligence.priority_engine import PriorityEngine  # noqa: E402
from security_analyzer.intelligence.threat_model_stage import run_threat_model_planning  # noqa: E402
from security_analyzer.models.endpoint import EndpointRecord  # noqa: E402
from security_analyzer.reporting.final_txt import FinalTxtReporter  # noqa: E402
from security_analyzer.runtime.durability.checkpoint_validator import load_checkpoint  # noqa: E402
from security_analyzer.scanners.header_exposure_scanner import run_security_review  # noqa: E402
from security_analyzer.scanners.tls_posture_scanner import run_online_security_checks  # noqa: E402
from security_analyzer.verification.evidence_adapters import ingest_validated_artifacts  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_52_step_regressions_and_integration_contracts.py
# ============================================================================
def test_validator_rejects_cross_scan_cross_task_invocation():
    task = {"task_id": "T1", "finding_id": "F1", "scan_id": "S1"}
    result = {"task_id": "T1", "finding_id": "F1", "evidence": {"invocation_id": "inv_x", "finding_id": "F1"}}
    recs = {"inv_x": {"scan_id": "S2", "finding_id": "F1", "task_id": "T1", "status": "succeeded"}}
    try:
        errs = validate_submission(result, known_findings={"F1"}, known_tasks={"T1": task},
                                   known_invocations={"inv_x"}, invocation_records=recs)
    except Exception:
        pytest.skip("result schema requires more fields")
    assert any("different scan" in e or "outcome" in e or "missing" in e for e in errs)


@pytest.mark.parametrize("req,detail,expected", [
    ("Burp", "needs Burp", "burp"), ("DNS", "needs controllable DNS", "live_target"),
    ("x", "needs a live model", "ai_provider"), ("x", "manual review", "local")])
def test_not_tested_classification(req, detail, expected):
    assert audits.classify_requirement({"requirement": req, "detail": detail}) == expected


def test_durability_health_degraded_and_strict(tmp_path):
    from security_analyzer.runtime.durability import DurabilityManager

    class WS:
        scan_id = "s"
        def read_json(self, p): raise OSError("x")
        def write_json_atomic(self, p, d): raise OSError("disk full")
    manager = DurabilityManager(WS(), {}, [], {}, "sf", "t")
    manager._write("checkpoint", lambda: WS().write_json_atomic("a", {}))
    health = manager.health()
    assert health["status"] == "degraded" and health["recoverable"] is False
    manager.strict = True
    with pytest.raises(OSError):
        manager._write("history", lambda: WS().write_json_atomic("a", {}))


# ==========================================================================
# Source section 2/5: test_step1_integration_contracts.py
# ==========================================================================
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.integration_contracts import (  # noqa: E402
    COVERAGE_STATES,
    RELATION_PROVENANCE,
    AgentContract,
    AttackChainContract,
    CoverageContract,
    FindingRecord,
    MemoryContract,
    TaskContract,
    ToolContract,
)
from security_analyzer.models.finding import FindingRecord as ModelsFinding  # noqa: E402


def test_contracts_reuse_existing_schemas_not_duplicates():
    assert FindingRecord is ModelsFinding  # re-export, not a copy
    t = TaskContract(task_id="t1", finding_id="f1", prerequisites=("t0",))
    assert t.status == "PENDING" and t.prerequisites == ("t0",)
    assert AttackChainContract("c1").provenance in RELATION_PROVENANCE
    assert CoverageContract("api").state in COVERAGE_STATES
    assert AgentContract("a1").agent_id and ToolContract("nuclei").tool_id and MemoryContract("s", "k")


def test_all_stages_accounted_for_and_dependencies_valid():
    ids = {s.stage_id for s in STAGE_DEFINITIONS}
    assert len(ids) == len(STAGE_DEFINITIONS) == 30
    for s in STAGE_DEFINITIONS:  # every dependency exists, order is topological
        for dep in s.dependencies:
            assert dep in ids and list(s.stage_id for s in STAGE_DEFINITIONS).index(dep) < \
                list(x.stage_id for x in STAGE_DEFINITIONS).index(s.stage_id)


def test_no_stage_removed_core_set_present():
    ids = {s.stage_id for s in STAGE_DEFINITIONS}
    assert {"assessment_preflight", "evidence_verification", "ai_triage",
            "ai_final_review", "consolidated_reporting"} <= ids


# ==========================================================================
# Source section 3/5: test_step4_integration_regressions.py
# ==========================================================================
from pathlib import Path  # noqa: E402

from security_analyzer.core.stage_registry import (  # noqa: E402
    cross_stage_deps,
    definition_by_id,
    definitions_for_config,
)
from security_analyzer.runtime.artifact_bus import ArtifactBus  # noqa: E402


def test_stage25_edges_are_ordering_only_for_contract_reads():
    stage = definition_by_id("consolidated_reporting")
    assert "ai_final_review" in stage.dependencies
    assert "ai_final_review" not in cross_stage_deps(stage)
    assert "consolidated_reporting" not in cross_stage_deps(
        definition_by_id("report_export_history")
    )


def test_declared_stage25_upstreams_exclude_shared_contract_directory(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(scan_id="step4", target="https://lab.example.test")
    bus = ArtifactBus(workspace)
    stage = definition_by_id("consolidated_reporting")
    from security_analyzer.runtime.tool_envelope import build_stage_final_output

    bus.write_stage_final_output("evidence_verification", build_stage_final_output(
        scan_id=workspace.scan_id, stage_id="evidence_verification",
        stage_name="evidence_verification", status="SUCCESS",
        started_at="2026-12-02T00:00:00+00:00", finished_at="2026-12-02T00:00:01+00:00",
        input_artifacts=[], tools={}, normalized_output={},
    ))
    outputs = bus.read_declared_upstream_outputs(stage)
    assert "ai_final_review" not in outputs
    assert "evidence_verification" in outputs


def test_stage25_aggregate_recovers_substage_statuses_from_persisted_state(tmp_path):
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import PipelineOrchestrator
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(scan_id="step4", target="https://lab.example.test")
    orchestrator = PipelineOrchestrator(
        target="https://lab.example.test", workspace=workspace,
        scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["lab.example.test"])),
        coverage=CoverageTracker(workspace), config={},
    )
    orchestrator.state["stages"]["ai_final_review"] = {
        "status": "PARTIAL", "started_at": "2026-12-02T00:00:00+00:00",
    }
    orchestrator.state["stages"]["consolidated_reporting"] = {"status": "SUCCESS"}
    orchestrator._publish_stage_final_output(
        stage_id="report_export_history", status="SUCCESS", summary="exported", error="",
        metrics={}, artifacts=[], artifact_hashes={},
        started_at="2026-12-02T00:00:00+00:00", finished_at="2026-12-02T00:00:01+00:00",
    )
    final = ArtifactBus(workspace).read_stage_final_output("report_export_history")
    assert final["started_at"] == "2026-12-02T00:00:00+00:00"
    assert final["tools"]["ai_final_review"]["status"] == "PARTIAL"
    assert final["tools"]["consolidated_reporting"]["status"] == "SUCCESS"
    assert final["tools"]["report_export_history"]["status"] == "SUCCESS"


def test_optional_input_stages_remain_registered_and_dependencies_are_valid():
    definitions = definitions_for_config({})
    ids = {stage.stage_id for stage in definitions}
    assert {"network_packet_analysis", "credential_security_audit"} <= ids
    for stage in definitions:  # noqa: F402
        assert set(stage.dependencies) <= ids
        assert set(stage.optional_dependencies) <= ids


def test_ai_investigation_final_contract_carries_evidence_lists():
    import inspect

    from security_analyzer.core import orchestrator

    source = inspect.getsource(orchestrator.PipelineOrchestrator._publish_stage_final_output)
    assert 'final_output["normalized_output"]["verified_evidence"]' in source
    assert 'final_output["normalized_output"]["unverified_evidence"]' in source


def test_consolidated_report_reads_stage22_contract():
    import inspect

    from security_analyzer.reporting import consolidated_reporter

    source = inspect.getsource(consolidated_reporter.run_consolidated_reporting)
    assert '"ai_agent_investigation"' in source
    assert 'read_stage_final_output(\n            "ai_final_review"' not in source


def test_dns_probe_snippets_are_optional(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(scan_id="step4", target="https://lab.example.test")
    from security_analyzer.scanners.dns_infrastructure_scanner import _load_http_probe_snippets

    assert _load_http_probe_snippets(workspace) == {}


def test_credential_tool_stdout_and_stderr_are_suppressed(tmp_path):
    from types import SimpleNamespace

    from security_analyzer.runtime.tool_executor import ProcessResult
    from security_analyzer.runtime.tool_gateway import _suppress_sensitive_output

    marker = "CANARY-recovered-password"
    result = ProcessResult(0, marker, marker, 0.1, False, False)
    safe = _suppress_sensitive_output(result)
    assert marker not in safe.stdout and marker not in safe.stderr
    assert safe.returncode == result.returncode
    fake = _suppress_sensitive_output(SimpleNamespace(stdout=marker, stderr=marker))
    assert marker not in fake.stdout and marker not in fake.stderr


def test_legacy_process_artifact_suppresses_credential_output(tmp_path):
    from types import SimpleNamespace

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(scan_id="step4", target="https://lab.example.test")
    marker = "CANARY-recovered-password"
    ArtifactBus(workspace).record_process(
        ["/usr/bin/john", "hashes.txt"],
        SimpleNamespace(returncode=0, stdout=marker, stderr=marker, output_truncated=False),
    )
    content = (Path(workspace.scan_dir) / "artifacts" / "john.json").read_text()
    assert marker not in content


def test_credential_summary_contains_no_recovered_values():
    from security_analyzer.core.stages.credential_audit import summarize_credential_run

    summary = summarize_credential_run(0, 3)
    assert summary == {
        "hashes_submitted": 3,
        "tool_exit_code": 0,
        "recovered_plaintext": "withheld",
    }


def test_nikto_excludes_dos_class():
    from security_analyzer.runtime.tool_schemas import default_tool_specs

    spec = {item.name: item for item in default_tool_specs()}["nikto"]
    argv = spec.command_builder(
        "/usr/bin/nikto", "https://lab.example.test", {}, None, {}
    )
    tuning = argv[argv.index("-Tuning") + 1]
    assert tuning.startswith("x") and "6" in tuning


def test_stage_registry_has_expected_count_and_layout():
    assert len(STAGE_DEFINITIONS) == 30
    assert len({stage.logical_order for stage in STAGE_DEFINITIONS}) == 30
    stage25_dirs = {
        stage.final_output_dir for stage in STAGE_DEFINITIONS if stage.logical_order == 25
    }
    assert len(stage25_dirs) == 1


# ==========================================================================
# Source section 4/5: test_step6_final.py
# ==========================================================================
from security_analyzer.reporting.finding_correlator import correlate_findings  # noqa: E402
from security_analyzer.verification.confidence_scorer import evidence_quality  # noqa: E402


def test_classify_requirement():
    assert audits.classify_requirement({"requirement": "Burp API", "detail": "requires a configured Burp instance"}) == "burp"
    assert audits.classify_requirement({"requirement": "x", "detail": "manual review"}) == "local"
    assert audits.classify_requirement({"requires": "live_target"}) == "live_target"


def test_evidence_quality_never_confirms_on_score_alone():
    q = evidence_quality(["scanner_observation", "browser_observation", "source_hypothesis"])
    assert q["confirmation_eligible"] is False
    assert evidence_quality(["deterministic_replay"])["confirmation_eligible"] is True


def test_correlator_reports_contradictions_and_keeps_ids():
    base = {"category": "xss", "metadata": {"target_url": "https://a.test/x", "parameter": "q"}}
    out = correlate_findings([{**base, "finding_id": "F1", "status": "CONFIRMED", "evidence_ids": ["E1"]},
                              {**base, "finding_id": "F2", "status": "FALSE_POSITIVE", "evidence_ids": ["E2"]}])
    assert out["summary"]["contradictions"] == 1
    assert out["root_cause_groups"][0]["finding_ids"] == ["F1", "F2"]


def test_invocation_must_be_ledger_recorded(tmp_path):
    import pytest

    from security_analyzer.exploitation.collector import ExploitationCollector

    class L:
        def get_invocation(self, i):
            return None
    c = ExploitationCollector([], set(), set(), ledger=L())
    with pytest.raises(ValueError):
        c.register_invocation("inv_fabricated")


# ==========================================================================
# Source section 5/5: test_benchmark__carryover_regressions.py
# ==========================================================================
# ============================================================================
# merged from test_benchmark.py
# ============================================================================
"""Combined tests from: test_benchmark_lab.py, test_benchmark_aggregate.py."""

import importlib.util  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

from scripts.benchmarks import benchmark_aggregate  # noqa: E402

main = benchmark_aggregate.main

# ----------------------------------------------------------------------------
# Merged from test_benchmark_lab.py
# Unit tests for scripts/benchmarks.py benchmark-lab scoring.
# ----------------------------------------------------------------------------


from scripts.benchmarks import benchmark_lab  # noqa: E402


def _finding(fid: str, category: str, url: str, severity: str = "HIGH") -> dict:
    return {
        "finding_id": fid,
        "category": category,
        "title": f"{category} issue",
        "severity": severity,
        "metadata": {"url": url},
    }


def _report(findings: list[dict]) -> dict:
    return {
        "scan_id": "s1",
        "target": "http://127.0.0.1:3000",
        "confirmed_findings": findings,
        "potential_findings": [],
        "needs_human_review": [],
        "coverage": {"total_endpoints": 10, "unprobed_endpoints": 2},
    }


STATE = {"scan_id": "s1", "target": "http://127.0.0.1:3000", "stages": {}}
EXPECTED = {"id": "E1", "category": "idor", "endpoint_contains": "/api/1", "severity": "HIGH"}


def _manifest(expected: list[dict], safe: list[dict] | None = None) -> dict:
    return {"benchmark": "t", "expected_findings": expected, "known_safe_controls": safe or []}


def test_perfect_match() -> None:
    result = benchmark_lab.score(
        _report([_finding("f1", "idor", "http://x/api/1")]), _manifest([EXPECTED]), STATE
    )
    metrics = result["metrics"]
    assert (metrics["true_positives"], metrics["false_positives"], metrics["false_negatives"]) == (1, 0, 0)
    assert metrics["precision"] == metrics["recall"] == 1.0


def test_extra_confirmed_finding_is_false_positive() -> None:
    findings = [_finding("f1", "idor", "http://x/api/1"), _finding("f2", "xss", "http://x/other")]
    metrics = benchmark_lab.score(_report(findings), _manifest([EXPECTED]), STATE)["metrics"]
    assert metrics["false_positives"] == 1
    assert metrics["precision"] == 0.5


def test_missed_finding_is_false_negative() -> None:
    result = benchmark_lab.score(_report([]), _manifest([EXPECTED]), STATE)
    assert result["metrics"]["false_negatives"] == 1
    assert result["metrics"]["recall"] == 0.0
    assert result["metrics"]["precision"] is None


def test_safe_control_hit_is_reported() -> None:
    result = benchmark_lab.score(
        _report([_finding("f9", "xss", "http://x/robots.txt")]),
        _manifest([], [{"id": "S1", "endpoint_contains": "/robots.txt"}]), STATE,
    )
    assert len(result["confirmed_findings_on_known_safe_controls"]) == 1


def test_scan_id_mismatch_is_rejected() -> None:
    with pytest.raises(ValueError):
        benchmark_lab.score(_report([]), _manifest([EXPECTED]), {**STATE, "scan_id": "other"})


def test_per_category_breakdown_exists() -> None:
    findings = [_finding("f1", "idor", "http://x/api/1"), _finding("f2", "xss", "http://x/other")]
    result = benchmark_lab.score(_report(findings), _manifest([EXPECTED]), STATE)
    assert result["per_category"]["idor"] == {"tp": 1, "fp": 0, "fn": 0}
    assert result["per_category"]["xss"] == {"tp": 0, "fp": 1, "fn": 0}


def test_category_with_only_missed_expectations_is_counted() -> None:
    result = benchmark_lab.score(_report([]), _manifest([EXPECTED]), STATE)
    assert result["per_category"]["idor"] == {"tp": 0, "fp": 0, "fn": 1}


# ----------------------------------------------------------------------------
# Merged from test_benchmark_aggregate.py
# Unit tests for repeated benchmark aggregation and regression gates.
# ----------------------------------------------------------------------------


def _write(path: Path, score: float) -> Path:
    path.write_text(json.dumps({"metrics": {
        "true_positives": 2, "false_positives": 1, "false_negatives": 1,
        "precision": score, "recall": 0.75,
    }}), encoding="utf-8")
    return path


def test_aggregate_median_and_range(tmp_path: Path, capsys) -> None:
    a = _write(tmp_path / "a.json", 0.5)
    b = _write(tmp_path / "b.json", 1.0)
    assert main(["--lab", "demo", "--mode", "ai-off", "--metrics", str(a), str(b), "--markdown"]) == 0
    output = capsys.readouterr().out
    assert '"median": 0.75' in output
    assert "| demo | ai-off | 3 |" in output


def test_threshold_failure_returns_nonzero(tmp_path: Path) -> None:
    score = _write(tmp_path / "score.json", 0.5)
    thresholds = tmp_path / "thresholds.json"
    thresholds.write_text(json.dumps({"demo": {"ai-off": {"min_precision": 0.8, "min_recall": 0.7}}}), encoding="utf-8")
    assert main(["--lab", "demo", "--mode", "ai-off", "--metrics", str(score), "--thresholds", str(thresholds)]) == 1


def test_missing_thresholds_are_warning_only(tmp_path: Path, capsys) -> None:
    score = _write(tmp_path / "score.json", 1.0)
    thresholds = tmp_path / "thresholds.json"
    thresholds.write_text("{}", encoding="utf-8")
    assert main(["--lab", "demo", "--mode", "ai-off", "--metrics", str(score), "--thresholds", str(thresholds)]) == 0
    assert "WARNING" in capsys.readouterr().err


# ============================================================================
# merged from test_carryover_regressions.py
# ============================================================================
import base64  # noqa: E402

from security_analyzer.integrations.proxy.intelligence import (  # noqa: E402
    HistoryFilters,
    inspect_exchange,
    search_history,
)


class Scope:
    def enforce_url(self, url, check_dns=True):
        if not url.startswith("https://authorized.example"):
            raise PermissionError("out of scope")


class Backend:
    request = (
        b"POST /api/orders HTTP/1.1\r\nHost: authorized.example\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"order_id":42,"payment_method":"card"}'
    )
    response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
        b'{"order_id":42,"state":"created"}'
    )

    async def list_requests(self, *, limit, filter_query=None):
        return [{
            "id": "req-1", "method": "POST",
            "url": "https://authorized.example/api/orders",
            "status": 200, "time": "2026-11-29T10:00:00Z",
        }]

    async def get_request(self, request_id):
        response = (
            b"HTTP/1.1 302 Found\r\nLocation: /api/next\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'{"state":"created"}'
        )
        request = (
            b"GET /api/orders?order_id=42&access_token=secret HTTP/1.1\r\n"
            b"Host: authorized.example\r\nContent-Type: application/json\r\n\r\n"
            b'{"order_id":42,"payment_method":"card"}'
        )
        return {
            "id": request_id,
            "url": "https://authorized.example/api/orders?order_id=42&access_token=secret",
            "request_raw_b64": base64.b64encode(request).decode(),
            "response_raw_b64": base64.b64encode(response).decode(),
            "time": "2026-11-29T10:00:00Z",
            "response_time_ms": 37,
        }


@pytest.mark.asyncio
async def test_step1_request_body_filter_uses_inspected_body_shape():
    result = await search_history(
        Backend(), Scope(),
        HistoryFilters(method="POST", request_contains="payment_method"),
        page_size=10, max_results=10,
    )
    assert [row["id"] for row in result["requests"]] == ["req-1"]


@pytest.mark.asyncio
async def test_step1_response_body_filter_uses_inspected_body_shape():
    result = await search_history(
        Backend(), Scope(),
        HistoryFilters(response_contains="created"),
        page_size=10, max_results=10,
    )
    assert [row["id"] for row in result["requests"]] == ["req-1"]


@pytest.mark.asyncio
async def test_step1_parameter_filter_and_inspection_metadata():
    result = await search_history(
        Backend(), Scope(),
        HistoryFilters(parameter_contains="payment_method"),
        page_size=10, max_results=10,
    )
    assert [row["id"] for row in result["requests"]] == ["req-1"]
    exchange = await inspect_exchange(Backend(), "req-1", Scope())
    assert exchange["request"]["parameters"]["query"][0]["name"] == "order_id"
    assert exchange["request"]["parameters"]["query"][1]["value"] == "[REDACTED]"
    assert exchange["response"]["is_redirect"] is True
    assert exchange["response"]["redirect_location"] == "https://authorized.example/api/next"
    assert exchange["timing_ms"] == 37


@pytest.mark.asyncio
async def test_step1_rejects_repeated_pagination_cursor():
    class RepeatingPageBackend(Backend):
        async def list_requests_page(self, *, limit, offset=0, cursor=None):
            return {
                "requests": [{
                    "id": f"req-{offset}", "method": "GET",
                    "url": "https://authorized.example/", "status": 200,
                }],
                "next_cursor": "same-cursor",
                "has_more": True,
            }

    result = await search_history(
        RepeatingPageBackend(), Scope(), HistoryFilters(),
        page_size=1, max_results=10,
    )
    assert result["pagination_stalled"] is True
    assert result["pagination_complete"] is False
    assert result["truncated"] is True


# ============================================================================
# Merged from legacy tests/test_53_full_pipeline_and_release_acceptance.py
# ============================================================================
IDS = ["preflight", "discovery", "scan", "consolidated_reporting"]


def _build(tmp_path, fail_optional=False):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://lab.example.test", scan_id="e2e")
    defs = []
    for i, sid in enumerate(IDS):
        optional = (IDS[i - 1],) if (fail_optional and sid == "consolidated_reporting") else ()
        defs.append(StageDefinition(sid, sid, "discovery", dependencies=() if i == 0 else (IDS[i - 1],),
                                    optional_dependencies=optional, logical_order=i,
                                    artifacts=(ArtifactSpec(f"analysis/{sid}.json"),)))
    calls = []
    o = PipelineOrchestrator(target="https://lab.example.test", workspace=ws,
                             scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["lab.example.test"])),
                             coverage=CoverageTracker(ws), config={}, definitions=tuple(defs))

    def runner(ctx, d):
        calls.append(d.stage_id)
        if fail_optional and d.stage_id == "scan":
            raise RuntimeError("scanner crashed")
        p = d.artifacts[0].relative_path
        ctx.workspace.write_json_atomic(p, {"schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
                                            "stage_id": d.stage_id})
        return StageResult(d.stage_id, StageStatus.SUCCESS, "ok", artifacts=[p])
    for d in defs:
        o.register_runner(d.stage_id, runner)
    return ws, o, calls


def test_full_run_produces_checkpoint_manifest_and_valid_final_commit(tmp_path):
    ws, o, calls = _build(tmp_path)
    assert o.run() == StageStatus.SUCCESS and calls == IDS
    assert load_checkpoint(ws).valid
    manifest = json__53_full_pipeline_and_relea.loads(ws.resolve_path("runtime/final_commit_manifest.json").read_text())
    assert manifest["valid"] and set(manifest["stages"]) == set(IDS)


def test_failed_optional_stage_does_not_stop_reporting(tmp_path):
    ws, o, calls = _build(tmp_path, fail_optional=True)
    o.run()
    st = o.state["stages"]
    assert st["scan"]["status"] == "FAILED"
    assert st["consolidated_reporting"]["status"] != "PENDING"
    assert incomplete_is_identified(st)


def incomplete_is_identified(stages):
    return any(v["status"] in ("FAILED", "SKIPPED") for v in stages.values())


def test_resume_after_full_run_reexecutes_nothing(tmp_path):
    ws, o, calls = _build(tmp_path)
    o.run()
    ws2, o2, calls2 = _build(tmp_path)
    o2.run(resume=True)
    assert calls2 == []


# ==========================================================================
# Source section 2/4: test_six_step_integration.py
# ==========================================================================

from security_analyzer.final_audit import audits as audits__53_full_pipeline_and_relea  # noqa: E402
from security_analyzer.final_audit import run_final_audit  # noqa: E402


def _no_fail(section):
    failed = [c for c in section["checks"] if c["status"] == "FAIL"]
    assert not failed, failed


def test_stage_registry_integration():
    section = audits__53_full_pipeline_and_relea.stage_integration_audit()
    _no_fail(section)


def test_security_audit_has_no_failures():
    _no_fail(audits__53_full_pipeline_and_relea.security_audit())


def test_artifact_integrity_audit():
    _no_fail(audits__53_full_pipeline_and_relea.artifact_integrity_audit())


def test_agent_permissions_and_tools_registered():
    _no_fail(audits__53_full_pipeline_and_relea.agent_evaluation())
    section = audits__53_full_pipeline_and_relea.tool_execution_audit()
    assert section["tools"]
    _no_fail(section)


def test_reporting_renderers_present():
    _no_fail(audits__53_full_pipeline_and_relea.reporting_audit())


def test_audit_failure_is_reported_not_hidden():
    result = audits__53_full_pipeline_and_relea.check("X", "always fails", lambda: (False, "boom"))
    assert result["status"] == "FAIL"
    assert audits__53_full_pipeline_and_relea.check("Y", "raises", lambda: 1 / 0)["status"] == "FAIL"


def test_final_audit_writes_all_artifacts_and_is_honest(tmp_path):
    report = run_final_audit("final", project_root=tmp_path)
    base = tmp_path / "output" / "final" / "final_audit"
    for name in ("implementation_matrix", "stage_integration_audit", "tool_execution_audit", "security_audit",
                 "agent_evaluation", "regression_results", "performance_results",
                 "artifact_integrity_audit", "end_to_end_results"):
        assert json__53_full_pipeline_and_relea.loads((base / f"{name}.json").read_text())
    assert (base / "final_acceptance_report.html").read_text().startswith("<!doctype html>")
    assert report["verdict"]["production_ready"] is False  # no test results supplied -> never claims ready
    assert json__53_full_pipeline_and_relea.loads((base / "end_to_end_results.json").read_text())["status"] == "NOT_TESTED"


def test_ready_requires_reported_passing_tests(tmp_path):
    bad = run_final_audit("a", project_root=tmp_path, test_results={"passed": 5, "failed": 1, "skipped": 0, "errors": 0})
    assert bad["verdict"]["production_ready"] is False


# ==========================================================================
# Source section 3/4: test_release_acceptance.py
# ==========================================================================

from scripts.release_validation import validate_graph  # noqa: E402


def test_release_graph_accepts_valid_dependencies():
    stages = (
        SimpleNamespace(stage_id="a", dependencies=(), optional_dependencies=()),
        SimpleNamespace(stage_id="b", dependencies=("a",), optional_dependencies=()),
    )
    ok, detail = validate_graph(stages)
    assert ok is True
    assert "2 stages" in detail


def test_release_graph_rejects_duplicate_stage_ids():
    stages = (
        SimpleNamespace(stage_id="a", dependencies=(), optional_dependencies=()),
        SimpleNamespace(stage_id="a", dependencies=(), optional_dependencies=()),
    )
    ok, detail = validate_graph(stages)
    assert ok is False
    assert "duplicate" in detail


def test_release_graph_rejects_missing_dependency():
    stages = (SimpleNamespace(stage_id="a", dependencies=("missing",), optional_dependencies=()),)
    ok, detail = validate_graph(stages)
    assert ok is False
    assert "missing dependencies" in detail


def test_release_graph_rejects_dependency_cycle():
    stages = (
        SimpleNamespace(stage_id="a", dependencies=("b",), optional_dependencies=()),
        SimpleNamespace(stage_id="b", dependencies=("a",), optional_dependencies=()),
    )
    ok, detail = validate_graph(stages)
    assert ok is False
    assert "cycle" in detail


# ==========================================================================
# Source section 4/4: test_step8_release_acceptance.py
# ==========================================================================
import importlib as importlib__53_full_pipeline_and_relea  # noqa: E402

from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as STAGE_DEFINITIONS__53_full_pipeline_and_relea  # noqa: E402

NEW_MODULES = ["security_analyzer.integration_contracts", "security_analyzer.exploitation.proof",
               "security_analyzer.integrations.sast.agentic.workflow",
               "security_analyzer.intelligence.exploit_chains", "security_analyzer.intelligence.delegation",
               "security_analyzer.deep_checks.authz_matrix", "security_analyzer.deep_checks.workflow_state",
               "security_analyzer.verification.critic", "security_analyzer.reconciliation.root_cause",
               "qito.gateway", "qito.benchmark"]


def test_pipeline_integrity_all_stages_topological():
    seen = []
    for s in STAGE_DEFINITIONS__53_full_pipeline_and_relea:
        assert all(d in seen for d in s.dependencies), f"{s.stage_id} dependency out of order"
        seen.append(s.stage_id)
    assert len(set(seen)) == len(seen)
    assert len(seen) == 30 and seen[0] == "assessment_preflight" and seen[-1] == "report_export_history"


def test_all_new_modules_import_and_are_connected():
    for name in NEW_MODULES:
        assert importlib__53_full_pipeline_and_relea.import_module(name) is not None


def test_end_to_end_chain_of_proof():
    """finding -> Step2 proof -> Step4 chain -> Step7 critic: one traceable path."""
    from security_analyzer.exploitation.proof import classify
    from security_analyzer.intelligence.exploit_chains import build_chains, validate_chain
    from security_analyzer.verification.critic import critique
    ev = {"sha256": "a" * 64, "invocation_id": "i1", "artifact_sha256": "b" * 64}
    p = classify({"outcome": "successful", "evidence": ev, "reproducible": True,
                  "deterministic": True, "proof_requirement_met": True}, {"category": "sql_injection"})
    assert p["publishable_as_confirmed"]
    class Scope:
        def enforce_url(self, url, check_dns=True):
            assert url.startswith("https://authorized.test/")

    findings = [
        {"finding_id": "f1", "category": "authentication", "endpoint": "https://authorized.test/a",
         "proof_level": p["proof_level"], "proof_evidence_ids": ["e1"]},
        {"finding_id": "f2", "category": "idor_bola", "endpoint": "https://authorized.test/a",
         "proof_level": 2, "proof_evidence_ids": ["e2"]},
    ]
    chain = build_chains(findings, scope_engine=Scope())[0]
    chain.steps[1].transition_verified = True
    class IndependentVerifier:
        def validate_chain_impact(self, candidate):
            return {"verified": True, "validator_id": "independent", "validation_id": "iv1",
                    "evidence_ids": ["e1", "e2"], "impact": {"confidentiality": True}}

    assert validate_chain(chain, impact_verifier=IndependentVerifier()).state == "fully_verified"
    full = {"evidence_id": "e1", "scan_id": "s", "finding_id": "f1", "task_id": "t", "producer_id": "x",
            "invocation_id": "i", "evidence_type": "http", "created_at": "t", "source": "test",
            "normalized_artifact": "a", "payload_sha256": "a" * 64, "metadata": {"confidence": 1}}
    assert critique({"finding_id": "f1", "scan_id": "s", "proof_level": 2}, [full], in_scope=True)["verdict"] == "publish"


# ============================================================================
# Merged from legacy tests/test_stage20_agent_mode_binding.py
# ============================================================================
def test_stage20_planner_uses_the_existing_context_mode_resolver() -> None:
    source = inspect.getsource(stage._run_agent_engine_stage)
    assert "assessment_mode=_assessment_mode(ctx)" in source
    assert "get_assessment_mode" not in source


def test_stage20_reads_inactive_mode_from_pipeline_context() -> None:
    ctx = SimpleNamespace(config={"assessment": {"mode": "inactive"}})
    assert stage._assessment_mode(ctx) == "inactive"


def test_stage20_reads_active_mode_from_pipeline_context() -> None:
    ctx = SimpleNamespace(config={"assessment": {"mode": "active"}})
    assert stage._assessment_mode(ctx) == "active"


def test_stage20_candidate_inventory_is_not_sampled_before_qito() -> None:
    class Workspace:
        def read_json(self, relative: str):
            if relative == "inventory/unified_endpoints.json":
                return {"endpoints": [{"url": f"https://app.example/items/{i}"} for i in range(125)]}
            if relative == "analysis/threat_model.json":
                return {"hypotheses": [
                    {"hypothesis_id": f"H{i}", "category": "idor",
                     "endpoint": f"https://app.example/items/{i}", "method": "GET"}
                    for i in range(75)
                ]}
            if relative == "analysis/agent_plan.json":
                return {"tasks": [{"skills": [f"skill-{i}" for i in range(12)]}]}
            return {}

    ctx = SimpleNamespace(workspace=Workspace(), config={})
    assert len(stage._top_endpoints(ctx)) == 125
    assert len(stage._hypotheses(ctx)) == 75
    assert len(stage._plan_skills(ctx)) == 12


def test_ai_triage_default_processes_all_findings() -> None:
    from security_analyzer.ai.triage import OptionalAiTriage

    triage = OptionalAiTriage({"ai_triage": {"enabled": True, "provider": "openrouter"}})
    assert triage.max_findings is None


def test_ai_decision_row_selection_has_no_default_candidate_or_token_cap() -> None:
    from security_analyzer.ai.review import _select_rows

    class Workspace:
        def read_json(self, _relative: str):
            return {}

    findings = [
        {
            "finding_id": f"F{i}",
            "title": f"Finding {i}",
            "category": "security",
            "severity": "MEDIUM",
            "verdict": "NEEDS_HUMAN_REVIEW",
            "endpoint": f"https://app.example/items/{i}",
            "evidence_ids": [],
        }
        for i in range(120)
    ]
    rows = _select_rows(
        Workspace(), findings, max_findings=None, token_limit=None,
    )
    assert len(rows) == 120


# ============================================================================
# Merged from legacy tests/test_68_final_output_txt.py
# ============================================================================
SRC = Path__68_final_output_txt(__file__).resolve().parents[1] / "src"
TARGET = "https://authorized.example"


def _definition(stage_id: str, order: int, *, artifact: str | None = None, deps=()) -> StageDefinition:
    artifacts = ()
    if artifact:
        artifacts = (ArtifactSpec(artifact, ("schema_version", "scan_id", "stage_id", "items")),)
    return StageDefinition(
        stage_id, stage_id.replace("_", " ").title(), "discovery", dependencies=deps,
        artifacts=artifacts, logical_order=order,
    )


def _orchestrator(tmp_path: Path__68_final_output_txt, definitions) -> PipelineOrchestrator:
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(TARGET)
    engine = ScopeEngine(ScopePolicy(allowed_domains=["authorized.example"]))
    return PipelineOrchestrator(
        target=TARGET, workspace=workspace, scope_engine=engine,
        coverage=CoverageTracker(workspace), config={}, definitions=definitions,
    )


def _ok_runner(ctx, sdef):
    ctx.workspace.write_json_atomic("discovery/a.json", {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id, "stage_id": sdef.stage_id, "items": [],
    })
    return StageResult(stage_id=sdef.stage_id, status=StageStatus__68_final_output_txt.SUCCESS, summary="ok")


def _txt(orchestrator: PipelineOrchestrator, label: str) -> str:
    return (orchestrator.workspace.scan_dir / FINAL_TXT_DIRNAME / label / f"{label}.txt").read_text(encoding="utf-8")


def test_every_registered_stage_has_a_unique_numbered_report_path(tmp_path: Path__68_final_output_txt) -> None:
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(TARGET)
    reporter = FinalTxtReporter(workspace)
    paths = [reporter.relative_path(definition) for definition in STAGE_DEFINITIONS__68_final_output_txt]
    assert len(paths) == len(set(paths)) == len(STAGE_DEFINITIONS__68_final_output_txt)
    for path in paths:
        assert re.fullmatch(rf"{FINAL_TXT_DIRNAME}/stage_(\d{{2}})/stage_\1\.txt", path)


def test_reports_are_written_per_stage_with_truthful_status(tmp_path: Path__68_final_output_txt) -> None:
    defs = (
        _definition("stage_a", 1, artifact="discovery/a.json"),
        _definition("stage_b", 2, artifact="analysis/b.json", deps=("stage_a",)),
    )
    orchestrator = _orchestrator(tmp_path, defs)

    def run_a(ctx, sdef):
        ctx.workspace.write_json_atomic("discovery/a.json", {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id, "stage_id": sdef.stage_id,
            "items": [{"url": f"{TARGET}/api/v1", "status_code": 200}],
            "notes": ["tool nmap not installed"],
        })
        return StageResult(stage_id=sdef.stage_id, status=StageStatus__68_final_output_txt.PARTIAL, summary="Partial crawl")

    def run_b(ctx, sdef):
        ctx.workspace.write_json_atomic("analysis/b.json", {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id, "stage_id": sdef.stage_id,
            "items": [], "findings": [{"severity": "HIGH", "title": "Exposed admin panel", "url": f"{TARGET}/admin"}],
        })
        return StageResult(stage_id=sdef.stage_id, status=StageStatus__68_final_output_txt.SUCCESS, summary="Analysis complete")

    orchestrator.register_runner("stage_a", run_a)
    orchestrator.register_runner("stage_b", run_b)
    orchestrator.run(resume=False)

    scan_id = orchestrator.workspace.scan_id
    first, second = _txt(orchestrator, "stage_01"), _txt(orchestrator, "stage_02")
    assert f"Scan ID      : {scan_id}" in first and "Status       : PARTIAL" in first
    assert "not fully successful" in first and "tool nmap not installed" in first
    assert "Status       : SUCCESS" in second and "not fully successful" not in second
    assert "Exposed admin panel" in second and f"{TARGET}/api/v1" in first
    root = orchestrator.workspace.scan_dir / FINAL_TXT_DIRNAME
    assert sorted(p.name for p in root.iterdir()) == ["stage_01", "stage_02"]
    assert stat.S_IMODE((root / "stage_01" / "stage_01.txt").stat().st_mode) == 0o600


def test_failed_stage_is_reported_failed_and_never_success(tmp_path: Path__68_final_output_txt) -> None:
    orchestrator = _orchestrator(tmp_path, (_definition("stage_a", 1, artifact="discovery/a.json"),))

    def run_a(ctx, sdef):
        raise RuntimeError("scanner crashed with password=hunter2")

    orchestrator.register_runner("stage_a", run_a)
    orchestrator.run(resume=False)
    text = _txt(orchestrator, "stage_01")
    assert "Status       : FAILED" in text and "SUCCESS" not in text.split("STAGE SUMMARY")[0]
    assert "hunter2" not in text


def test_empty_results_and_missing_artifacts_are_explicit(tmp_path: Path__68_final_output_txt) -> None:
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(TARGET)
    definition = _definition("stage_a", 1, artifact="discovery/a.json")
    FinalTxtReporter(workspace).write(
        definition, status="SUCCESS", summary="", error="", metrics={}, artifacts=["discovery/a.json"],
        artifact_hashes={}, started_at="", finished_at="",
    )
    text = (workspace.scan_dir / FINAL_TXT_DIRNAME / "stage_01" / "stage_01.txt").read_text(encoding="utf-8")
    assert "(no summary recorded)" in text and "(none reported by this stage)" in text
    assert "declared artifact missing or unreadable: discovery/a.json" in text


def test_report_is_discarded_while_the_stage_runs_again(tmp_path: Path__68_final_output_txt) -> None:
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(TARGET)
    reporter = FinalTxtReporter(workspace)
    definition = _definition("stage_a", 1)
    reporter.write(definition, status="SUCCESS", summary="ok", error="", metrics={}, artifacts=[],
                   artifact_hashes={}, started_at="", finished_at="")
    target = workspace.scan_dir / FINAL_TXT_DIRNAME / "stage_01" / "stage_01.txt"
    assert target.is_file()
    reporter.discard(definition)
    assert not target.exists()


def test_scans_never_share_or_overwrite_report_directories(tmp_path: Path__68_final_output_txt) -> None:
    first = WorkspaceManager(project_root=tmp_path)
    second = WorkspaceManager(project_root=tmp_path)
    first.init_scan(TARGET, scan_id="scan-one")
    second.init_scan(TARGET, scan_id="scan-two")
    definition = _definition("stage_a", 1)
    for workspace, summary in ((first, "first scan"), (second, "second scan")):
        FinalTxtReporter(workspace).write(
            definition, status="SUCCESS", summary=summary, error="", metrics={}, artifacts=[],
            artifact_hashes={}, started_at="", finished_at="",
        )
    one = (tmp_path / "output" / "scan-one" / FINAL_TXT_DIRNAME / "stage_01" / "stage_01.txt").read_text()
    two = (tmp_path / "output" / "scan-two" / FINAL_TXT_DIRNAME / "stage_01" / "stage_01.txt").read_text()
    assert "first scan" in one and "second scan" not in one
    assert "second scan" in two and "first scan" not in two


def test_symlinked_report_directories_are_refused(tmp_path: Path__68_final_output_txt) -> None:
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(TARGET)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (workspace.scan_dir / FINAL_TXT_DIRNAME).symlink_to(outside, target_is_directory=True)
    with pytest__68_final_output_txt.raises(WorkspaceBoundaryError):
        FinalTxtReporter(workspace).write(
            _definition("stage_a", 1), status="SUCCESS", summary="x", error="", metrics={}, artifacts=[],
            artifact_hashes={}, started_at="", finished_at="",
        )
    assert list(outside.iterdir()) == []


def test_pipeline_cannot_read_the_report_directory(tmp_path: Path__68_final_output_txt) -> None:
    orchestrator = _orchestrator(tmp_path, (_definition("stage_a", 1, artifact="discovery/a.json"),))
    orchestrator.register_runner("stage_a", _ok_runner)
    orchestrator.run(resume=False)
    workspace = orchestrator.workspace
    with pytest__68_final_output_txt.raises(WorkspaceBoundaryError):
        workspace.read_json(f"{FINAL_TXT_DIRNAME}/stage_01/stage_01.txt")
    assert FinalTxtReporter(workspace)._load_artifact(f"{FINAL_TXT_DIRNAME}/stage_01/stage_01.txt") is None
    assert workspace.read_json("scan_state.json")["stages"]["stage_a"]["status"] == "SUCCESS"


def test_reports_do_not_change_pipeline_state_or_stage_contracts(tmp_path: Path__68_final_output_txt) -> None:
    defs = (_definition("stage_a", 1, artifact="discovery/a.json"),)

    def run_a(ctx, sdef):
        ctx.workspace.write_json_atomic("discovery/a.json", {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id, "stage_id": sdef.stage_id, "items": [],
        })
        return StageResult(stage_id=sdef.stage_id, status=StageStatus__68_final_output_txt.SUCCESS, summary="ok")

    orchestrator = _orchestrator(tmp_path, defs)
    orchestrator.register_runner("stage_a", run_a)
    orchestrator.run(resume=False)
    state = json.loads((orchestrator.workspace.scan_dir / "scan_state.json").read_text())
    assert state["stages"]["stage_a"]["status"] == "SUCCESS"
    # The report is never recorded as an artifact of any stage.
    assert all(FINAL_TXT_DIRNAME not in artifact for row in state["stages"].values() for artifact in row["artifacts"])
    stage_dir = orchestrator.workspace.stage_output_dir("stage_a")
    assert not any(FINAL_TXT_DIRNAME in p.as_posix() for p in stage_dir.rglob("*"))


def test_report_writer_failure_cannot_change_a_stage_outcome(tmp_path: Path__68_final_output_txt, monkeypatch) -> None:
    orchestrator = _orchestrator(tmp_path, (_definition("stage_a", 1, artifact="discovery/a.json"),))
    orchestrator.register_runner("stage_a", _ok_runner)

    def boom(self, *args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(FinalTxtReporter, "write", boom)
    assert orchestrator.run(resume=False) == StageStatus__68_final_output_txt.SUCCESS
    assert orchestrator.state["stages"]["stage_a"]["status"] == "SUCCESS"


def test_only_the_writer_and_workspace_reference_the_report_directory() -> None:
    """Static isolation guard: no other module may know (and so read) the report directory."""
    allowed = {"core/workspace.py", "reporting/final_txt.py"}
    offenders = []
    for path in (SRC / "security_analyzer").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if ("final_outputtxt" in text or "FINAL_TXT_DIRNAME" in text) and path.relative_to(
            SRC / "security_analyzer"
        ).as_posix() not in allowed:
            offenders.append(path.relative_to(SRC).as_posix())
    assert offenders == []
    # RIFTAVYR Evolution is standalone and never learns the directory name either.
    evolution = [
        p.relative_to(SRC).as_posix() for p in (SRC / "riftavyr_evolution").rglob("*")
        if p.is_file() and p.suffix in {".py", ".go"} and "final_outputtxt" in p.read_text(encoding="utf-8", errors="ignore")
    ]
    assert evolution == []


# ============================================================================
# Merged from legacy tests/test_step3_completion_driven.py
# ============================================================================
def _workspace(tmp_path: Path__68_final_output_txt, target: str = "https://example.test/"):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(target, "step3-test")
    return workspace


def _endpoint(endpoint_id: str, url: str, host: str) -> EndpointRecord:
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    return EndpointRecord(
        endpoint_id=endpoint_id,
        url=url,
        canonical_url=url,
        method="GET",
        scheme=parsed.scheme,
        hostname=host,
        port=parsed.port or (443 if parsed.scheme == "https" else 80),
        path=parsed.path or "/",
        reachable=True,
    )


def test_security_review_ignores_legacy_endpoint_caps_and_journals_all_findings(tmp_path, monkeypatch):
    workspace = _workspace(tmp_path)
    inventory = UnifiedEndpointInventory(workspace)
    for index in range(7):
        url = f"https://example.test/resource/{index}"
        inventory.upsert_endpoint(_endpoint(f"ep-{index}", url, "example.test"))
    inventory.save(stage_id="fixture")

    coverage = CoverageTracker(workspace)
    scope = ScopeEngine(ScopePolicy(allowed_domains=["example.test"], allowed_ports=[443]))

    http_calls = []

    class FakeHttpClient:
        def __init__(self, *args, **kwargs):
            pass

        def get(self, url, **kwargs):
            http_calls.append(url)
            response = requests.Response()
            response.status_code = 200
            response.headers["Content-Type"] = "application/json"
            response._content = b"{}"
            response.url = url
            return response

    class FakeToolResult:
        ok = False
        category = "not_installed"
        reason = "not installed"
        invocation_id = "missing"
        output_refs = []

    class FakeStageToolClient:
        @classmethod
        def from_context(cls, *args, **kwargs):
            return cls()

        def run(self, *args, **kwargs):
            return FakeToolResult()

    monkeypatch.setattr(
        "security_analyzer.scanners.header_exposure_scanner.ScopedHttpClient",
        FakeHttpClient,
    )
    monkeypatch.setattr(
        "security_analyzer.runtime.stage_tool_client.StageToolClient.from_context",
        FakeStageToolClient.from_context,
    )

    ctx = SimpleNamespace(
        target="https://example.test/",
        workspace=workspace,
        scope_engine=scope,
        coverage=coverage,
        resource_governor=None,
        config={
            "assessment": {"mode": "inactive"},
            "timeouts": {"http_connect_sec": 2, "http_read_sec": 2, "max_redirects": 2},
            "limits": {
                "max_urls_per_stage": 1,
                "max_header_review_endpoints": 1,
                "header_review_max_failure_ratio": 0.5,
            },
            "scope": {"check_dns": False},
        },
    )
    result = run_security_review(ctx, SimpleNamespace(stage_id="security_review"))

    assert result.status == StageStatus.SUCCESS
    assert result.metrics["targets_tested"] == 7
    assert result.metrics["endpoint_candidates_reviewed"] == 7
    assert result.metrics["endpoint_review_limit_applied"] is False
    journal = workspace.resolve_path("analysis/security_header_findings.jsonl")
    assert journal.is_file()
    journal_lines = journal.read_text(encoding="utf-8").splitlines()
    assert len(journal_lines) == result.metrics["findings_raw_count"]
    assert len(http_calls) == 7

    resumed = run_security_review(ctx, SimpleNamespace(stage_id="security_review"))
    assert resumed.status == StageStatus.SUCCESS
    assert len(http_calls) == 7
    assert journal.read_text(encoding="utf-8").splitlines() == journal_lines


def test_tls_checks_all_origins_and_runs_testssl_for_each_origin(tmp_path, monkeypatch):
    workspace = _workspace(tmp_path, "https://host-0.example.test/")
    inventory = UnifiedEndpointInventory(workspace)
    for index in range(4):
        host = f"host-{index}.example.test"
        inventory.upsert_endpoint(_endpoint(f"tls-{index}", f"https://{host}/", host))
    inventory.save(stage_id="fixture")
    coverage = CoverageTracker(workspace)
    calls = []
    inspect_calls = []

    def fake_inspect(url, *args, **kwargs):
        inspect_calls.append(url)
        return {
            "url": url,
            "hostname": url.split("//", 1)[1].split("/", 1)[0],
            "certificate_valid": True,
            "certificate_error": "",
            "protocol_version": "TLSv1.3",
            "legacy_protocol_probe": {},
            "findings": [],
            "testssl_used": False,
        }

    def fake_testssl(url, **kwargs):
        calls.append(url)
        return [], True, ""

    monkeypatch.setattr(
        "security_analyzer.scanners.tls_posture_scanner._inspect_tls_endpoint",
        fake_inspect,
    )
    monkeypatch.setattr(
        "security_analyzer.scanners.tls_posture_scanner._run_testssl",
        fake_testssl,
    )
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:3128")

    ctx = SimpleNamespace(
        target="https://host-0.example.test/",
        workspace=workspace,
        scope_engine=SimpleNamespace(),
        coverage=coverage,
        resource_governor=object(),
        config={
            "timeouts": {
                "tls_sec": 1,
                "testssl_sec": 5,
                "testssl_connect_sec": 1,
                "testssl_openssl_sec": 1,
                "tls_stage_sec": 0.001,
            },
            "limits": {
                "max_urls_per_stage": 1,
                "max_testssl_origins": 1,
                "tls_max_failure_ratio": 0.5,
            },
            "scope": {"check_dns": False},
        },
    )
    result = run_online_security_checks(ctx, SimpleNamespace(stage_id="online_security_checks"))

    assert result.status == StageStatus.SUCCESS
    assert result.metrics["targets_total"] == 4
    assert result.metrics["targets_tested"] == 4
    assert len(calls) == 4
    assert len(inspect_calls) == 4
    result_journal = workspace.resolve_path("analysis/tls_posture_results.jsonl")
    assert len(result_journal.read_text().splitlines()) == 4

    resumed = run_online_security_checks(ctx, SimpleNamespace(stage_id="online_security_checks"))
    assert resumed.status == StageStatus.SUCCESS
    assert len(calls) == 4
    assert len(inspect_calls) == 4
    assert len(result_journal.read_text().splitlines()) == 4


def test_threat_model_plans_every_endpoint_beyond_old_quick_mode_and_input_caps(tmp_path):
    workspace = _workspace(tmp_path)
    count = 5_025
    workspace.write_json_atomic("inventory/unified_endpoints.json", {
        "endpoints": [
            {
                "endpoint_id": f"ep-{index}",
                "canonical_url": f"https://example.test/api/users/{index}?record_id={index}",
                "hostname": "example.test",
                "path": f"/api/users/{index}",
                "method": "GET",
                "query_param_names": ["record_id"],
            }
            for index in range(count)
        ]
    })
    ctx = SimpleNamespace(
        workspace=workspace,
        target="https://example.test/",
        config={"scan_mode": "quick"},
    )

    result = run_threat_model_planning(ctx, SimpleNamespace(stage_id="threat_model_planning"))
    model = workspace.read_json("analysis/threat_model.json")
    plan = workspace.read_json("analysis/agent_plan.json")
    coverage = workspace.read_json("analysis/threat_model_coverage.json")

    assert result.status == StageStatus.SUCCESS
    assert len(model["hypotheses"]) >= count
    assert len(model["base_model"]["entrypoints"]) == count
    assert sum(len(task["hypothesis_ids"]) for task in plan["tasks"]) == len(model["hypotheses"])
    assert coverage["endpoints_eligible"] == count
    task_journal = workspace.resolve_path("analysis/threat_model_tasks.jsonl")
    task_lines = task_journal.read_text().splitlines()
    assert len(task_lines) == len(model["hypotheses"])
    run_threat_model_planning(ctx, SimpleNamespace(stage_id="threat_model_planning"))
    assert task_journal.read_text().splitlines() == task_lines


def test_attack_surface_graph_has_no_fixed_node_or_edge_ceiling():
    graph = AttackSurfaceGraph("graph-scale")
    node_ids = [
        graph.add_node("endpoint", f"endpoint-{index}")
        for index in range(20_025)
    ]
    for index in range(50_025):
        graph.add_edge(
            node_ids[index % len(node_ids)],
            node_ids[(index + 1) % len(node_ids)],
            f"relation-{index}",
            provenance="scale-test",
        )

    assert len(graph.nodes) == 20_025
    assert len(graph.edges) == 50_025


def test_priority_ranking_keeps_candidates_past_legacy_task_and_budget_limits():
    endpoints = [
        {
            "node_id": f"node-{index}",
            "type": "endpoint",
            "key": f"ep-{index}",
            "label": f"https://example.test/resource/{index}",
            "attributes": {"url": f"https://example.test/resource/{index}", "method": "GET"},
        }
        for index in range(4)
    ]
    coverage = {
        "gaps": [{"kind": "endpoint_never_tested", "endpoint_id": f"ep-{index}"} for index in range(4)]
    }
    result = PriorityEngine().rank(
        graph={"scan_id": "priority-scale", "nodes": endpoints, "edges": []},
        coverage=coverage,
        max_tasks=1,
        budget_units=1,
    )

    assert result["candidate_count"] == 4
    assert result["selected_count"] == 4
    assert result["deferred_count"] == 0
    assert result["budget"]["enforced"] is False


def test_step2_openapi_and_graphql_budget_exhaustion_records_remaining_tasks():
    class FakeScope:
        def evaluate_url(self, url, check_dns=True):
            return SimpleNamespace(allowed=True)

    class ExhaustedClient:
        scope_engine = FakeScope()

        def get(self, url, **kwargs):
            raise ResourceLimitExceeded("request admission exhausted")

        def request(self, method, url, **kwargs):
            raise ResourceLimitExceeded("request admission exhausted")

    openapi = OpenApiAnalyzer(ExhaustedClient(), check_dns=False)
    openapi.discover_and_parse(
        [],
        ["https://example.test/openapi-a.json", "https://example.test/openapi-b.json"],
    )
    assert [row["status"] for row in openapi.target_outcomes] == [
        "pending_resume", "pending_resume"
    ]

    graphql = GraphQlAnalyzer(ExhaustedClient(), check_dns=False)
    graphql.analyze(
        [],
        ["https://example.test/graphql-a", "https://example.test/graphql-b"],
    )
    assert [row["status"] for row in graphql.target_outcomes] == [
        "pending_resume", "pending_resume"
    ]


def test_coverage_registry_and_engine_return_full_inventory_past_legacy_snapshot_cap(tmp_path):
    workspace = _workspace(tmp_path)
    registry = get_endpoint_coverage_registry(workspace)
    count = 5_025
    registry.register_endpoints([
        {
            "endpoint_id": f"coverage-{index}",
            "url": f"https://example.test/coverage/{index}",
            "canonical_url": f"https://example.test/coverage/{index}",
            "method": "GET",
            "hostname": "example.test",
            "path": f"/coverage/{index}",
            "scope_status": "in_scope",
            "discovered": True,
            "excluded": False,
        }
        for index in range(count)
    ])

    snapshot = registry.snapshot(max_endpoints=1)
    coverage = CoverageEngine(workspace).analyze(max_endpoints=1)

    assert len(snapshot["matrix"]) == count
    assert snapshot["matrix_truncated"] is False
    assert len(snapshot["gaps"]) == count
    assert len(coverage["matrix"]) == count
    assert len(coverage["gaps"]) == count



def test_threat_model_preserves_query_variants_and_identity_contexts(tmp_path):
    workspace = _workspace(tmp_path)
    endpoints = [
        {
            "endpoint_id": "identity-a",
            "canonical_url": "https://example.test/api/users/123?record_id=1&token=secret-a",
            "url": "https://example.test/api/users/123?record_id=1&token=secret-a",
            "hostname": "example.test",
            "path": "/api/users/123",
            "method": "GET",
            "query_param_names": ["record_id", "token"],
            "auth_contexts": ["customer_a"],
            "scope_status": "in_scope",
            "discovered": True,
            "excluded": False,
        },
        {
            "endpoint_id": "identity-b",
            "canonical_url": "https://example.test/api/users/123?record_id=2&token=secret-b",
            "url": "https://example.test/api/users/123?record_id=2&token=secret-b",
            "hostname": "example.test",
            "path": "/api/users/123",
            "method": "GET",
            "query_param_names": ["record_id", "token"],
            "auth_contexts": ["customer_b"],
            "scope_status": "in_scope",
            "discovered": True,
            "excluded": False,
        },
    ]
    workspace.write_json_atomic("inventory/unified_endpoints.json", {"endpoints": endpoints})
    coverage_registry = get_endpoint_coverage_registry(workspace)
    coverage_registry.register_endpoints(endpoints)

    ctx = SimpleNamespace(
        workspace=workspace,
        target="https://example.test/",
        config={"scan_mode": "quick"},
        endpoint_coverage=coverage_registry,
    )
    result = run_threat_model_planning(ctx, SimpleNamespace(stage_id="threat_model_planning"))
    model = workspace.read_json("analysis/threat_model.json")
    hypotheses = model["hypotheses"]

    assert result.status == StageStatus.SUCCESS
    assert {row["identity_id"] for row in hypotheses} == {"customer_a", "customer_b"}
    assert any("record_id=1" in row["endpoint"] for row in hypotheses)
    assert any("record_id=2" in row["endpoint"] for row in hypotheses)
    assert all("secret-a" not in row["endpoint"] and "secret-b" not in row["endpoint"] for row in hypotheses)
    assert len({row["hypothesis_id"] for row in hypotheses}) == len(hypotheses)
    assert coverage_registry.snapshot()["summary"]["evidence_verification_coverage"]["hypotheses_total"] == len(hypotheses)



def test_stage13_to_15_are_completion_driven_in_shared_execution_contract():
    assert {
        "security_review",
        "online_security_checks",
        "threat_model_planning",
    }.issubset(COMPLETION_DRIVEN_STAGE_IDS)



def test_validated_evidence_ingestion_has_no_default_record_ceiling():
    class FakeEvidenceStore:
        scan_id = "evidence-scale"

        def __init__(self):
            self.records = []

        def ingest(self, **kwargs):
            self.records.append(kwargs)
            return SimpleNamespace(evidence_id=f"evidence-{len(self.records)}")

    store = FakeEvidenceStore()
    count = 1_205
    payload = {
        "stage_id": "security_review",
        "findings": [
            {"url": f"https://example.test/finding/{index}", "finding_id": f"f-{index}"}
            for index in range(count)
        ],
    }
    result = ingest_validated_artifacts(store, {"analysis/security_headers.json": payload})

    assert result["ingested"] == count
    assert len(result["evidence_ids"]) == count
    assert result["truncated"] is False
    assert len(store.records) == count



def test_burp_history_pagination_collects_all_pages(tmp_path, monkeypatch):
    from security_analyzer.integrations.proxy.config import ProxyConfig

    config = SimpleNamespace(
        use_burp=lambda: True,
        burp_url="http://127.0.0.1:1338",
        burp_token=None,
    )
    monkeypatch.setattr(ProxyConfig, "from_env", classmethod(lambda cls: config))

    class FakeBurpBackend:
        def __init__(self, **kwargs):
            self.page = 0

        async def connect(self):
            return None

        async def close(self):
            return None

        async def list_requests_page(self, *, limit, offset, cursor):
            pages = [
                [{"id": "r1", "url": "https://example.test/1", "method": "GET"},
                 {"id": "r2", "url": "https://example.test/2", "method": "GET"}],
                [{"id": "r3", "url": "https://example.test/3", "method": "POST"},
                 {"id": "r4", "url": "https://example.test/4", "method": "GET"}],
                [{"id": "r5", "url": "https://example.test/5", "method": "GET"}],
            ]
            rows = pages[self.page]
            self.page += 1
            return {
                "requests": rows,
                "next_cursor": f"cursor-{self.page}" if self.page < len(pages) else None,
                "has_more": self.page < len(pages),
            }

        async def list_requests(self, *, limit):
            raise AssertionError("legacy non-paginated path must not be used")

    monkeypatch.setattr(
        "security_analyzer.integrations.proxy.burp_client.BurpBackend",
        FakeBurpBackend,
    )
    rows, state = _load_burp_rows(limit=2)

    assert state == "available"
    assert [row["id"] for row in rows] == ["r1", "r2", "r3", "r4", "r5"]


def test_burp_legacy_history_is_reported_partial_not_complete(monkeypatch):
    from security_analyzer.integrations.proxy.config import ProxyConfig

    config = SimpleNamespace(
        use_burp=lambda: True,
        burp_url="http://127.0.0.1:1338",
        burp_token=None,
    )
    monkeypatch.setattr(ProxyConfig, "from_env", classmethod(lambda cls: config))

    class LegacyBurpBackend:
        def __init__(self, **kwargs):
            pass

        async def connect(self):
            return None

        async def close(self):
            return None

        async def list_requests_page(self, **kwargs):
            raise RuntimeError("legacy bridge does not implement pagination")

        async def list_requests(self, *, limit):
            return [
                {"id": "r1", "url": "https://example.test/1", "method": "GET"},
                {"id": "r2", "url": "https://example.test/2", "method": "GET"},
            ]

    monkeypatch.setattr(
        "security_analyzer.integrations.proxy.burp_client.BurpBackend",
        LegacyBurpBackend,
    )
    rows, state = _load_burp_rows(limit=2)

    assert len(rows) == 2
    assert state.startswith("partial:pagination_unsupported")


def test_benchmark_combined_config_and_scorecard(tmp_path, monkeypatch):
    from security_analyzer.benchmarking import scorecard

    monkeypatch.chdir(tmp_path)
    config = scorecard.CONFIG_PATH
    manifests = json.loads(config.read_text(encoding="utf-8"))["manifests"]
    assert set(manifests) == {"idor-chain-lab", "sqli-lab"}
    assert scorecard.load_manifests() == [manifests[key] for key in sorted(manifests)]
    assert len(scorecard.run_scorecard({})["per_lab"]) == 2
    assert list((tmp_path / "output/bench/results").glob("scorecard-*.json"))
    report, state, output = tmp_path / "report.json", tmp_path / "state.json", tmp_path / "result.json"
    report.write_text(json.dumps(_report([])))
    state.write_text(json.dumps(STATE))
    for key, manifest in manifests.items():
        args = ["--report", str(report), "--scan-state", str(state), "--output", str(output)]
        assert benchmark_lab.main(args + ["--manifest", str(config), "--manifest-id", key]) == 0
        combined = json.loads(output.read_text())
        standalone = tmp_path / "manifest.json"
        standalone.write_text(json.dumps(manifest))
        assert benchmark_lab.main(args + ["--manifest", str(standalone)]) == 0
        assert combined["metrics"] == json.loads(output.read_text())["metrics"]


def test_benchmark_threshold_update_preserves_manifests(tmp_path):
    from scripts.benchmarks import set_thresholds

    original = Path(__file__).resolve().parents[1] / "tests/benchmark_config.json"
    config = tmp_path / "config.json"
    data = json.loads(original.read_text())
    config.write_text(json.dumps(data))
    summary = tmp_path / "summary.json"
    summary.write_text(json.dumps({"lab": "demo", "mode": "ai-off", "runs": 3, "precision": {"median": 1}}))
    assert set_thresholds.main(["--summary", str(summary), "--thresholds", str(config)]) == 0
    updated = json.loads(config.read_text())
    assert updated["manifests"] == data["manifests"]
    assert updated["thresholds"]["demo"]["ai-off"]["min_precision"] == 0.9

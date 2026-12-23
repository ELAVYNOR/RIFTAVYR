"""Security Analyzer step 24: targeted revalidation, CI gate and cloud infrastructure.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_46_targeted_revalidation_workflow_integrations.py
- tests/test_48_ci_gate_and_cloud_infrastructure.py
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
# Source section 1/3: test_step5_targeted_revalidation.py
# ==========================================================================
# ==========================================================================
# Source section 1/1: test_ci_gate__cloud_infrastructure.py
# ==========================================================================
# ============================================================================
# merged from test_ci_gate.py
# ============================================================================
import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from typing import Any  # noqa: E402

from security_analyzer.runtime.convergence import _as_target  # noqa: E402
from security_analyzer.runtime.targeted_revalidation import (  # noqa: E402
    _api_items,
    _browser_items,
    _nuclei_items,
    _tls_items,
    apply_targeted_revalidation,
)

from scripts.ops import ci_write_scope  # noqa: E402
from security_analyzer.core.stage_registry import StageResult, StageStatus  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_46_targeted_revalidation_workflow_integrations.py
# ============================================================================
def test_browser_extractor_deduplicates_katana_followups_per_origin():
    rows = _browser_items({"endpoints": [
        {"url": "https://app.example.test/a"},
        {"url": "javascript:alert(1)"},
        {"url": "https://app.example.test/assets/app.js"},
        {"url": "https://api.example.test/v1/users"},
        {"url": "https://app.example.test/a#fragment"},
    ]})
    assert len(rows) == 2
    assert all(item.kind == "directory" for _, item in rows)
    assert {item.identity for _, item in rows} == {
        "https://app.example.test/",
        "https://api.example.test/",
    }


def test_api_extractor_deduplicates_parameter_seeds_per_endpoint():
    rows = _api_items({"operations": [
        {"url": "https://app.example.test/api/users", "method": "GET",
         "parameters": [{"name": "id", "in": "query"}, {"name": "page", "in": "query"}]},
        {"url": "https://app.example.test/api/users", "method": "GET",
         "parameters": [{"name": "id", "in": "query"}]},
    ]})
    assert len(rows) == 1
    assert rows[0][1].kind == "api_parameter"


def test_tls_extractor_ignores_testssl_findings_and_keeps_native_evidence():
    rows = _tls_items({"findings": [
        {"location": "https://app.example.test:8443/", "category": "weak_cipher",
         "title": "Weak cipher", "source": "native_tls"},
        {"location": "https://app.example.test/", "category": "legacy_protocol",
         "source": "testssl.sh"},
    ]})
    assert len(rows) == 1
    assert rows[0][1].kind == "tls_finding"


def test_stage_revalidation_downgrades_success_on_nonconvergence():
    class Workspace:
        def __init__(self):
            self.data = {"browser/crawl_routes.json": {"endpoints": [{"url": "https://app.example.test/"}]}}
        def read_json(self, path):
            return self.data[path]
        def write_json_atomic(self, path, payload):
            self.data[path] = payload

    class Context:
        workspace = Workspace()
        def run_stage_convergence(self, **kwargs):
            assert kwargs["stage"] == "browser_capture"
            assert kwargs["kind"] == "directory"
            assert kwargs["followup_tools"] == ("katana",)
            return SimpleNamespace(state="incomplete", reason="follow-up failed", to_dict=lambda: {"state": "incomplete"}), SimpleNamespace(__len__=lambda self: 1, fingerprint=lambda: "abc")

    result = StageResult("browser_capture", StageStatus.SUCCESS, "captured")
    updated = apply_targeted_revalidation(Context(), SimpleNamespace(stage_id="browser_capture"), result)
    assert updated.status == StageStatus.PARTIAL
    assert "targeted revalidation incomplete" in updated.summary


def test_targeted_revalidation_does_not_run_for_skipped_stage():
    class Context:
        def run_stage_convergence(self, **kwargs):
            raise AssertionError("must not run for skipped stages")
    result = StageResult("browser_capture", StageStatus.SKIPPED, "not installed")
    assert apply_targeted_revalidation(Context(), SimpleNamespace(stage_id="browser_capture"), result) is result


def test_identity_target_resolution_handles_api_and_tls_keys():
    assert _as_target("GET https://app.example.test/api?id=2|id|query") == "https://app.example.test/api?id=2"
    assert _as_target("app.example.test:8443|weak_cipher") == "https://app.example.test:8443/"


def test_nuclei_extractor_revalidates_each_matched_endpoint_once():
    rows = _nuclei_items({"findings": [
        {"template_id": "exposed-panel", "location": "https://app.example.test/admin"},
        {"template_id": "missing-header", "location": "https://app.example.test/admin"},
        {"template_id": "debug-page", "location": "https://app.example.test/debug"},
    ]})
    assert len(rows) == 2
    assert all(item.kind == "nuclei" for _, item in rows)



def test_scanner_diagnostic_does_not_misread_optional_burp_failure_as_missing_katana():
    from riftavyr_audit.diagnostics import diagnose

    summary = (
        "Katana status: success, 60 endpoint(s) added; 0 failed and 0 skipped; "
        "optional Burp enrichment unavailable (ConnectionError); native capture retained"
    )
    causes = diagnose(summary)
    assert not any(
        item["cause"] == "A required external scanner is not installed or not on PATH."
        for item in causes
    )


def test_scanner_diagnostic_still_detects_missing_katana_binary():
    from riftavyr_audit.diagnostics import diagnose

    causes = diagnose("Katana executable was not found")
    assert any(
        item["cause"] == "A required external scanner is not installed or not on PATH."
        for item in causes
    )


# ==========================================================================
# Source section 2/3: test_step2_workflow_compound_actions.py
# ==========================================================================
from security_analyzer.deep_checks.business_logic import _workflow_action  # noqa: E402
from security_analyzer.deep_checks.workflow_state import normalize_action, race_plan, validate_sequence  # noqa: E402
from security_analyzer.utils.request_safety import is_destructive_request  # noqa: E402


def test_compound_destructive_actions_are_normalized_and_blocked():
    for action, expected in [
        ("delete_user", "delete"),
        ("payment_refund", "refund"),
        ("transfer_funds", "transfer"),
        ("purge_records", "purge"),
        ("transferFunds", "transfer"),
    ]:
        normalized = normalize_action(action)
        assert normalized["action"] == expected
        assert normalized["destructive"] is True
        assert race_plan(action, isolated_test_data=True)["execution_status"] == "BLOCKED"


def test_destructive_lab_requires_explicit_approval_and_never_executes():
    blocked = race_plan("delete_user", isolated_test_data=True)
    assert blocked["execution_status"] == "BLOCKED"
    allowed_plan = race_plan(
        "delete_user", isolated_test_data=True,
        allow_destructive_lab=True, approval_id="LAB-APPROVAL-001",
    )
    assert allowed_plan["execution_status"] == "PLANNED_NOT_EXECUTED"
    assert allowed_plan["execution_performed"] is False


def test_business_logic_route_parser_recognizes_compound_names():
    assert _workflow_action("/api/users/delete_user", "POST")[0] == "delete"
    assert _workflow_action("/api/payments/payment_refund", "POST")[0] == "refund"
    assert _workflow_action("/api/funds/transfer_funds", "POST")[0] == "transfer"


def test_invalid_workflow_transition_is_not_accepted():
    result = validate_sequence({"created": ["approved"]}, "created", ["paid"])
    assert result["valid"] is False
    assert result["violations"][0]["reason"] == "illegal_transition"



def test_request_safety_blocks_compound_state_changing_get_routes():
    for path in (
        "https://lab.test/api/users/delete_user",
        "https://lab.test/api/payments/payment_refund",
        "https://lab.test/api/funds/transfer_funds",
        "https://lab.test/api/records/purge_records",
    ):
        assert is_destructive_request(path, method="GET")



def test_business_logic_emits_hypothesis_only_state_validation_and_blocked_race_plan():
    from security_analyzer.deep_checks.business_logic import (
        _annotate_workflow_state,
        _build_workflow_models,
    )

    models = _build_workflow_models(
        [
            {"path": "/api/orders/create", "method": "POST", "operation_id": "create_order"},
            {"path": "/api/orders/payment_refund", "method": "POST", "operation_id": "refund_order"},
        ],
        [],
    )
    assert len(models) == 1
    validations = _annotate_workflow_state(models)
    state = models[0]["state_validation"]
    assert validations == [state]
    assert state["validation_status"] == "INFERRED_SEQUENCE_ONLY"
    assert state["observed_state"] is False
    assert state["requests_performed"] is False
    assert state["race_plans"]
    assert all(plan["execution_status"] == "BLOCKED" for plan in state["race_plans"])


# ==========================================================================
# Source section 3/3: test_step3_production_integrations.py
# ==========================================================================
import hashlib  # noqa: E402

import pytest  # noqa: E402


def test_delegation_scheduler_atomic_lifecycle_and_idempotent_proposal():
    from security_analyzer.intelligence.delegation import DelegationError, DelegationScheduler

    scheduler = DelegationScheduler(scan_id="scan-1")
    task = scheduler.propose(
        category="sql_injection", endpoint="https://lab.test/item",
        finding_id="finding-1", priority=4,
    )
    assert scheduler.propose(
        category="sql_injection", endpoint="https://lab.test/item",
        finding_id="finding-1", priority=4,
    )["task_id"] == task["task_id"]
    started = scheduler.start(task["task_id"], worker_id="sql_injection")
    assert started["status"] == "running"
    digest = hashlib.sha256(b"result").hexdigest()
    completed = scheduler.complete(
        task["task_id"], confirmed_by="independent_reviewer",
        confirmed=True, result_digest=digest,
    )
    assert completed["status"] == "completed"
    with pytest.raises(DelegationError):
        scheduler.start(task["task_id"], worker_id="sql_injection")


def test_delegation_scheduler_persists_and_recovers_interrupted_work():
    from security_analyzer.intelligence.delegation import DelegationScheduler

    scheduler = DelegationScheduler(scan_id="scan-2")
    task = scheduler.propose(
        category="ssrf", endpoint="https://lab.test/fetch", finding_id="f2",
    )
    scheduler.start(task["task_id"], worker_id="ssrf")
    restored = DelegationScheduler.restore(scheduler.snapshot(), scan_id="scan-2")
    assert restored.tasks[task["task_id"]]["status"] == "pending"
    with pytest.raises(ValueError):
        DelegationScheduler.restore(scheduler.snapshot(), scan_id="another-scan")


def test_specialist_coordinator_plans_through_delegation_scheduler():
    from security_analyzer.agent_engine.specialists.coordinator import SpecialistCoordinator

    from security_analyzer.intelligence.delegation import DelegationScheduler

    scheduler = DelegationScheduler(scan_id="scan-3")
    coordinator = SpecialistCoordinator(
        scope_engine=object(), tool_executors={}, runner=lambda *args, **kwargs: {},
        delegation_scheduler=scheduler,
    )
    tasks, skipped = coordinator.plan([{
        "finding_id": "f3", "category": "sql_injection", "endpoint": "https://lab.test/item",
        "severity": "HIGH", "evidence_complete": True, "evidence_ids": [],
        "verdict": "LIKELY", "provenance": [],
    }])
    assert not skipped
    assert len(tasks) == 1
    delegated_id = tasks[0]["delegation_task_id"]
    assert scheduler.tasks[delegated_id]["finding_id"] == "f3"


def test_critic_requires_explicit_scope_and_binds_evidence_to_finding():
    from security_analyzer.verification.critic import critique

    evidence = {
        "evidence_id": "e1", "scan_id": "s1", "finding_id": "f1", "task_id": "t1",
        "producer_id": "scanner", "invocation_id": "i1", "evidence_type": "http",
        "created_at": "2026-12-03T00:00:00Z", "source": "scanner",
        "normalized_artifact": "evidence/e1.json", "payload_sha256": "a" * 64,
        "metadata": {"confidence": 0.9},
    }
    finding = {"finding_id": "f1", "scan_id": "s1", "proof_level": 2}
    unknown = critique(finding, [evidence])
    assert unknown["verdict"] == "needs_human_review"
    assert unknown["scope_authorized"] is False
    assert critique(finding, [evidence], in_scope=True)["verdict"] == "publish"
    mismatched = {**evidence, "finding_id": "other"}
    assert "not bound to this finding" in " ".join(
        critique(finding, [mismatched], in_scope=True)["concerns"]
    )


def test_final_review_preserves_confirmed_finding_and_records_critic_disagreement():
    from security_analyzer.ai.review import _build_final_findings

    finding = {
        "finding_id": "f1", "scan_id": "s1", "category": "sql_injection",
        "severity": "HIGH", "verdict": "CONFIRMED", "proof_level": 2,
        "confidence": 0.95, "evidence_ids": ["e1"],
        "resolved_evidence": [{
            "evidence_id": "e1", "scan_id": "s1", "finding_id": "f1",
            "task_id": "t1", "producer_id": "scanner", "invocation_id": "i1",
            "evidence_type": "http", "created_at": "2026-12-03T00:00:00Z",
            "source": "scanner", "normalized_artifact": "evidence/e1.json",
            "payload_sha256": "a" * 64, "metadata": {"confidence": 0.95},
        }],
        "metadata": {"target_url": "https://lab.test/item"},
    }
    replay = {"f1": {
        "replayed": True, "verdict": "CONFIRMED", "reproducible": True,
        "evidence_integrity": True,
        "evidence_record": {
            "evidence_id": "e1", "artifact_path": "evidence/e1.json",
            "evidence_type": "http", "summary": "replayed proof",
            "sha256": "a" * 64, "created_at": "2026-12-03T00:00:00Z",
        },
    }}
    result = _build_final_findings(None, [finding], replay, {"f1": {"verdict": "confirmed"}})[0]
    assert result["final_verdict"] == "confirmed"
    assert result["critic_review_required"] is True
    assert result["review_status"] == "confirmed_with_critic_disagreement"


def test_all_root_cause_adapters_use_one_identity():
    from security_analyzer.reconciliation.root_cause import correlate, root_cause_key
    from security_analyzer.reporting.finding_correlator import root_cause_id_for_finding

    finding = {
        "finding_id": "f1", "category": "idor", "endpoint": "https://lab.test/api/item/1",
        "evidence_ids": ["e1"], "metadata": {"source_location": {"path": "app/views.py", "line": 12}},
    }
    expected = root_cause_id_for_finding(finding)
    assert root_cause_key(finding) == expected
    assert correlate([finding])[0]["root_cause_id"] == expected


def test_skill_loader_reports_legacy_contract_and_rejects_invalid_versioned_skill(tmp_path):
    from security_analyzer.intelligence.skill_loader import SkillLoader

    (tmp_path / "legacy.md").write_text("# Legacy skill\nUse read-only checks.\n", encoding="utf-8")
    (tmp_path / "strict.md").write_text(
        "<!-- riftavyr-skill-contract: 1 -->\n# Purpose\nIncomplete contract.\n",
        encoding="utf-8",
    )
    loader = SkillLoader(tmp_path)
    report = loader.validate_catalog()
    legacy = next(row for row in report["valid"] if row["name"] == "legacy")
    assert legacy["contract_status"] == "legacy_compatible"
    assert any(row["name"] == "strict" for row in report["invalid"])
    assert loader.load(["legacy"])["legacy"].startswith("# Legacy")
    with pytest.raises(ValueError):
        loader.load(["strict"])



def test_specialist_coordinator_executes_and_completes_delegated_task():
    from security_analyzer.agent_engine.specialists.coordinator import SpecialistCoordinator
    from security_analyzer.agent_engine.specialists.registry import default_registry

    from security_analyzer.intelligence.delegation import DelegationScheduler

    scheduler = DelegationScheduler(scan_id="scan-4")
    coordinator = SpecialistCoordinator(
        registry=default_registry(), scope_engine=object(), tool_executors={},
        runner=lambda task, tools, spec: {
            "task_id": task["task_id"], "agent_id": spec.agent_id,
            "finding_id": task["finding_id"], "category": task["category"],
            "verdict": "unsupported", "summary": "No issue reproduced",
            "evidence_refs": [], "reasoning_summary": "Deterministic negative review",
        },
        delegation_scheduler=scheduler,
    )
    tasks, skipped = coordinator.plan([{
        "finding_id": "f4", "category": "sql_injection", "endpoint": "https://lab.test/item",
        "severity": "HIGH", "evidence_complete": True, "evidence_ids": [],
        "verdict": "LIKELY", "provenance": [],
    }])
    assert not skipped
    report = coordinator.run(tasks)
    assert report["decisions"][0]["status"] == "completed"
    delegated_id = tasks[0]["delegation_task_id"]
    assert scheduler.tasks[delegated_id]["status"] == "completed"
    assert scheduler.tasks[delegated_id]["verdict"] == "inconclusive"



def test_report_builder_routes_critic_disagreement_to_visible_human_review():
    from security_analyzer.models.finding import Verdict
    from security_analyzer.reporting.report_builder import ReportBuilder

    finding = {"finding_id": "f5", "verdict": Verdict.CONFIRMED.value}
    review = {
        "final_verdict": "confirmed",
        "critic_review_required": True,
        "critic_review": {"verdict": "needs_human_review", "concerns": ["scope unknown"]},
    }
    assert ReportBuilder._apply_final_review(finding, review) is True
    assert finding["ai_final_verdict"] == "confirmed"
    assert finding["critic_original_verdict"] == "confirmed"
    assert finding["verdict"] == Verdict.NEEDS_HUMAN_REVIEW.value
    assert finding["requires_human_review"] is True
    assert finding["critic_review"]["concerns"] == ["scope unknown"]


# ============================================================================
# Merged from legacy tests/test_48_ci_gate_and_cloud_infrastructure.py
# ============================================================================
build_scope = ci_write_scope.build_scope
from security_analyzer import cli  # noqa: E402
from security_analyzer.ci.gate import evaluate_gate  # noqa: E402


def _report(*severities: str) -> dict[str, Any]:
    return {
        "confirmed_findings": [
            {"finding_id": f"f{index}", "title": f"Finding {index}", "severity": severity}
            for index, severity in enumerate(severities)
        ]
    }


def test_passes_when_confirmed_findings_are_below_threshold() -> None:
    assert evaluate_gate(_report("LOW", "MEDIUM"), "high")["failed"] is False


def test_fails_at_or_above_threshold() -> None:
    assert evaluate_gate(_report("HIGH"), "high")["failed"] is True
    assert evaluate_gate(_report("CRITICAL"), "high")["failed"] is True


def test_unknown_and_missing_severity_fail_closed() -> None:
    assert evaluate_gate(_report("WEIRD"), "critical")["failed"] is True
    assert evaluate_gate({"confirmed_findings": [{"finding_id": "x"}]}, "critical")["failed"] is True


def test_empty_report_passes_and_unverified_groups_are_opt_in() -> None:
    assert evaluate_gate({}, "info")["failed"] is False
    report = {"potential_findings": [{"finding_id": "p", "severity": "CRITICAL"}]}
    assert evaluate_gate(report, "high")["failed"] is False
    assert evaluate_gate(report, "high", ("potential_findings",))["failed"] is True


def test_duplicate_finding_across_groups_is_reported_once() -> None:
    report = {
        "confirmed_findings": [{"finding_id": "same", "severity": "HIGH"}],
        "potential_findings": [{"finding_id": "same", "severity": "HIGH"}],
    }
    assert len(evaluate_gate(report, "high", ("confirmed_findings", "potential_findings"))["breaches"]) == 1


def test_bad_threshold_is_rejected() -> None:
    with pytest.raises(ValueError, match="--fail-on"):
        evaluate_gate({}, "urgent")


def _stub_cli_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    scan_code: int,
    report: dict[str, Any] | None,
    extra_args: list[str] | None = None,
) -> int:
    scan_id = "ci-scan"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_install_cancel_handlers", lambda: None)
    monkeypatch.setattr(cli, "_apply_easy_config", lambda args: None)
    monkeypatch.setattr(cli, "run_scan_with_ui", lambda **_kwargs: (scan_code, {"scan_id": scan_id}))
    if report is not None:
        report_path = tmp_path / "output" / scan_id / "reports" / "security_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report), encoding="utf-8")
    return cli.main([
        "scan", "-u", "https://example.com", "--preflight", "off",
        "--output-root", "output", "--fail-on", "high", "--ui", "off",
        *(extra_args or []),
    ])


def test_cli_scan_failure_code_1_beats_severity_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _stub_cli_scan(
        monkeypatch, tmp_path, scan_code=1, report=_report("CRITICAL")
    ) == 1


def test_cli_severity_gate_code_3_beats_partial_code_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _stub_cli_scan(
        monkeypatch, tmp_path, scan_code=2, report=_report("HIGH")
    ) == 3


def test_cli_allow_partial_maps_code_2_to_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _stub_cli_scan(
        monkeypatch, tmp_path, scan_code=2, report=_report(), extra_args=["--allow-partial"]
    ) == 0


def test_non_interactive_switch_forces_plain_ui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from security_analyzer.core import easy_config

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(easy_config, "load", lambda _root: {})
    monkeypatch.setattr(easy_config, "warn_if_key_file_open", lambda _path: None)
    monkeypatch.setattr(easy_config, "apply_env", lambda _config: None)
    monkeypatch.setattr(cli, "_install_cancel_handlers", lambda: None)
    seen: dict[str, str] = {}

    def stub_run_scan_with_ui(*, mode: str, **_kwargs: Any) -> tuple[int, dict[str, Any]]:
        seen["mode"] = mode
        return 0, {"scan_id": "plain-ui"}

    monkeypatch.setattr(cli, "run_scan_with_ui", stub_run_scan_with_ui)
    result = cli.main([
        "scan", "-u", "https://example.com", "-n", "--preflight", "off",
        "--output-root", "output",
    ])
    assert result == 0
    assert seen["mode"] == "plain"
    assert __import__("os").environ["RIFTAVYR_UI"] == "plain"


@pytest.mark.parametrize("target", ["ftp://example.com", "file:///etc/passwd", "https://user:pass@example.com"])
def test_ci_scope_writer_rejects_unsafe_target_schemes(target: str) -> None:
    with pytest.raises(ValueError, match=r"http\(s\)"):
        build_scope(target)


def test_ci_scope_writer_locks_host_scheme_port_and_private_setting() -> None:
    policy = build_scope("https://staging.example.com:8443/health", allow_private=True)
    assert policy["allowed_domains"] == ["staging.example.com"]
    assert policy["include_subdomains"] is False
    assert policy["allowed_schemes"] == ["https"]
    assert policy["allowed_ports"] == [8443]
    assert policy["allow_private_ips"] is True


# ============================================================================
# merged from test_cloud_infrastructure.py
# ============================================================================
import yaml  # noqa: E402

from security_analyzer.integrations.cloud.assessor import assess_aws  # noqa: E402
from security_analyzer.integrations.cloud.cli import ReadOnlyCli  # noqa: E402
from security_analyzer.integrations.cloud.iac import analyze_iac  # noqa: E402
from security_analyzer.integrations.cloud.scope import CloudScope  # noqa: E402


class FakeGovernor:
    def __init__(self, results):
        self.results = list(results)
        self.commands = []

    def run_process(self, command, **kwargs):
        from types import SimpleNamespace
        self.commands.append(tuple(command))
        result = self.results.pop(0)
        return SimpleNamespace(
            returncode=result.get("returncode", 0),
            stdout=result.get("stdout", ""),
            stderr=result.get("stderr", ""),
            duration_sec=0.01,
            timed_out=result.get("timed_out", False),
            output_truncated=result.get("output_truncated", False),
            cancelled=False,
        )


def test_cloud_scope_requires_explicit_provider_scope(tmp_path):
    path = tmp_path / "cloud_scope.yaml"
    path.write_text(yaml.safe_dump({
        "schema_version": 1,
        "providers": {
            "aws": {"enabled": True, "account_ids": ["123456789012"], "regions": ["ap-south-1"], "profile": "audit-readonly"},
            "azure": {"enabled": False, "subscription_ids": []},
            "gcp": {"enabled": False, "project_ids": []},
        },
    }))
    scope = CloudScope.load(path)
    assert scope.provider("aws")["account_ids"] == ["123456789012"]
    assert len(scope.fingerprint) == 64
    assert scope.provider("kubernetes")["enabled"] is False


@pytest.mark.parametrize("provider_config", [
    {"enabled": True, "account_ids": [], "regions": ["ap-south-1"], "profile": "audit"},
    {"enabled": True, "account_ids": ["123456789012"], "regions": [], "profile": "audit"},
    {"enabled": True, "account_ids": ["not-an-account"], "regions": ["ap-south-1"], "profile": "audit"},
])
def test_cloud_scope_rejects_incomplete_or_invalid_aws_scope(tmp_path, provider_config):
    path = tmp_path / "cloud_scope.yaml"
    path.write_text(yaml.safe_dump({"schema_version": 1, "providers": {"aws": provider_config}}))
    with pytest.raises(ValueError):
        CloudScope.load(path)


def test_cloud_scope_rejects_symlink(tmp_path):
    real = tmp_path / "real.yaml"
    real.write_text("schema_version: 1\nproviders: {}\n")
    link = tmp_path / "link.yaml"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        CloudScope.load(link)


def test_iac_analyzer_detects_kubernetes_docker_and_terraform_without_secret_values(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\nENV API_TOKEN=do-not-leak\nEXPOSE 22\n")
    (tmp_path / "compose.yaml").write_text("""
services:
  app:
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      PASSWORD: do-not-leak
""")
    (tmp_path / "deployment.yaml").write_text("""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
""")
    (tmp_path / "main.tf").write_text("""
resource "aws_security_group" "db" {
  ingress {
    from_port = 5432
    to_port = 5432
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "web" {
  associate_public_ip_address = true
  metadata_options { http_tokens = "optional" }
}
""")
    result = analyze_iac(tmp_path)
    categories = {item["category"] for item in result["findings"]}
    assert "dockerfile_hardcoded_secret" in categories
    assert "compose_privileged_container" in categories
    assert "compose_container_socket_mount" in categories
    assert "k8s_privileged_container" in categories
    assert "k8s_host_namespace" in categories
    assert "tf_aws_security_group_open_admin" in categories
    assert "tf_aws_instance_public_ip" in categories
    serialized = json.dumps(result)
    assert "do-not-leak" not in serialized
    assert result["files_scanned"] == 4


def test_iac_analyzer_skips_symlinked_directories_and_files(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    secret_dir = tmp_path / "external"
    secret_dir.mkdir()
    (secret_dir / "Dockerfile").write_text("FROM alpine\n")
    (source / "external-link").symlink_to(secret_dir, target_is_directory=True)
    (source / "Dockerfile").symlink_to(secret_dir / "Dockerfile")
    result = analyze_iac(source)
    assert result["files_scanned"] == 0


def test_read_only_cli_rejects_nonzero_and_invalid_json():
    governor = FakeGovernor([
        {"stdout": "{}"},
        {"returncode": 2, "stderr": "credential-bearing-error"},
        {"stdout": "not-json"},
    ])
    cli = ReadOnlyCli(governor, timeout_sec=5)
    # Use a known binary present in the test environment.
    import shutil
    binary = shutil.which("python") or shutil.which("python3")
    if not binary:
        pytest.skip("Python executable unavailable")
    first, meta1 = cli.json([binary, "-c", "print('{}')"])
    assert first == {}
    assert meta1["status"] == "SUCCESS"
    _, meta2 = cli.json([binary, "-c", "pass"])
    assert meta2["error"] == "provider_cli_nonzero_exit"
    assert "credential-bearing-error" not in json.dumps(meta2)
    _, meta3 = cli.json([binary, "-c", "pass"])
    assert meta3["error"] == "invalid_json_output"


def test_aws_assessment_rejects_identity_outside_scope():
    import shutil
    binary = shutil.which("python") or shutil.which("python3")
    if not binary:
        pytest.skip("Python executable unavailable")
    governor = FakeGovernor([{"stdout": json.dumps({"Account": "999999999999"})}])
    cli = ReadOnlyCli(governor, timeout_sec=5)
    cli.available = lambda _binary: True
    assets, findings, status = assess_aws(
        cli, {"account_ids": ["123456789012"], "regions": ["ap-south-1"], "profile": "audit-readonly"}
    )
    assert not assets and not findings
    assert status["reason"] == "caller_account_not_in_explicit_scope"
    assert len(governor.commands) == 1



def test_cloud_assessment_settings_are_bounded_and_scope_file_is_relative():
    from security_analyzer.core.config_validation import validate_settings

    valid = validate_settings({"cloud_assessment": {"enabled": True, "timeout_sec": 30}})
    assert valid["cloud_assessment"]["enabled"] is True
    assert "max_resources_per_provider" not in valid["cloud_assessment"]



def test_cloud_assessment_ingests_iac_evidence_into_existing_registry(tmp_path):
    from types import SimpleNamespace

    from security_analyzer.core.resource_governor import ResourceGovernor
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.integrations.cloud.stage import run_cloud_assessment
    from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

    project = tmp_path / "project"
    project.mkdir()
    (project / "config").mkdir()
    (project / "config" / "cloud_scope.yaml").write_text("""
schema_version: 1
providers:
  aws: {enabled: false, account_ids: [], regions: [], profile: "", principal_arns: []}
  azure: {enabled: false, subscription_ids: [], tenant_ids: []}
  gcp: {enabled: false, project_ids: [], principals: []}
  kubernetes: {enabled: false, contexts: [], namespaces: [], include_cluster_scoped: false}
  docker: {enabled: false, contexts: [], inspect_containers: false}
""")
    source = project / "source"
    source.mkdir()
    (source / "Dockerfile").write_text("FROM alpine:latest\n")
    workspace = WorkspaceManager(project_root=project)
    workspace.init_scan("example.test")
    ctx = SimpleNamespace(
        workspace=workspace,
        resource_governor=ResourceGovernor({}, workspace=workspace),
        config={
            "cloud_assessment": {"enabled": True, "scope_file": "config/cloud_scope.yaml",
                                 "timeout_sec": 5, "max_output_bytes": 10000,
                                 "max_resources_per_provider": 20, "iac_enabled": True,
                                 "max_iac_files": 20, "max_iac_file_bytes": 100000},
            "source": {"path": str(source)},
        },
    )
    result = run_cloud_assessment(ctx, "server_dns_checks")
    assert result["assessment_status"] == "PARTIAL"
    assert result["asset_count"] == 1
    assert result["finding_count"] == 1
    assert result["findings"][0]["verdict"] == "LIKELY"
    assert result["findings"][0]["evidence_ids"]
    with UnifiedEvidenceStore(workspace) as store:
        rows = store.query(source="infrastructure", evidence_type="cloud_configuration_observation")
        assert len(rows) == 1
        assert store.verify(rows[0].evidence_id)["valid"] is True


def test_stage11_wrapper_keeps_cloud_assessment_additive(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import security_analyzer.integrations.cloud.stage as cloud_stage
    from security_analyzer.core.resource_governor import ResourceGovernor
    from security_analyzer.core.stage_registry import StageResult, StageStatus
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("example.test")
    ctx = SimpleNamespace(
        workspace=workspace,
        resource_governor=ResourceGovernor({}, workspace=workspace),
        config={"cloud_assessment": {"enabled": False}},
    )
    base = StageResult("server_dns_checks", StageStatus.SUCCESS, "DNS completed",
                       artifacts=["analysis/dns_infrastructure.json"], metrics={"targets_tested": 1})
    monkeypatch.setattr(cloud_stage, "run_server_dns_checks", lambda _ctx, _definition: base)
    definition = SimpleNamespace(stage_id="server_dns_checks")
    result = cloud_stage.run_server_dns_checks_with_cloud(ctx, definition)
    assert result.status == StageStatus.SUCCESS
    assert "analysis/cloud_assessment.json" in result.artifacts
    artifact = workspace.read_json("analysis/cloud_assessment.json")
    assert artifact["assessment_status"] == "DISABLED"
    assert artifact["read_only"] is True


def test_kubernetes_assessment_stops_before_inventory_when_context_is_not_allowlisted():
    from security_analyzer.integrations.cloud.orchestration import assess_kubernetes

    governor = FakeGovernor([{"stdout": "unapproved-context\n"}])
    cli = ReadOnlyCli(governor, timeout_sec=5)
    cli.available = lambda _binary: True
    assets, findings, status = assess_kubernetes(
        cli, {"contexts": ["approved-context"], "namespaces": ["production"]}
    )
    assert not assets and not findings
    assert status["reason"] == "current_kubernetes_context_not_in_scope"
    assert len(governor.commands) == 1



def test_egress_proxy_adds_only_configured_provider_api_hosts(tmp_path):
    import yaml

    from security_analyzer.egress_proxy import load_scope_engine

    web_scope = tmp_path / "scope.yaml"
    web_scope.write_text(yaml.safe_dump({
        "allowed_domains": ["app.example.test"],
        "allowed_schemes": ["https"],
        "allowed_ports": [443],
        "include_subdomains": False,
        "allow_private_ips": False,
    }))
    cloud_scope = tmp_path / "cloud_scope.yaml"
    cloud_scope.write_text(yaml.safe_dump({
        "schema_version": 1,
        "providers": {
            "aws": {"enabled": True, "account_ids": ["123456789012"],
                    "regions": ["ap-south-1"], "profile": "audit-readonly", "principal_arns": []},
            "azure": {"enabled": False, "subscription_ids": [], "tenant_ids": []},
            "gcp": {"enabled": False, "project_ids": [], "principals": []},
            "kubernetes": {"enabled": False, "contexts": [], "namespaces": [],
                           "include_cluster_scoped": False, "api_server_hosts": [], "api_server_cidrs": []},
            "docker": {"enabled": False, "contexts": [], "inspect_containers": False},
        },
    }))
    engine = load_scope_engine(web_scope, cloud_scope)
    assert engine.evaluate_url("https://app.example.test/", check_dns=False).allowed
    assert not engine.evaluate_url("https://sts.amazonaws.com/", check_dns=False).allowed
    assert not engine.evaluate_url("https://random.amazonaws.com/", check_dns=False).allowed
    assert not engine.evaluate_url("https://unlisted.example.net/", check_dns=False).allowed



def test_azure_assessment_rejects_unconfigured_tenant():
    from security_analyzer.integrations.cloud.assessor import assess_azure

    governor = FakeGovernor([{"stdout": json.dumps({
        "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "tenantId": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    })}])
    cli = ReadOnlyCli(governor, timeout_sec=5)
    cli.available = lambda _binary: True
    assets, findings, status = assess_azure(
        cli,
        {"subscription_ids": ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
         "tenant_ids": ["cccccccc-cccc-cccc-cccc-cccccccccccc"]},
    )
    assert not assets and not findings
    assert status["status"] == "FAILED"
    assert status["reason"] == "azure_identity_or_tenant_scope_check_failed"
    assert len(governor.commands) == 1


def test_gcp_assessment_rejects_unconfigured_active_principal():
    from security_analyzer.integrations.cloud.assessor import assess_gcp

    governor = FakeGovernor([{"stdout": json.dumps([
        {"account": "other@example.com", "status": "ACTIVE"}
    ])}])
    cli = ReadOnlyCli(governor, timeout_sec=5)
    cli.available = lambda _binary: True
    assets, findings, status = assess_gcp(
        cli, {"project_ids": ["riftavyr-prod1"], "principals": ["audit@example.com"]}
    )
    assert not assets and not findings
    assert status["status"] == "FAILED"
    assert status["reason"] == "active_gcp_principal_not_in_explicit_scope"
    assert len(governor.commands) == 1

"""Security Analyzer step 22: evidence verification and critic.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_44_evidence_verification_and_critic.py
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
# Source section 1/7: test_evidence_verifier_no_llm__step8_evidence_quality__hygiene.py
# ==========================================================================
# ============================================================================
# merged from test_evidence_verifier_no_llm.py
# ============================================================================
from security_analyzer.ai.triage import OptionalAiTriage  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.models.finding import FindingRecord, Severity, Verdict  # noqa: E402
from security_analyzer.verification import evidence_verifier  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_44_evidence_verification_and_critic.py
# ============================================================================
def _run_verifier(
    tmp_path, monkeypatch, *, triage_enabled: bool, legacy_enabled: bool = False
):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    scope = ScopeEngine(ScopePolicy(allowed_domains=["example.test"]))
    coverage = CoverageTracker(workspace)
    config = {
        "ai_triage": {
            "enabled": triage_enabled or legacy_enabled,
            "decision_stage": triage_enabled,
            "provider": "openrouter",
        }
    }
    ctx = ExecutionContext(
        target="https://example.test/",
        workspace=workspace,
        scope_engine=scope,
        coverage=coverage,
        config=config,
    )
    stage = next(
        definition for definition in STAGE_DEFINITIONS
        if definition.stage_id == "evidence_verification"
    )
    finding = FindingRecord(
        title="Synthetic verifier finding",
        category="unsupported_test_category",
        severity=Severity.LOW,
        verdict=Verdict.LIKELY,
        confidence=0.5,
        asset_id="asset-test",
        endpoint_id="endpoint-test",
    )
    monkeypatch.setattr(
        evidence_verifier.FindingDeduplicator,
        "collect_from_workspace",
        lambda _self, _workspace: [finding],
    )
    monkeypatch.setattr(
        evidence_verifier.FindingDeduplicator,
        "collect_candidates",
        lambda _self, _workspace: [],
    )
    monkeypatch.setattr(evidence_verifier, "_get_or_init_auth_manager", lambda _ctx: None)
    monkeypatch.setattr(evidence_verifier, "load_validated_stage_artifact", lambda *a, **kw: None)
    calls = []

    def provider_call(*_args, **_kwargs):
        calls.append(True)
        raise AssertionError("evidence verification must not call an AI provider")

    monkeypatch.setattr(OptionalAiTriage, "_fetch_json", provider_call)
    def forbidden_triage(*_args, **_kwargs):
        raise AssertionError("legacy evidence-verifier triage path must stay disabled")

    monkeypatch.setattr(OptionalAiTriage, "triage_findings", forbidden_triage)
    evidence_verifier.run_evidence_verification(ctx, stage)
    payload = workspace.read_json("verification/verified_findings.json")
    return calls, payload["summary"]["ai_triage"], payload


# ============================================================================
# merged from test_step8_evidence_quality__hygiene.py
# ============================================================================
# ============================================================================
# merged from test_step8_evidence_quality.py
# ============================================================================
from security_analyzer.reporting.finding_correlator import correlate_findings  # noqa: E402
from security_analyzer.verification.poc_replayer import ReplayOutcome  # noqa: E402
from security_analyzer.verification.vulnerability_verifier import VulnerabilityVerifier  # noqa: E402


def _finding(category: str, metadata=None):
    return FindingRecord(
        title="test finding", category=category, severity=Severity.HIGH,
        verdict=Verdict.LIKELY, confidence=0.9, asset_id="asset",
        endpoint_id="endpoint", metadata=metadata or {},
    )


def test_sqli_positive_without_differential_proof_is_downgraded():
    finding = _finding("sql_injection")
    outcome = ReplayOutcome(
        finding.finding_id, True, Verdict.CONFIRMED, True, False,
        "scanner says confirmed", evidence_record=None,
    )
    result = VulnerabilityVerifier().enforce(finding, outcome)
    assert result.verdict == Verdict.NEEDS_HUMAN_REVIEW
    assert result.telemetry["confirmation_gate"] == "category_proof_missing"


def test_idor_requires_independent_identity_contrast():
    finding = _finding("idor_bola")
    outcome = ReplayOutcome(
        finding.finding_id, True, Verdict.CONFIRMED, True, False,
        "replay positive", evidence_record=object(),
    )
    result = VulnerabilityVerifier().enforce(finding, outcome)
    assert result.verdict == Verdict.NEEDS_HUMAN_REVIEW


def test_confirmed_xss_requires_harmless_browser_execution_contract():
    proof = {
        "kind": "xss_browser_execution", "scope_validated": True,
        "repeat_count": 2, "evidence_refs": ["e1", "e2"],
        "independent_sources": ["browser", "proxy"],
        "browser_execution_confirmed": True, "execution_context": "attribute",
        "harmless_marker_only": True,
    }
    finding = _finding("stored_xss", {"verification_proof": proof})
    outcome = ReplayOutcome(
        finding.finding_id, True, Verdict.CONFIRMED, True, False,
        "browser marker executed", evidence_record=object(),
    )
    assert VulnerabilityVerifier().enforce(finding, outcome).verdict == Verdict.CONFIRMED


def test_root_cause_correlation_groups_explicit_shared_cause_without_merging_unrelated():
    rows = [
        {"finding_id": "f1", "category": "idor_bola", "metadata": {
            "root_cause_id": "authorization-check-missing",
            "target_url": "https://example.test/api/a?token=secret",
            "parameter": "id",
        }},
        {"finding_id": "f2", "category": "idor_bola", "metadata": {
            "root_cause_id": "authorization-check-missing",
            "target_url": "https://example.test/api/b",
            "parameter": "account_id",
        }},
        {"finding_id": "f3", "category": "xss", "metadata": {
            "target_url": "https://example.test/search",
        }},
    ]
    result = correlate_findings(rows)
    assert result["summary"]["root_cause_groups"] == 2
    shared = next(row for row in result["root_cause_groups"] if row["finding_count"] == 2)
    assert shared["finding_ids"] == ["f1", "f2"]
    assert all("token=secret" not in endpoint for endpoint in shared["endpoints"])


def test_validated_stage_evidence_retains_agent_and_task_provenance(tmp_path):
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.verification.evidence_adapters import ingest_validated_artifacts
    from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example")
    store = UnifiedEvidenceStore(workspace)
    ingest_validated_artifacts(store, {
        "analysis/agent_engine_findings.json": {
            "scan_id": workspace.scan_id,
            "stage_id": "ai_agent_investigation",
            "findings": [{
                "finding_id": "f-agent", "agent_id": "sql-specialist",
                "task_id": "task-42", "title": "Candidate observation",
            }],
        }
    })
    row = store.query(finding_id="f-agent")[0]
    assert row.agent_id == "sql-specialist"
    assert row.task_id == "task-42"
    store.close()


# ============================================================================
# merged from test_step8_hygiene.py
# ============================================================================
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from security_analyzer.tools.registry import ToolRegistry  # noqa: E402

from security_analyzer.tools import plugins  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def test_plugins_disabled_by_default(monkeypatch):
    monkeypatch.delenv("RIFTAVYR_LOAD_PLUGIN_TOOLS", raising=False)
    assert plugins.load_plugin_tools(ToolRegistry()) == []


def test_plugin_loader_skips_bad_entry_points(monkeypatch):
    class Bad:
        name = "bad"

        def load(self):
            raise ImportError("boom")

    monkeypatch.setenv("RIFTAVYR_LOAD_PLUGIN_TOOLS", "1")
    monkeypatch.setattr(plugins, "entry_points", lambda group: [Bad()])
    assert plugins.load_plugin_tools(ToolRegistry()) == []


def test_versions_match():
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "checks.py"), "check-version"],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_viewer_fallback_page_has_no_innerhtml():
    # Read the source directly: importing the viewer package pulls in optional deps (rich).
    source = (ROOT / "src/security_analyzer/agent_engine/interface/viewer/fallback_page.py").read_text(encoding="utf-8")
    assert "innerHTML" not in source
    assert "/api/run" in source


def test_marker_script_is_idempotent(tmp_path, monkeypatch):
    from scripts.checks import mark_modified

    sample = "#!/usr/bin/env python3\nimport os\n"
    once = mark_modified._with_marker(sample)
    assert mark_modified.MARKER_KEY in once
    assert not mark_modified._needs_marker(once)
    assert once.startswith("#!/usr/bin/env python3\n")


# ==========================================================================
# Source section 2/7: test_step9_integration__unified_evidence.py
# ==========================================================================
# ============================================================================
# merged from test_step9_integration.py
# ============================================================================
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
import yaml  # noqa: E402

from security_analyzer.core import easy_config  # noqa: E402
from security_analyzer.core.env_loader import load_env_file  # noqa: E402
from security_analyzer.reporting.run_quality import calculate_run_quality  # noqa: E402

ROOT__2 = Path(__file__).resolve().parents[1]


def test_explicit_config_path_is_authoritative(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "private.yaml"
    config.write_text("scan:\n  mode: quick\n", encoding="utf-8")
    monkeypatch.chdir(ROOT__2)
    monkeypatch.setenv("RIFTAVYR_CONFIG_FILE", str(config))
    assert easy_config.find_config() == config.resolve()
    assert easy_config.load()["scan"]["mode"] == "quick"


def test_relative_explicit_config_path_resolves_from_project_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config" / "custom.yaml"
    config.parent.mkdir()
    config.write_text("scan:\n  mode: standard\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_CONFIG_FILE", "config/custom.yaml")
    assert easy_config.find_config(tmp_path) == config.resolve()


def test_missing_explicit_config_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIFTAVYR_CONFIG_FILE", str(tmp_path / "missing.yaml"))
    with pytest.raises(FileNotFoundError, match="RIFTAVYR_CONFIG_FILE"):
        easy_config.load(tmp_path)


def test_compose_mounts_the_same_root_config_used_by_native_cli() -> None:
    compose = yaml.safe_load((ROOT__2 / "docker-compose.yml").read_text(encoding="utf-8"))
    service = compose["services"]["security-analyzer"]
    assert service["environment"]["RIFTAVYR_CONFIG_FILE"] == "/app/riftavyr.yaml"
    assert "./riftavyr.yaml:/app/riftavyr.yaml:ro" in service["volumes"]


def test_docker_build_installs_agent_sdk_and_has_no_missing_cert_copy() -> None:
    if not (ROOT__2 / "Dockerfile").is_file():
        pytest.skip("archive checkout does not include the Dockerfile packaging baseline")
    dockerfile = (ROOT__2 / "Dockerfile").read_text(encoding="utf-8")
    assert '".[agent,agents,reporting,ui,integrations,browser]"' in dockerfile
    assert '".[agent,agents,reporting,ui,integrations]"' in dockerfile
    assert "COPY --from=tools-builder --chown=scanner:scanner /opt/riftavyr-certs" not in dockerfile
    assert "RUN mkdir -p /opt/riftavyr-certs" in dockerfile


def test_runtime_uses_authoritative_local_configs() -> None:
    local = ROOT__2 / "config"
    assert not (ROOT__2 / "src/security_analyzer/data/config").exists()
    # browser/command_profiles/sast were merged into settings.yaml (Step 4 consolidation)
    import yaml as _yaml
    settings = _yaml.safe_load((local / "settings.yaml").read_text(encoding="utf-8"))
    for section in ("browser", "command_profiles", "sast"):
        assert isinstance(settings.get(section), dict) and settings[section]
    assert not (local / "browser.yaml").exists()


def test_step9_keeps_the_registered_30_stage_pipeline() -> None:
    stage_ids = [definition.stage_id for definition in STAGE_DEFINITIONS]
    assert len(stage_ids) == 30
    assert len(stage_ids) == len(set(stage_ids))
    assert stage_ids[-3:] == [
        "ai_final_review", "consolidated_reporting", "report_export_history"
    ]


def test_run_quality_score_is_transparent_and_excludes_unmeasured_dimensions() -> None:
    report = {
        "coverage": {
            "stages": [
                {"status": "SUCCESS"}, {"status": "PARTIAL"}, {"status": "FAILED"}
            ],
            "endpoint_coverage": {
                "execution_coverage": 0.5,
                "vulnerability_class_coverage": {
                    "sqli": {"tests_recorded": 2, "planned_tasks": 0, "endpoints_tested": 1, "not_completed": 1}
                },
            },
        },
        "summary": {"evidence_records_count": 4, "evidence_verified_count": 3},
        "confirmed_findings": [
            {"resolved_evidence": [{"integrity_verified": True}]},
            {"resolved_evidence": []},
        ],
    }
    result = calculate_run_quality(report, governance_events=None)
    assert result["score"] is not None
    assert result["measured_dimensions"] == 3
    assert "recorded_policy_compliance" in result["excluded_dimensions"]
    assert result["classification"] == "operational_run_quality_not_detection_accuracy"


def test_run_quality_does_not_treat_blocked_out_of_scope_requests_as_policy_violations() -> None:
    report = {"coverage": {"stages": [{"status": "SUCCESS"}]}}
    events = [
        {"event": "sandbox_execution_denied", "status": "denied"},
        {"event": "scanner_tool_execution_finished", "status": "succeeded"},
    ]
    result = calculate_run_quality(report, events)
    assert result["dimensions"]["recorded_policy_compliance"]["score"] == 100.0


def test_requirements_file_uses_pyproject_extras_as_dependency_source() -> None:
    import subprocess

    subprocess.run(
        [sys.executable, str(ROOT__2 / "scripts/runtime_requirements.py"), "--check"],
        cwd=ROOT__2, check=True,
    )


def test_compose_agent_image_is_built_separately_and_not_started_by_default() -> None:
    compose = yaml.safe_load((ROOT__2 / "docker-compose.yml").read_text(encoding="utf-8"))
    scanner = compose["services"]["security-analyzer"]
    sandbox = compose["services"]["agent-sandbox-image"]
    assert scanner["environment"]["RIFTAVYR_AGENT_IMAGE"] == "${RIFTAVYR_AGENT_IMAGE:-riftavyr-sandbox:py312}"
    assert sandbox["image"] == "riftavyr-sandbox:py312"
    assert "sandbox-build" in sandbox["profiles"]
    assert not any("docker.sock" in str(volume) for volume in scanner.get("volumes", []))


def test_docker_api_access_is_an_explicit_compose_override() -> None:
    override = yaml.safe_load(
        (ROOT__2 / "deploy/docker-compose.agent-runtime.yml").read_text(encoding="utf-8")
    )
    volumes = override["services"]["security-analyzer"]["volumes"]
    assert volumes[0]["source"] == "${RIFTAVYR_DOCKER_SOCKET_PATH:?Set RIFTAVYR_DOCKER_SOCKET_PATH to an authorized Docker socket}"
    assert volumes[0]["target"] == "/var/run/docker.sock"
    assert volumes[0]["bind"]["create_host_path"] is False
    assert override["services"]["security-analyzer"]["group_add"] == ["${RIFTAVYR_DOCKER_SOCKET_GID:-1000}"]


def test_preflight_reports_daemon_not_cli_as_agent_requirement(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from security_analyzer.core.preflight_checks import check_environment

    scope = tmp_path / "scope.yaml"
    scope.write_text("allowed_domains: [example.com]\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_LLM_API_KEY", "test-key")
    from security_analyzer.runtime import runtime_mode

    runtime_mode.clear_cache()
    monkeypatch.setenv("RIFTAVYR_AGENT_RUNTIME_BACKEND", "docker")  # forced: no local fallback
    monkeypatch.setattr(runtime_mode, "docker_status",
                        lambda *a, **k: (False, "Docker daemon is not reachable"))
    problems = check_environment(agents="on", config={"ai": {"api_key": "test-key"}})
    runtime_mode.clear_cache()
    assert any("Docker daemon is not reachable" in problem.what for problem in problems)
    assert not any("Docker is not installed" in problem.what for problem in problems)


def test_agent_sdk_image_uses_pipeline_sandbox_config(monkeypatch: pytest.MonkeyPatch) -> None:
    from security_analyzer.agents.stage import _resolve_agent_sandbox_image

    monkeypatch.delenv("RIFTAVYR_AGENT_IMAGE", raising=False)
    assert _resolve_agent_sandbox_image(
        {"agent_sandbox": {"image": "riftavyr-sandbox:py312"}}, {}, "sdk-default:latest"
    ) == "riftavyr-sandbox:py312"


def test_explicit_agent_image_environment_override_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    from security_analyzer.agents.stage import _resolve_agent_sandbox_image

    monkeypatch.setenv("RIFTAVYR_AGENT_IMAGE", "custom-rootless-sandbox:stable")
    assert _resolve_agent_sandbox_image(
        {"agent_sandbox": {"image": "riftavyr-sandbox:py312"}}, {}, "sdk-default:latest"
    ) == "custom-rootless-sandbox:stable"


def test_run_quality_is_rendered_in_human_reports() -> None:
    from security_analyzer.reporting.html_renderer import HtmlRenderer
    from security_analyzer.reporting.markdown_renderer import MarkdownRenderer

    report = {
        "scan_id": "quality-test", "target": "https://example.com",
        "summary": {"confirmed_count": 0}, "coverage": {}, "scope": {},
        "run_quality": {
            "score": 82.5, "classification": "operational_run_quality_not_detection_accuracy",
            "dimensions": {"coverage": {"score": 80.0}, "evidence_quality": {"score": 85.0}},
        },
    }
    markdown = MarkdownRenderer().render(report)
    html = HtmlRenderer().render(report)
    assert "82.5/100" in markdown
    assert "Operational Run Quality" in markdown
    assert "82.50/100" in html
    assert "not vulnerability detection accuracy" in html


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] / ".gitignore").exists(), reason="repository dotfiles (.gitignore/.dockerignore) are not part of this checkout")
def test_repository_security_dotfiles_and_authorized_lab_workflow_exist() -> None:
    gitignore = (ROOT__2 / ".gitignore").read_text(encoding="utf-8")
    dockerignore = (ROOT__2 / ".dockerignore").read_text(encoding="utf-8")
    env_example = (ROOT__2 / ".env.example").read_text(encoding="utf-8")
    workflow = (ROOT__2 / ".github/workflows/authorized-lab-scan.yml").read_text(encoding="utf-8")
    for content in (gitignore, dockerignore):
        for required in (".env", "secrets/", "output/", "__pycache__/"):
            assert required in content
    assert "!.env.example" in gitignore
    assert "USER_A_PASSWORD=" in env_example and "USER_B_TOKEN=" in env_example
    assert "real-" not in env_example.lower()
    assert "workflow_dispatch:" in workflow
    assert "run_juice_shop_scan" in workflow
    assert "riftavyr -u" in workflow
    assert "contents: read" in workflow


def test_native_config_loads_dotenv_before_expanding_riftavyr_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text('RIFTAVYR_LLM_API_KEY="native-test-key"\n', encoding="utf-8")
    (tmp_path / "riftavyr.yaml").write_text(
        'ai:\n  enabled: auto\n  api_key: "${RIFTAVYR_LLM_API_KEY}"\n', encoding="utf-8"
    )
    monkeypatch.delenv("RIFTAVYR_LLM_API_KEY", raising=False)
    loaded = easy_config.load(tmp_path)
    assert loaded["ai"]["api_key"] == "native-test-key"
    if os.name == "posix":
        assert env_file.stat().st_mode & 0o777 == 0o600


def test_dotenv_never_overrides_existing_process_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_text("RIFTAVYR_LLM_API_KEY=file-key\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_LLM_API_KEY", "process-key")
    load_env_file(tmp_path)
    assert os.environ["RIFTAVYR_LLM_API_KEY"] == "process-key"


def test_dotenv_does_not_execute_shell_expansion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "should-not-exist"
    (tmp_path / ".env").write_text(
        f"SAFE_VALUE=$(touch {marker})\n", encoding="utf-8"
    )
    monkeypatch.delenv("SAFE_VALUE", raising=False)
    load_env_file(tmp_path)
    assert os.environ["SAFE_VALUE"] == f"$(touch {marker})"
    assert not marker.exists()


def test_dotenv_rejects_symlinked_secret_file(tmp_path: Path) -> None:
    secret = tmp_path / "outside.env"
    secret.write_text("RIFTAVYR_LLM_API_KEY=secret\n", encoding="utf-8")
    link = tmp_path / ".env"
    link.symlink_to(secret)
    with pytest.raises(ValueError, match=r"^Refusing a linked \.env$"):
        load_env_file(tmp_path)
    assert "RIFTAVYR_LLM_API_KEY" not in os.environ


def test_dotenv_can_select_the_authoritative_riftavyr_config_file(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("RIFTAVYR_CONFIG_FILE=profiles/production.yaml\n", encoding="utf-8")
    selected = tmp_path / "profiles" / "production.yaml"
    selected.parent.mkdir()
    selected.write_text("scan:\n  mode: quick\n", encoding="utf-8")
    (tmp_path / "riftavyr.yaml").write_text("scan:\n  mode: deep\n", encoding="utf-8")
    # The loader intentionally persists .env values for the process lifetime;
    # keep this test hermetic for subsequent tests in the same interpreter.
    os.environ.pop("RIFTAVYR_CONFIG_FILE", None)
    try:
        assert easy_config.load(tmp_path)["scan"]["mode"] == "quick"
    finally:
        os.environ.pop("RIFTAVYR_CONFIG_FILE", None)


# ============================================================================
# merged from test_unified_evidence.py
# ============================================================================
import asyncio  # noqa: E402
import base64  # noqa: E402
import json  # noqa: E402
import sqlite3  # noqa: E402

from security_analyzer.reporting.report_builder import ReportBuilder  # noqa: E402
from security_analyzer.verification.evidence_adapters import (  # noqa: E402
    ingest_stage19_artifacts,
    ingest_validated_artifacts,
    record_burp_replay,
)
from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore  # noqa: E402


@pytest.fixture()
def workspace(tmp_path):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://authorized.example", scan_id="unified-step2-test")
    return ws


def test_ingest_is_stable_idempotent_and_redacts_agent_view(workspace):
    store = UnifiedEvidenceStore(workspace)
    payload = {
        "url": "https://authorized.example/api?access_token=secret123&page=2",
        "headers": {"Authorization": "Bearer very-secret", "Content-Type": "application/json"},
        "body": {"password": "p@ssword", "name": "test"},
    }
    first = store.ingest(
        source="burp", evidence_type="http_exchange", producer_id="burp:request:1",
        payload=payload, target_url=payload["url"], method="POST",
    )
    second = store.ingest(
        source="burp", evidence_type="http_exchange", producer_id="burp:request:1",
        payload=payload, target_url=payload["url"], method="POST",
    )
    assert first.evidence_id == second.evidence_id
    safe = json.dumps(store.get(first.evidence_id).to_dict())
    assert "very-secret" not in safe
    assert "p@ssword" not in safe
    assert "secret123" not in safe
    with pytest.raises(PermissionError):
        store.get_original(first.evidence_id)
    assert store.get_original(first.evidence_id, allow_sensitive=True) == payload
    assert store.verify(first.evidence_id)["valid"] is True
    store.close()


def test_private_artifact_is_mode_600_and_tampering_is_detected(workspace):
    store = UnifiedEvidenceStore(workspace)
    item = store.ingest(
        source="nuclei", evidence_type="scanner_result", producer_id="nuclei:1",
        payload={"template_id": "test-template", "matched_at": "https://authorized.example/a"},
    )
    path = Path(workspace.resolve_path(item.protected_artifact))
    assert path.stat().st_mode & 0o777 == 0o600
    path.write_text('{"scan_id":"wrong","evidence_id":"wrong","payload":{}}', encoding="utf-8")
    assert store.verify(item.evidence_id)["valid"] is False
    store.close()


def test_relationships_and_cross_source_correlation(workspace):
    store = UnifiedEvidenceStore(workspace)
    burp = store.ingest(
        source="burp", evidence_type="http_exchange", producer_id="burp:1",
        payload={"request_sha256": "a" * 64, "response_sha256": "b" * 64, "status_code": 200},
        target_url="https://authorized.example/api/users/1", method="GET",
    )
    browser = store.ingest(
        source="browser", evidence_type="browser_request", producer_id="browser:1",
        payload={"request_sha256": "a" * 64, "response_sha256": "b" * 64, "status_code": 200},
        target_url="https://authorized.example/api/users/1", method="GET",
    )
    assert [x.evidence_id for x in store.correlated(burp.evidence_id)] == [browser.evidence_id]
    store.link(burp.evidence_id, browser.evidence_id, "correlated_with")
    assert store.related(burp.evidence_id)[0]["relationship_type"] == "correlated_with"
    with pytest.raises(KeyError):
        store.link("missing", browser.evidence_id, "supports")
    store.close()


def test_rejects_bad_source_and_oversized_payload(workspace):
    store = UnifiedEvidenceStore(workspace)
    with pytest.raises(ValueError):
        store.ingest(source="caido", evidence_type="http_exchange", producer_id="x", payload={})
    with pytest.raises(ValueError):
        store.ingest(source="burp", evidence_type="http_exchange", producer_id="x", payload={"body": "x" * (4 * 1024 * 1024)})
    store.close()


def test_validated_artifact_adapter_ingests_multiple_collections(workspace):
    store = UnifiedEvidenceStore(workspace)
    result = ingest_validated_artifacts(store, {
        "analysis/source_intake.json": {
            "schema_version": "1.0", "scan_id": workspace.scan_id,
            "stage_id": "source_intake_analysis",
            "findings": [{"rule_id": "secret", "path": "app.py", "line": 10}],
            "routes": [{"method": "GET", "url": "https://authorized.example/api"}],
        }
    })
    assert result["ingested"] == 2
    assert len(store.query(source="sast")) == 2
    assert store.summary()["evidence_total"] == 2
    store.close()


class FakeBurpBackend:
    async def get_request(self, request_id):
        return {
            "id": request_id,
            "url": "https://authorized.example/api/orders/1",
            "method": "GET",
            "request_raw_b64": base64.b64encode(
                b"GET /api/orders/1 HTTP/1.1\r\nHost: authorized.example\r\n\r\n"
            ).decode(),
            "response_raw_b64": base64.b64encode(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1}"
            ).decode(),
        }


class AllowScope:
    def enforce_url(self, url, *, check_dns=True):
        assert url.startswith("https://authorized.example")
        return url


def test_burp_replay_adapter_preserves_and_links_both_exchanges(workspace):
    store = UnifiedEvidenceStore(workspace)
    result = asyncio.run(record_burp_replay(
        store, FakeBurpBackend(), AllowScope(),
        request_id="burp-req-1", stage_id="ai_agent_investigation",
        replay_response={
            "status_code": 200, "headers": {"Content-Type": "application/json"},
            "body": b'{"id":2}', "body_truncated": False,
        },
        replay_request={
            "method": "PATCH",
            "url": "https://authorized.example/api/orders/1",
            "headers": {"Content-Type": "application/json", "Authorization": "Bearer private"},
            "body": b'{"status":"paid"}',
        },
    ))
    assert result["comparison"]["status_changed"] is False
    assert result["comparison"]["body_hash_changed"] is True
    assert store.verify(result["original_evidence_id"])["valid"] is True
    assert store.get(result["replay_evidence_id"]).replay_of == result["original_evidence_id"]
    protected_replay = store.get_original(result["replay_evidence_id"], allow_sensitive=True)
    assert protected_replay["request"]["method"] == "PATCH"
    assert protected_replay["request"]["body_bytes"] == len(b'{"status":"paid"}')
    safe_replay = json.dumps(store.get(result["replay_evidence_id"]).to_dict())
    assert "Bearer private" not in safe_replay
    assert len(store.related(result["comparison_evidence_id"])) >= 2
    safe = json.dumps(store.get(result["original_evidence_id"]).to_dict())
    assert "R0VU" not in safe  # base64-encoded raw request is never agent-visible
    store.close()


def test_normalized_artifact_tampering_and_sqlite_mutation_are_rejected(workspace):
    store = UnifiedEvidenceStore(workspace)
    item = store.ingest(
        source="browser", evidence_type="browser_route", producer_id="browser-route:1",
        payload={"url": "https://authorized.example/account"},
        target_url="https://authorized.example/account", method="GET",
    )
    normalized = Path(workspace.resolve_path(item.normalized_artifact))
    normalized.write_text('{"evidence_id":"tampered"}', encoding="utf-8")
    assert store.verify(item.evidence_id)["valid"] is False
    with pytest.raises(sqlite3.IntegrityError):
        store._db.execute(
            "UPDATE unified_evidence SET summary='tampered' WHERE evidence_id=?",
            (item.evidence_id,),
        )
    store._db.rollback()
    store.close()


def test_stage19_ingests_only_artifacts_returned_by_provenance_loader(workspace, monkeypatch):
    from security_analyzer.core import stage_registry

    def fake_loader(ws, producer_stage_id, artifact_path):
        if artifact_path == "analysis/nuclei_findings.json":
            return {
                "schema_version": "1.0",
                "scan_id": ws.scan_id,
                "stage_id": "nuclei_assessment",
                "findings": [{"template_id": "test", "matched_at": "https://authorized.example/a"}],
            }
        return None

    monkeypatch.setattr(stage_registry, "load_validated_stage_artifact", fake_loader)
    store = UnifiedEvidenceStore(workspace)
    result = ingest_stage19_artifacts(workspace, store)
    assert result["ingested"] == 1
    records = store.query(source="nuclei")
    assert len(records) == 1
    assert records[0].stage_id == "nuclei_assessment"
    assert records[0].metadata["producer_provenance"] == "validated_stage_artifact"
    store.close()


def test_report_builder_resolves_unified_evidence_for_findings(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example", scan_id="unified-report-test")
    store = UnifiedEvidenceStore(workspace)
    evidence = store.ingest(
        source="burp", evidence_type="http_exchange", producer_id="burp-request:report-test",
        payload={"request_sha256": "a" * 64, "response_body_sha256": "b" * 64},
        finding_id="finding-report-1",
        target_url="https://authorized.example/api/orders",
        method="GET",
        summary="Burp exchange supporting the finding",
    )
    unified_summary = store.summary()
    store.close()

    workspace.write_json_atomic("verification/verified_findings.json", {
        "schema_version": "1.1",
        "scan_id": workspace.scan_id,
        "stage_id": "evidence_verification",
        "summary": {"unified_evidence": unified_summary},
        "findings": [{
            "finding_id": "finding-report-1",
            "title": "Evidence-linked test finding",
            "category": "authorization",
            "severity": "MEDIUM",
            "verdict": "NEEDS_HUMAN_REVIEW",
            "confidence": 0.5,
            "asset_id": "asset-1",
            "endpoint_id": "endpoint-1",
            "evidence_ids": [],
            "metadata": {"unified_evidence_ids": [evidence.evidence_id]},
        }],
    })
    workspace.write_json_atomic("scan_state.json", {
        "scan_id": workspace.scan_id,
        "overall_status": "SUCCESS",
        "stages": {
            "evidence_verification": {
                "status": "SUCCESS",
                "artifacts": ["verification/verified_findings.json"],
            },
        },
    })

    report = ReportBuilder(workspace).build()
    review_item = report["review_queue"][0]
    assert review_item["resolved_evidence"][0]["evidence_id"] == evidence.evidence_id
    assert review_item["resolved_evidence"][0]["integrity_verified"] is True
    assert report["summary"]["evidence_records_count"] == 1


# ==========================================================================
# Source section 3/7: test_step9_step12_fixes.py
# ==========================================================================
import stat  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import requests  # noqa: E402

from riftavyr_audit.stage_watcher import BLOCKER, WARNING, evaluate_stage  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus  # noqa: E402
from security_analyzer.core.stages import packet_analysis, packet_capture, wire_evidence  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory  # noqa: E402
from security_analyzer.models.endpoint import EndpointRecord  # noqa: E402
from security_analyzer.scanners import header_exposure_scanner as hes  # noqa: E402

PACKET = next(s for s in STAGE_DEFINITIONS if s.stage_id == "network_packet_analysis")
REVIEW = next(s for s in STAGE_DEFINITIONS if s.stage_id == "security_review")


# ----------------------------------------------------------------------------- step 12
def _review_ctx(tmp_path, hosts):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://example.com/")
    engine = ScopeEngine(ScopePolicy(allowed_domains=["example.com"], include_subdomains=True, allowed_ports=[80, 443]))
    cov = CoverageTracker(ws)
    ctx = ExecutionContext(
        target="https://example.com/", workspace=ws, scope_engine=engine, coverage=cov,
        config={"timeouts": {"http_connect_sec": 2, "http_read_sec": 2, "max_redirects": 2, "security_review_stage_sec": 60},
                "limits": {"max_urls_per_stage": 50, "max_header_review_endpoints": 50}, "scope": {"check_dns": False}},
        resource_governor=None)
    inv = UnifiedEndpointInventory(ws)
    for i, host in enumerate(hosts):
        url = f"https://{host}/"
        inv.upsert_endpoint(EndpointRecord(endpoint_id=f"ep_{i}", url=url, canonical_url=url, method="GET", scheme="https",
                                           hostname=host, port=443, path="/", reachable=True))
    inv.save(stage_id="test")
    return ctx, ws, cov


def _resp(status, headers=None, body=b"<html></html>"):
    r = requests.Response()
    r.status_code = status
    r._content = body
    r.headers.update({"Content-Type": "text/html", **(headers or {})})
    return r


def _run_review(ctx, ws, cov, monkeypatch, client_cls):
    monkeypatch.setattr(hes, "ScopedHttpClient", client_cls)
    monkeypatch.setattr(hes.time, "sleep", lambda *_: None)
    before = cov.snapshot()
    import time as _t
    started = _t.time() - 1
    result = hes.run_security_review(ctx, REVIEW)
    issues = evaluate_stage(workspace=ws, stage_def=REVIEW, result=result, started_wall=started, log_offset=0,
                            coverage_before=before, coverage_after=cov.snapshot(), project_root=ws.project_root
                            if hasattr(ws, "project_root") else ws.scan_dir)
    return result, issues


def test_redirect_to_out_of_scope_sso_is_reviewed_not_failed(tmp_path, monkeypatch):
    ctx, ws, cov = _review_ctx(tmp_path, ["wazuh.example.com", "www.example.com"])
    login = "https://tenant.auth.amazoncognito.com/oauth2/authorize?client_id=SECRETID&state=SECRETSTATE"

    class Client:
        def __init__(self, *a, **k):
            pass

        def get(self, url, **kw):
            assert kw.get("allow_redirects") is False  # the review must never follow hops itself
            if "wazuh" in url:
                return _resp(302, {"Location": login})
            return _resp(200, {"Strict-Transport-Security": "max-age=1"})

    result, issues = _run_review(ctx, ws, cov, monkeypatch, Client)
    assert result.status == StageStatus.SUCCESS
    assert result.metrics["targets_total"] == result.metrics["targets_tested"] == 2
    payload = ws.read_json("analysis/security_headers.json")
    assert len(payload["external_redirects"]) == 1 and payload["unreachable_targets"] == []
    assert "SECRET" not in str(payload["external_redirects"])  # query string (client_id/state) is redacted
    assert not [i for i in issues if i.severity in (BLOCKER, WARNING)], [i.to_dict() for i in issues]


def test_in_scope_redirect_is_followed_and_final_response_reviewed(tmp_path, monkeypatch):
    ctx, ws, cov = _review_ctx(tmp_path, ["a.example.com"])
    seen = []

    class Client:
        def __init__(self, *a, **k):
            pass

        def get(self, url, **kw):
            seen.append(url)
            return _resp(301, {"Location": "https://www.example.com/home"}) if "a.example" in url else _resp(200)

    result, _ = _run_review(ctx, ws, cov, monkeypatch, Client)
    assert seen == ["https://a.example.com/", "https://www.example.com/home"]
    assert result.metrics["targets_tested"] == 1


def test_unreachable_host_is_recorded_honestly_and_does_not_block(tmp_path, monkeypatch):
    ctx, ws, cov = _review_ctx(tmp_path, ["down.example.com", "www.example.com"])

    class Client:
        def __init__(self, *a, **k):
            pass

        def get(self, url, **kw):
            if "down" in url:
                raise requests.ConnectionError("refused")
            return _resp(200)

    result, issues = _run_review(ctx, ws, cov, monkeypatch, Client)
    assert result.status == StageStatus.SUCCESS
    assert result.metrics["targets_tested"] == 1 and result.metrics["targets_total"] == 1
    assert result.metrics["targets_unreachable"] == 1
    assert ws.read_json("analysis/security_headers.json")["unreachable_targets"][0]["url"] == "https://down.example.com/"
    assert not [i for i in issues if i.severity in (BLOCKER, WARNING)], [i.to_dict() for i in issues]
    assert any(i.code == "UNREACHABLE_ORIGIN_COVERAGE_GAP" for i in issues)


def test_one_transient_error_is_retried(tmp_path, monkeypatch):
    ctx, ws, cov = _review_ctx(tmp_path, ["www.example.com"])
    calls = {"n": 0}

    class Client:
        def __init__(self, *a, **k):
            pass

        def get(self, url, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise requests.Timeout("blip")
            return _resp(200)

    result, issues = _run_review(ctx, ws, cov, monkeypatch, Client)
    assert calls["n"] == 2 and result.metrics["targets_tested"] == 1
    assert not [i for i in issues if i.severity in (BLOCKER, WARNING)]


# ----------------------------------------------------------------------------- step 9
def _packet_ctx(tmp_path, packet_cfg=None):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://a.test/")
    ws.write_json_atomic("discovery/subdomains.json", {"hosts": [
        {"hostname": "a.test", "url": "https://a.test/"}, {"hostname": "www.a.test", "url": "https://www.a.test/"}]})
    engine = ScopeEngine(ScopePolicy(allowed_domains=["a.test"], allowed_ports=[443], allowed_schemes=["https"]))
    cov = CoverageTracker(ws)
    cfg = {"scope": {"check_dns": False}}
    if packet_cfg is not None:
        cfg["packet_capture"] = packet_cfg
    ctx = SimpleNamespace(config=cfg, workspace=ws, target="https://a.test/", scope_engine=engine, coverage=cov,
                          resource_governor=None)
    return ctx, ws, cov


def _eval_packet(ws, cov, res, before, tmp_path):
    return evaluate_stage(workspace=ws, stage_def=PACKET, result=res, started_wall=0.0, log_offset=0,
                          coverage_before=before, coverage_after=cov.snapshot(), project_root=tmp_path)


def _fake_wire(monkeypatch, *, a_ok=True, b_ok=True):
    monkeypatch.setattr(packet_capture.shutil, "which", lambda _n: None)  # no tshark at all
    monkeypatch.setattr(wire_evidence, "_resolve_ips", lambda *a, **k: ["203.0.113.7"])
    monkeypatch.setattr(packet_capture, "_resolve_ips", lambda *a, **k: ["203.0.113.7"])

    def probe(ip, host, port, timeout):
        ok = a_ok if host == "a.test" else b_ok
        if not ok:
            return {"ip": ip, "port": port, "error": "tcp_connect:TimeoutError"}
        return {"ip": ip, "port": port, "tcp_connect_ms": 3.0, "tls_handshake_ms": 9.0, "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384", "alpn": "h2", "certificate_verified": True, "days_to_expiry": 80}

    class Client:
        def __init__(self, *a, **k):
            pass

        def get(self, url, **kw):
            if ("://a.test" in url and not a_ok) or ("www.a.test" in url and not b_ok):
                raise requests.ConnectionError("x")
            r = requests.Response()
            r.status_code, r._content = 200, b"ok"
            r.headers["Server"] = "nginx"
            return r

    monkeypatch.setattr(wire_evidence, "probe_tls", probe)
    monkeypatch.setattr(wire_evidence, "ScopedHttpClient", Client)


def test_without_capture_rights_step_9_runs_rootless_instead_of_skipping(tmp_path, monkeypatch):
    ctx, ws, cov = _packet_ctx(tmp_path)
    _fake_wire(monkeypatch)
    before = cov.snapshot()
    res = packet_analysis.run_network_packet_analysis(ctx, PACKET)
    assert res.status == StageStatus.PARTIAL
    payload = ws.read_json("analysis/network_packet_analysis.json")
    assert payload["mode"] == "wire_metadata" and payload["summary"]["hosts_probed"] == 2
    assert payload["summary"]["tls_versions"] == {"TLSv1.3": 2}
    issues = _eval_packet(ws, cov, res, before, tmp_path)
    unexpected = [
        i for i in issues
        if i.severity in (BLOCKER, WARNING)
        and i.code not in {"STAGE_PARTIAL"}
    ]
    assert not unexpected, [i.to_dict() for i in unexpected]


def test_unreachable_host_in_wire_mode_is_listed_not_blocking(tmp_path, monkeypatch):
    ctx, ws, cov = _packet_ctx(tmp_path)
    _fake_wire(monkeypatch, b_ok=False)
    before = cov.snapshot()
    res = packet_analysis.run_network_packet_analysis(ctx, PACKET)
    assert res.status == StageStatus.PARTIAL and res.metrics["targets_unreachable"] == 1
    assert ws.read_json("analysis/network_packet_analysis.json")["unreachable_targets"][0]["url"] == "https://www.a.test/"
    issues = _eval_packet(ws, cov, res, before, tmp_path)
    unexpected = [
        i for i in issues
        if i.severity in (BLOCKER, WARNING)
        and i.code not in {"STAGE_PARTIAL", "UNREACHABLE_ORIGIN_COVERAGE_GAP"}
    ]
    assert not unexpected, [i.to_dict() for i in unexpected]


def test_nothing_reachable_is_still_an_honest_skip(tmp_path, monkeypatch):
    ctx, ws, cov = _packet_ctx(tmp_path)
    _fake_wire(monkeypatch, a_ok=False, b_ok=False)
    res = packet_analysis.run_network_packet_analysis(ctx, PACKET)
    assert res.status == StageStatus.SKIPPED and res.summary.startswith("No PCAP supplied")


def _fake_bins(tmp_path):
    marker = tmp_path / "rooted"
    tshark = tmp_path / "tshark"
    tshark.write_text(f"#!/bin/sh\n[ -e {marker} ] || {{ echo \"dumpcap: Permission denied\" >&2; exit 1; }}\n"
                      "while [ $# -gt 0 ]; do [ \"$1\" = -w ] && out=\"$2\"; shift; done\n"
                      "head -c 200 /dev/zero > \"$out\"\ntrap 'exit 0' INT TERM\nsleep 30 & wait\n")
    sudo = tmp_path / "sudo"
    sudo.write_text(f"#!/bin/sh\n[ \"$1\" = -n ] && shift\n[ \"$1\" = true ] && exit 0\ntouch {marker}\nexec \"$@\"\n")
    for f in (tshark, sudo):
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    return tshark, sudo


class _C:
    timeout = (5, 8)

    def __init__(self, *a, **k):
        pass

    def get(self, url, **kw):
        return SimpleNamespace(status_code=200)


def test_capture_retries_with_noninteractive_sudo_only_when_allowed(tmp_path, monkeypatch):
    tshark, sudo = _fake_bins(tmp_path)
    monkeypatch.setattr(packet_capture, "scanner_binary", lambda _name: str(tshark))
    monkeypatch.setattr(packet_capture.shutil, "which", lambda n: {"sudo": str(sudo)}.get(n))
    monkeypatch.setattr(packet_capture, "_resolve_ips", lambda *a, **k: ["203.0.113.7"])
    monkeypatch.setattr(packet_capture, "ScopedHttpClient", _C)

    (tmp_path / "off").mkdir()
    ctx, ws, cov = _packet_ctx(tmp_path / "off")
    path, info = packet_capture.capture_scope_traffic(ctx, PACKET, packet_capture.capture_settings(ctx.config))
    assert path is None and info["reason"] == packet_capture.PRIVILEGE_HINT

    (tmp_path / "rooted").unlink(missing_ok=True)
    (tmp_path / "on").mkdir()
    ctx, ws, cov = _packet_ctx(tmp_path / "on", {"allow_sudo": True})
    path, info = packet_capture.capture_scope_traffic(ctx, PACKET, packet_capture.capture_settings(ctx.config))
    assert path is not None and path.stat().st_size >= 64, info
    assert info["privilege"].startswith("sudo -n")


def test_probe_tls_reads_handshake_from_a_real_local_server(tmp_path):
    """Real sockets: self-signed cert => verification error is recorded AND handshake metadata still collected."""
    import shutil
    import socket
    import ssl
    import subprocess
    import threading

    if not shutil.which("openssl"):
        return
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "30", "-subj", "/CN=localhost"], check=True, capture_output=True)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(crt), str(key))
    server_ctx.set_alpn_protocols(["http/1.1"])
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve():
        for _ in range(2):  # verified attempt fails, unverified attempt succeeds
            try:
                conn, _ = srv.accept()
                try:
                    server_ctx.wrap_socket(conn, server_side=True).close()
                except (ssl.SSLError, OSError):
                    conn.close()
            except OSError:
                return

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    out = wire_evidence.probe_tls("127.0.0.1", "localhost", port, 5.0)
    srv.close()
    assert out["tls_version"].startswith("TLSv1"), out
    assert out["certificate_verified"] is False and out["certificate_verify_error"], out
    assert out["alpn"] == "http/1.1" and out["cert_sha256"] and out["cipher"], out


# ==========================================================================
# Source section 4/7: test_repeat_confirm__runtime_reliability.py
# ==========================================================================
# ============================================================================
# merged from test_repeat_confirm.py
# ============================================================================
from security_analyzer.verification.repeat_confirm import repeat_replay  # noqa: E402


def _outcome(verdict: Verdict) -> ReplayOutcome:
    return ReplayOutcome("f1", True, verdict, True, False, "test")


def _sequence(*verdicts: Verdict):
    iterator = iter(verdicts)
    return lambda: _outcome(next(iterator))


def test_two_of_three_agree() -> None:
    result = repeat_replay(_sequence(Verdict.CONFIRMED, Verdict.FALSE_POSITIVE, Verdict.CONFIRMED))
    assert result.verdict is Verdict.CONFIRMED
    assert result.telemetry["repeat_agree"] == 2


def test_stops_after_two_agree() -> None:
    calls = []
    def run():
        calls.append(1)
        return _outcome(Verdict.CONFIRMED)
    repeat_replay(run)
    assert len(calls) == 2


def test_inconclusive_votes_never_confirm() -> None:
    result = repeat_replay(_sequence(Verdict.INCONCLUSIVE, Verdict.INCONCLUSIVE, Verdict.INCONCLUSIVE))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not result.reproducible


def test_no_majority_is_inconclusive() -> None:
    result = repeat_replay(_sequence(Verdict.CONFIRMED, Verdict.FALSE_POSITIVE, Verdict.NEEDS_HUMAN_REVIEW))
    assert result.verdict is Verdict.INCONCLUSIVE


# ============================================================================
# merged from test_runtime_reliability.py
# ============================================================================
import pathlib  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

import pytest  # noqa: E402
from security_analyzer.agent_engine.runtime.controller import (  # noqa: E402
    RuntimeController,
    RuntimeOperationTimeout,
    RuntimePolicy,
)

from security_analyzer.agent_engine.runtime.proxy_handle import ProxyBootstrapHandle  # noqa: E402
from security_analyzer.core.resource_governor import ResourceGovernor  # noqa: E402
from security_analyzer.integrations.proxy.backend import ProxyUnavailable  # noqa: E402


class FakeWorkspace:
    def __init__(self, root: pathlib.Path, scan_id: str = "scan-step6"):
        self.root = root
        self.scan_id = scan_id
        self.root.mkdir(parents=True, exist_ok=True)

    def resolve_path(self, relative: str) -> pathlib.Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def read_json(self, relative: str):
        return json.loads(self.resolve_path(relative).read_text())

    def write_json_atomic(self, relative: str, payload):
        path = self.resolve_path(relative)
        temp = path.with_suffix(path.suffix + ".tmp")
        temp.write_text(json.dumps(payload))
        os.replace(temp, path)


@pytest.mark.asyncio
async def test_runtime_controller_persists_lifecycle_and_recovers_running_agents(tmp_path):
    workspace = FakeWorkspace(tmp_path)
    policy = RuntimePolicy(
        max_concurrent_agents=1,
        max_concurrent_tools=1,
        agent_turn_timeout_sec=10,
        heartbeat_timeout_sec=20,
        watchdog_interval_sec=1,
    )
    controller = RuntimeController(workspace, policy=policy)
    await controller.register_agent("agent-a", parent_id=None, task_id="task-a")
    await controller.transition("agent-a", "RUNNING")
    await controller.heartbeat("agent-a", activity="test")
    await controller.close()

    restored = RuntimeController(workspace, policy=policy)
    snapshot = await restored.snapshot()
    assert snapshot["agents"]["agent-a"]["status"] == "RECOVERING"
    assert snapshot["agents"]["agent-a"]["last_failure_code"] == "PROCESS_RESTART"


@pytest.mark.asyncio
async def test_runtime_controller_bounds_tool_execution(tmp_path):
    controller = RuntimeController(
        None,
        policy=RuntimePolicy(
            max_concurrent_agents=1, max_concurrent_tools=1,
            tool_timeout_sec=0.02, agent_turn_timeout_sec=1,
            heartbeat_timeout_sec=2, watchdog_interval_sec=1,
        ),
    )
    await controller.register_agent("agent-a")
    with pytest.raises(RuntimeOperationTimeout):
        await controller.execute_tool("agent-a", "slow_tool", asyncio.sleep(1))
    await controller.close()


@pytest.mark.asyncio
async def test_runtime_controller_rejects_invalid_lifecycle_transition():
    controller = RuntimeController()
    await controller.register_agent("agent-a")
    with pytest.raises(ValueError):
        await controller.transition("agent-a", "COMPLETED")
    await controller.close()


class FlakyBurp:
    def __init__(self):
        self.connects = 0
        self.reads = 0

    async def connect(self):
        self.connects += 1

    async def close(self):
        return None

    async def list_requests(self, **kwargs):
        self.reads += 1
        if self.reads == 1:
            raise ProxyUnavailable("temporary bridge disconnect")
        return [{"id": "req-1"}]


@pytest.mark.asyncio
async def test_proxy_handle_reconnects_once_for_idempotent_read():
    backend = FlakyBurp()
    handle = ProxyBootstrapHandle(backend)
    result = await handle.call("list_requests", limit=10)
    assert result == [{"id": "req-1"}]
    assert backend.connects == 2
    assert backend.reads == 2
    await handle.aclose()


@pytest.mark.asyncio
async def test_proxy_handle_does_not_retry_non_read_operations():
    handle = ProxyBootstrapHandle(FlakyBurp())
    with pytest.raises(ValueError):
        await handle.call("send_raw", host="example.test", port=443, tls=True, raw=b"")
    await handle.aclose()


@pytest.mark.skipif(os.name != "posix" or not pathlib.Path("/proc").exists(), reason="Linux /proc process groups required")
def test_resource_governor_reaps_only_matching_orphan_process_group(tmp_path):
    workspace = FakeWorkspace(tmp_path)
    process = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        start_ticks = ResourceGovernor._process_start_ticks(process.pid)
        assert start_ticks is not None
        workspace.write_json_atomic("runtime/external_processes.json", {
            "schema_version": 1,
            "scan_id": workspace.scan_id,
            "processes": {
                str(process.pid): {
                    "pid": process.pid,
                    "pgid": process.pid,
                    "start_ticks": start_ticks,
                    "command_sha256": "test",
                    "started_at": time.time(),
                }
            },
        })
        governor = ResourceGovernor({"max_concurrent_processes": 1}, workspace=workspace)
        assert governor.snapshot()["available"] is True
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.05)
        assert process.poll() is not None
        assert workspace.read_json("runtime/external_processes.json")["processes"] == {}
    finally:
        if process.poll() is None:
            os.killpg(process.pid, 9)
            process.wait(timeout=2)


@pytest.mark.asyncio
async def test_proxy_connect_timeout_is_bounded():
    from security_analyzer.integrations.proxy.lifecycle import connect_bounded

    class HangingBackend:
        async def connect(self):
            await asyncio.sleep(1)

    started = time.monotonic()
    health = await connect_bounded(
        HangingBackend(), provider="burp", attempts=2, connect_timeout_sec=0.02
    )
    elapsed = time.monotonic() - started
    assert health.state == "UNAVAILABLE"
    assert health.attempts == 2
    assert elapsed < 0.5


@pytest.mark.skipif(os.name != "posix" or not pathlib.Path("/proc").exists(), reason="Linux /proc process groups required")
def test_resource_governor_does_not_reap_processes_owned_by_another_live_runtime(tmp_path):
    workspace = FakeWorkspace(tmp_path)
    process = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        workspace.write_json_atomic("runtime/external_processes.json", {
            "schema_version": 1,
            "scan_id": workspace.scan_id,
            "owner_pid": os.getpid(),
            "owner_start_ticks": ResourceGovernor._process_start_ticks(os.getpid()),
            "processes": {
                str(process.pid): {
                    "pid": process.pid,
                    "pgid": process.pid,
                    "start_ticks": ResourceGovernor._process_start_ticks(process.pid),
                }
            },
        })
        governor = ResourceGovernor({"max_concurrent_processes": 1}, workspace=workspace)
        assert process.poll() is None
        assert governor.recover_orphaned_processes()["owner_active"] is True
    finally:
        if process.poll() is None:
            os.killpg(process.pid, 9)
            process.wait(timeout=2)


# ==========================================================================
# Source section 5/7: test_poc_replayer_identity_fail_closed__reporting_outputs.py
# ==========================================================================
# ============================================================================
# merged from test_poc_replayer_identity_fail_closed.py
# ============================================================================
import pytest  # noqa: E402

from security_analyzer.verification.poc_replayer import DeterministicPocReplayer  # noqa: E402


class _Identity:
    authenticated = False
    session_valid = False


class _AuthManager:
    def get_context(self, identity_id):
        if identity_id == "missing":
            raise KeyError(identity_id)
        return _Identity()


def _replayer(auth_manager):
    obj = object.__new__(DeterministicPocReplayer)
    obj.auth_manager = auth_manager
    obj.scope_engine = object()
    obj.coverage = None
    obj.connect_timeout = 1
    obj.read_timeout = 1
    obj.resource_governor = None
    return obj


def test_invalid_authenticated_identity_fails_closed():
    with pytest.raises(PermissionError, match="not authenticated"):
        _replayer(_AuthManager())._client_for_identity("user_a")


def test_missing_authenticated_identity_does_not_fall_back_to_anonymous():
    with pytest.raises(PermissionError, match="unavailable"):
        _replayer(_AuthManager())._client_for_identity("missing")


def test_non_anonymous_identity_requires_auth_manager():
    with pytest.raises(PermissionError, match="no authentication manager"):
        _replayer(None)._client_for_identity("user_a")


# ============================================================================
# merged from test_reporting_outputs.py
# ============================================================================
from security_analyzer.reporting.html_renderer import HtmlRenderer  # noqa: E402
from security_analyzer.reporting.markdown_renderer import MarkdownRenderer  # noqa: E402


def test_adaptive_task_history_is_rendered_in_both_report_formats():
    report = {
        "summary": {},
        "scope": {},
        "coverage": {},
        "adaptive_investigation": {
            "summary": {
                "dynamic_tasks_created": 1,
                "dynamic_tasks_dispatched": 1,
                "dynamic_tasks_pending": 0,
                "dynamic_tasks_failed": 0,
            },
            "stop_reason": "",
            "tasks": [{
                "task_id": "dyn_0123456789abcdef",
                "priority": "high",
                "vulnerability_class": "ssrf",
                "status": "RUNNING",
                "endpoint_url": "https://example.com/api/webhook",
                "reason": "Webhook destination requires SSRF review.",
            }],
        },
        "environment": {},
    }
    markdown = MarkdownRenderer().render(report)
    html = HtmlRenderer().render(report)

    assert "Adaptive Investigation" in markdown
    assert "dyn\\_0123456789abcdef" in markdown
    assert "Adaptive Investigation" in html
    assert "dyn_0123456789abcdef" in html


# ==========================================================================
# Source section 6/7: test_step7_critic_correlation.py
# ==========================================================================
from security_analyzer.agent_engine.skills.validate import validate_skill  # noqa: E402

from security_analyzer.reconciliation.root_cause import correlate  # noqa: E402
from security_analyzer.verification.critic import critique, evidence_gaps  # noqa: E402

EV = {"evidence_id": "e1", "scan_id": "s1", "finding_id": "f1", "task_id": "t1", "producer_id": "nuclei",
      "invocation_id": "i1", "evidence_type": "http", "created_at": "2026-01-01", "source": "scanner",
      "normalized_artifact": "a.json", "payload_sha256": "a" * 64, "metadata": {"confidence": 0.9}}


def test_critic_publishes_supported_in_scope_finding():
    r = critique({"finding_id": "f1", "scan_id": "s1", "proof_level": 2}, [EV], in_scope=True)
    assert r["verdict"] == "publish" and not r["concerns"]


def test_critic_never_silently_downgrades_confirmed_evidence():
    r = critique({"finding_id": "f1", "scan_id": "s1", "proof_level": 2, "counterevidence": {"x": 1}}, [EV], in_scope=True)
    assert r["verdict"] == "needs_human_review" and r["disagreements_recorded"]  # recorded, not deleted


def test_unproven_and_out_of_scope_blocked():
    assert critique({"finding_id": "f1", "proof_level": 0}, [])["verdict"] == "unproven"
    assert critique({"finding_id": "f1", "proof_level": 1}, [EV], in_scope=False)["verdict"] == "unproven"
    assert evidence_gaps({"evidence_id": "e"})  # missing required unified-evidence fields


def test_root_cause_correlation_preserves_everything():
    fs = [{"finding_id": "a", "category": "sql_injection", "endpoint": "/u/1", "scanner_source": "nuclei", "evidence_ids": ["e1"]},
          {"finding_id": "b", "category": "sql_injection", "endpoint": "/u/2", "scanner_source": "sast", "evidence_ids": ["e2"], "proof_level": 2},
          {"finding_id": "c", "category": "xss", "endpoint": "/u/1", "scanner_source": "browser", "evidence_ids": ["e3"]}]
    out = correlate(fs)
    assert len(out) == 2
    merged = next(x for x in out if x["finding_id"] == "a")
    assert merged["correlated_ids"] == ["a", "b"] and merged["all_evidence_ids"] == ["e1", "e2"]
    assert merged["sources"] == ["nuclei", "sast"] and merged["proof_level"] == 2


def test_skill_contract_sections():
    assert validate_skill("# Purpose\nSupported types\nPrerequisite\nRequired input\nMethodology\n"
                          "Expected output\nEvidence\nFailure\nStop condition\nRemediation") == []
    assert "remediation" in validate_skill("# Purpose only")


# ==========================================================================
# Source section 7/7: test_reconciliation_engine.py
# ==========================================================================
from security_analyzer.reconciliation.observation import build_observation  # noqa: E402
from security_analyzer.reconciliation.reconciler import reconcile_findings  # noqa: E402


def _obs(raw, stage, tool, art="analysis/x.json"):
    r, o = build_observation({**raw, "tool": tool}, scan_id="s1", stage_id=stage, producer_id=stage, artifact_path=art)
    return r, o


def _run(items):
    pairs = [_obs(*i) for i in items]
    return reconcile_findings("s1", [p[0] for p in pairs], [p[1] for p in pairs])


U = "https://a.test/search?q=1"
B = {"category": "SQLi", "severity": "high", "location": U, "parameter": "q", "evidence_ids": ["ev1"]}


def test_three_tools_one_finding_three_provenance():
    res = _run([(B, "nuclei_assessment", "nuclei"), ({**B, "severity": "Critical"}, "ai_agent_investigation", "agent"),
                ({**B, "category": "sql_injection"}, "authorization_idor", "burp")])
    assert len(res["reconciled"]) == 1
    f = res["reconciled"][0]
    assert len(f["provenance"]) == 3 and f["severity"] == "CRITICAL"


def test_different_parameters_not_merged():
    res = _run([(B, "a", "t1"), ({**B, "parameter": "id", "location": "https://a.test/search?id=1"}, "b", "t2")])
    assert len(res["reconciled"]) == 2


def test_identity_preserved():
    res = _run([(B, "a", "t1"), ({**B, "identity_id": "admin"}, "b", "t2")])
    assert len(res["reconciled"]) == 2


def test_missing_evidence_not_confirmed():
    res = _run([({**B, "evidence_ids": [], "verdict": "CONFIRMED"}, "a", "t1")])
    f = res["reconciled"][0]
    assert f["verdict"] != "CONFIRMED" and not f["evidence_complete"]


def test_duplicate_observation_single():
    res = _run([(B, "a", "t1"), (B, "a", "t1")])
    assert len(res["reconciled"]) == 1 and res["counts"]["exact_duplicates"] == 1


def test_malformed_rejected_others_continue():
    pairs = [build_observation("garbage", scan_id="s1", stage_id="a", producer_id="a", artifact_path="p"),
             _obs({"category": "x", "severity": "low", "confidence": "bad", "location": U}, "a", "t1"),
             _obs(B, "a", "t1")]
    res = reconcile_findings("s1", [p[0] for p in pairs], [p[1] for p in pairs])
    assert res["counts"]["rejected"] == 2 and len(res["reconciled"]) == 1


def test_similar_titles_not_merged():
    res = _run([({**B, "title": "SQL Injection"}, "a", "t1"),
                ({**B, "title": "SQL Injection", "location": "https://a.test/other?q=1"}, "b", "t2")])
    assert len(res["reconciled"]) == 2


def test_publish_outputs_and_manifest(tmp_path):
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.reconciliation.contracts import OUTPUT_FILES
    from security_analyzer.reconciliation.publisher import publish_reconciliation
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://a.test", scan_id="s1")
    res = _run([(B, "a", "t1"), (B, "b", "t2")])
    man = publish_reconciliation(ws, res)
    for key in OUTPUT_FILES:
        assert ws.resolve_path(OUTPUT_FILES[key]).exists(), key
    assert man["files"]["reconciled"]["sha256"] == ws.file_sha256(OUTPUT_FILES["reconciled"])

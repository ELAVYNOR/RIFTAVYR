"""Security Analyzer step 25: endpoint coverage, onboarding, remediation and SQLMap replay.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_49_endpoint_coverage_and_generated_docs.py
- tests/test_50_onboarding_and_remediation.py
- tests/test_step1_sqlmap_request_replay.py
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
# Source section 1/1: test_endpoint_coverage__gen_docs.py
# ==========================================================================
# ============================================================================
# merged from test_endpoint_coverage.py
# ============================================================================
import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.runtime.tool_schemas import _sqlmap  # noqa: E402

from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import normalize_endpoint  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory  # noqa: E402
from security_analyzer.intelligence.coverage_registry import (  # noqa: E402
    EndpointCoverageRegistry,
    get_endpoint_coverage_registry,
)
from security_analyzer.intelligence.threat_model_stage import run_threat_model_planning  # noqa: E402
from security_analyzer.tools.adapters.sqlmap import (  # noqa: E402
    _body_parameter_names,
    discover_sqlmap_candidates,
)


# ============================================================================
# Merged from legacy tests/test_49_endpoint_coverage_and_generated_docs.py
# ============================================================================
@pytest.fixture
def workspace(tmp_path):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://app.example", scan_id="coverage-step3")
    return ws


@pytest.fixture
def registry(workspace):
    return get_endpoint_coverage_registry(workspace)


def _endpoint(workspace, path="/api/users/1", method="GET", authenticated=False):
    policy = ScopePolicy(allowed_domains=["app.example"])
    scope = ScopeEngine(policy)
    record = normalize_endpoint(
        f"https://app.example{path}",
        scope_engine=scope,
        method=method,
        source="test",
        auth_context="customer" if authenticated else "anonymous",
        status_code=200,
    )
    assert record is not None
    inventory = UnifiedEndpointInventory(workspace)
    inventory.upsert_endpoint(record)
    inventory.save("test_discovery")
    return record


def test_inventory_discovery_populates_endpoint_registry(workspace, registry):
    endpoint = _endpoint(workspace)
    snapshot = registry.snapshot()
    assert snapshot["summary"]["discovered_endpoints"] == 1
    assert snapshot["summary"]["eligible_endpoints"] == 1
    assert snapshot["matrix"][0]["endpoint_id"] == endpoint.endpoint_id
    assert snapshot["matrix"][0]["vulnerability_classes"]["idor"]["status"] == "NOT_TESTED"


def test_not_applicable_is_not_collapsed_into_not_tested(workspace, registry):
    endpoint = _endpoint(workspace)
    registry.record_test(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="XXE",
        status="NOT_APPLICABLE",
        outcome="not_applicable",
        evidence="This endpoint does not accept or parse XML.",
        source="pipeline",
    )
    row = next(x for x in registry.snapshot()["matrix"] if x["endpoint_id"] == endpoint.endpoint_id)
    assert row["vulnerability_classes"]["xxe"]["status"] == "NOT_APPLICABLE"
    assert row["vulnerability_classes"]["sql_injection"]["status"] == "NOT_TESTED"


def test_failed_and_skipped_tests_require_reasons(workspace, registry):
    endpoint = _endpoint(workspace)
    with pytest.raises(ValueError, match="requires a reason"):
        registry.record_test(
            endpoint_id=endpoint.endpoint_id,
            vulnerability_class="idor",
            status="SKIPPED",
        )
    with pytest.raises(ValueError, match="requires evidence"):
        registry.record_test(
            endpoint_id=endpoint.endpoint_id,
            vulnerability_class="idor",
            status="COMPLETED",
            outcome="no_issue_found",
        )


def test_authenticated_endpoint_identity_gap_is_reported(workspace, registry):
    endpoint = _endpoint(workspace, authenticated=True)
    registry.register_identity(
        "customer", role="customer", authenticated=True, session_valid=True
    )
    registry.record_test(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="authorization",
        identity_id="anonymous",
        status="COMPLETED",
        evidence="Anonymous baseline captured.",
    )
    gaps = registry.snapshot()["gaps"]
    assert any(
        gap["kind"] == "authenticated_endpoint_tested_only_anonymously"
        and gap["endpoint_id"] == endpoint.endpoint_id
        for gap in gaps
    )


def test_endpoint_test_and_agent_task_persist_across_registry_reopen(workspace, registry):
    endpoint = _endpoint(workspace, path="/api/orders/7", method="GET", authenticated=True)
    registry.register_identity("buyer", role="buyer", authenticated=True, session_valid=True)
    task = registry.record_task(
        task_id="task-idor-1",
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="idor",
        identity_id="buyer",
        status="RUNNING",
        agent_id="agent-authz",
        priority="high",
        reason="Cross-tenant authorization check",
    )
    assert task["status"] == "RUNNING"
    registry.record_test(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="idor",
        identity_id="buyer",
        status="COMPLETED",
        outcome="needs_follow_up",
        evidence="Second tenant identity was unavailable.",
        reason="Missing second tenant identity.",
        source="agent_reported",
        task_id="task-idor-1",
        agent_id="agent-authz",
    )
    registry.flush()

    reopened = EndpointCoverageRegistry(workspace)
    snapshot = reopened.snapshot()
    assert snapshot["summary"]["agent_task_coverage"]["total"] == 1
    assert snapshot["summary"]["agent_task_coverage"]["status_counts"]["RUNNING"] == 1
    assert any(g["kind"] == "hypothesis_without_verification" for g in snapshot["gaps"])
    raw = json.loads(workspace.resolve_path("coverage/endpoint_coverage.json").read_text())
    assert raw["scan_id"] == workspace.scan_id
    assert raw["tests"]


def test_agent_report_maps_only_an_unambiguous_endpoint(workspace, registry):
    endpoint = _endpoint(workspace, path="/api/profile", method="GET")
    mapped = registry.record_agent_coverage(
        surface="GET /api/profile",
        risk_area="IDOR / object-level authorization",
        outcome="needs_follow_up",
        evidence="No second identity was available.",
        agent_id="agent-1",
        agent_name="Authorization agent",
    )
    assert mapped["mapped"] is True
    assert mapped["endpoint_id"] == endpoint.endpoint_id

    _endpoint(workspace, path="/api/profile", method="POST")
    ambiguous = registry.record_agent_coverage(
        surface="/api/profile",
        risk_area="SQL injection",
        outcome="no_issue_found",
        evidence="Input validation reviewed.",
    )
    assert ambiguous["mapped"] is False
    assert registry.snapshot()["summary"]["test_status_counts"]["COMPLETED"] == 1


def test_evidence_verification_is_separate_from_test_execution(workspace, registry):
    endpoint = _endpoint(workspace)
    registry.record_test(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="idor",
        status="COMPLETED",
        outcome="reported",
        evidence="Candidate IDOR was reproduced in a second identity.",
        source="pipeline",
    )
    registry.record_verification(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="idor",
        identity_id="customer",
        verdict="CONFIRMED",
        evidence_ids=["EV-123"],
        finding_id="finding-123",
        reason="Independent replay reproduced the same protected object.",
    )
    summary = registry.snapshot()["summary"]["evidence_verification_coverage"]
    assert summary["verified"] == 1
    assert summary["tests_with_verification"] == 1


def test_high_risk_endpoint_without_tests_is_flagged(workspace, registry):
    endpoint = _endpoint(workspace, path="/api/admin/users", method="POST")
    gaps = registry.snapshot()["gaps"]
    row = next(g for g in gaps if g["kind"] == "endpoint_never_tested")
    assert row["endpoint_id"] == endpoint.endpoint_id
    assert row["priority"] == "high"


def test_task_requires_canonical_inventory_endpoint(workspace, registry):
    with pytest.raises(ValueError, match="eligible in-scope discovered endpoint"):
        registry.record_task(
            task_id="task-missing",
            endpoint_id="endpoint-missing",
            vulnerability_class="ssrf",
        )


def test_markdown_and_html_reports_render_endpoint_coverage():
    from security_analyzer.reporting.html_renderer import HtmlRenderer
    from security_analyzer.reporting.markdown_renderer import render_markdown_report

    report = {
        "scan_id": "scan-test",
        "target": "https://app.example",
        "generated_at": "2026-11-29T00:00:00Z",
        "overall_pipeline_status": "PARTIAL",
        "scope": {},
        "summary": {},
        "coverage": {
            "endpoint_coverage": {
                "discovered_endpoints": 2,
                "eligible_endpoints": 2,
                "endpoints_with_test_plan": 1,
                "endpoints_with_completed_tests": 1,
                "endpoints_never_tested": 1,
                "test_plan_coverage": 0.5,
                "execution_coverage": 0.5,
                "vulnerability_class_coverage": {
                    "idor": {"completed": 1, "failed": 0, "skipped": 1, "not_applicable": 0, "not_tested": 1}
                },
                "identity_coverage": {
                    "buyer": {"role": "buyer", "authenticated": True, "endpoints_tested": 1}
                },
            },
            "stages": [],
        },
        "endpoint_coverage": {"gaps": [{"kind": "endpoint_never_tested", "reason": "No completed test"}]},
    }
    markdown = render_markdown_report(report)
    html = HtmlRenderer().render(report)
    assert "Endpoint-Level Coverage" in markdown
    assert "Vulnerability class" in markdown
    assert "Endpoint-Level Coverage" in html
    assert "authenticated" in html


def test_threat_model_hypotheses_create_planned_endpoint_tasks_and_stage19_resolves(workspace, registry):
    endpoint = _endpoint(workspace, path="/api/orders/42", method="GET", authenticated=True)
    result = registry.ingest_hypotheses(
        [{
            "hypothesis_id": "H001",
            "category": "idor",
            "endpoint": "https://app.example/api/orders/42",
            "method": "GET",
            "agent_id": "authorization_agent",
            "skill": "authorization",
            "capability": "object_access",
            "score": 5,
            "status": "hypothesis_only",
        }],
        evidence_by_hypothesis={"H001": ["evu_hypothesis_001"]},
    )
    assert result == {
        "hypotheses_total": 1,
        "hypotheses_mapped": 1,
        "hypotheses_unmapped": 0,
        "planned_tasks_created": 1,
    }
    before = registry.snapshot()
    assert before["hypotheses"][0]["endpoint_id"] == endpoint.endpoint_id
    assert before["hypotheses"][0]["verification_status"] == "UNVERIFIED"
    assert before["summary"]["agent_task_coverage"]["status_counts"]["PLANNED"] == 1
    assert any(g["kind"] == "hypothesis_without_verification" for g in before["gaps"])
    idor_state = before["matrix"][0]["vulnerability_classes"]["idor"]
    assert idor_state["status"] == "PLANNED"
    assert idor_state["task_ids"] == ["hypothesis-H001"]

    updated_task = registry.record_task(
        task_id="hypothesis-H001",
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="idor",
        identity_id="buyer",
        status="RUNNING",
        agent_id="authorization_agent",
        evidence_ids=["evu_agent_test_001"],
    )
    assert updated_task["priority"] == "high"
    assert updated_task["hypothesis_id"] == "H001"
    assert set(updated_task["evidence_ids"]) == {"evu_hypothesis_001", "evu_agent_test_001"}

    registry.record_verification(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="idor",
        identity_id="buyer",
        verdict="FALSE_POSITIVE",
        evidence_ids=["evu_stage19_001"],
        finding_id="finding-idor-001",
        reason="The resource ownership check denied the second identity.",
    )
    after = registry.snapshot()
    assert after["hypotheses"][0]["verification_status"] == "REJECTED"
    assert after["hypotheses"][0]["verified"] is True
    assert after["summary"]["agent_task_coverage"]["status_counts"]["COMPLETED"] == 1
    assert not any(
        gap.get("hypothesis_id") == "H001" and gap["kind"] == "hypothesis_without_verification"
        for gap in after["gaps"]
    )


def test_unmapped_threat_model_hypothesis_is_not_counted_as_endpoint_coverage(workspace, registry):
    result = registry.ingest_hypotheses([{
        "hypothesis_id": "H002",
        "category": "ssrf",
        "endpoint": "https://outside.example/webhook",
        "method": "POST",
        "agent_id": "api_agent",
        "score": 4,
    }])
    snapshot = registry.snapshot()
    assert result["hypotheses_unmapped"] == 1
    assert result["planned_tasks_created"] == 0
    assert any(
        gap["kind"] == "hypothesis_endpoint_unmapped"
        and gap["hypothesis_id"] == "H002"
        for gap in snapshot["gaps"]
    )
    assert snapshot["summary"]["agent_task_coverage"]["total"] == 0


def test_threat_model_hypotheses_are_normalized_into_unified_evidence(workspace):
    from security_analyzer.verification.evidence_adapters import ingest_validated_artifacts
    from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

    store = UnifiedEvidenceStore(workspace)
    result = ingest_validated_artifacts(
        store,
        {
            "analysis/threat_model.json": {
                "schema_version": "1.0",
                "scan_id": workspace.scan_id,
                "stage_id": "threat_model_planning",
                "status": "hypothesis_only",
                "hypotheses": [{
                    "hypothesis_id": "H900",
                    "category": "ssrf",
                    "endpoint": "https://app.example/api/webhook",
                    "method": "POST",
                    "agent_id": "api_agent",
                    "score": 4,
                    "status": "hypothesis_only",
                }],
            },
        },
    )
    rows = store.query(
        source="agent",
        evidence_type="threat_model_hypothesis",
        stage_id="threat_model_planning",
        limit=10,
    )
    assert result["ingested"] == 1
    assert len(rows) == 1
    assert rows[0].payload["hypothesis_id"] == "H900"
    assert rows[0].metadata["artifact_path"] == "analysis/threat_model.json"


def test_inconclusive_stage19_verification_does_not_erase_completed_execution(workspace, registry):
    endpoint = _endpoint(workspace, path="/api/profile", method="GET", authenticated=True)
    registry.record_test(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="authorization",
        identity_id="customer",
        status="COMPLETED",
        outcome="needs_follow_up",
        evidence="Cross-identity comparison was attempted but a second tenant was unavailable.",
    )
    registry.record_verification(
        endpoint_id=endpoint.endpoint_id,
        vulnerability_class="authorization",
        identity_id="customer",
        verdict="NEEDS_HUMAN_REVIEW",
        evidence_ids=["EV-900"],
        finding_id="finding-900",
        reason="Independent verification requires a second tenant identity.",
    )
    snapshot = registry.snapshot()
    assert snapshot["summary"]["test_status_counts"]["COMPLETED"] == 1
    assert snapshot["summary"]["test_status_counts"]["SKIPPED"] == 0
    assert snapshot["summary"]["evidence_verification_coverage"]["inconclusive_or_rejected"] == 1


def test_stage13_registers_threat_model_hypotheses_before_agent_stage(workspace, registry):
    endpoint = _endpoint(workspace, path="/api/users/42", method="GET", authenticated=True)
    ctx = SimpleNamespace(
        workspace=workspace,
        target="https://app.example",
        config={"scan_mode": "standard"},
        endpoint_coverage=registry,
        scope_engine=SimpleNamespace(enforce_url=lambda url, check_dns=True: None),
    )
    result = run_threat_model_planning(
        ctx, SimpleNamespace(stage_id="threat_model_planning")
    )
    artifact = workspace.read_json("analysis/threat_model.json")
    idor = next(row for row in artifact["hypotheses"] if row["category"] == "idor")
    assert idor["endpoint_id"] == endpoint.endpoint_id
    assert result.metrics["coverage_tasks_created"] >= 1
    snapshot = registry.snapshot()
    assert snapshot["summary"]["agent_task_coverage"]["status_counts"]["PLANNED"] >= 1
    assert any(row["hypothesis_id"] == idor["hypothesis_id"] for row in snapshot["hypotheses"])


# ============================================================================
# merged from test_gen_docs.py
# ============================================================================
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, definitions_for_config  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
from scripts.checks import gen_docs as gen  # noqa: E402


def test_reference_lists_every_stage_and_counts() -> None:
    text = gen.render()
    for definition in STAGE_DEFINITIONS:
        assert f"`{definition.stage_id}`" in text
    configured_default_count = len(definitions_for_config({"remediation": {"enabled": True}}))
    assert f"{len(STAGE_DEFINITIONS)} stages, of which {configured_default_count} run by default" in text


def test_committed_reference_is_current() -> None:
    assert gen.OUT.read_text(encoding="utf-8") == gen.render()


def test_check_flag_passes_on_committed_file() -> None:
    subprocess.run([sys.executable, str(ROOT / "scripts/checks.py"), "gen-docs", "--check"], cwd=ROOT, check=True)


# ============================================================================
# Merged from legacy tests/test_50_onboarding_and_remediation.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_riftavyr_onboarding__remediation_stage.py
# ==========================================================================
# ============================================================================
# merged from test_riftavyr_onboarding.py
# ============================================================================
"""Combined tests from: test_riftavyr_onboarding.py, test_install_script.py."""

import stat  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
import yaml  # noqa: E402

from scripts.ops import riftavyr_init, riftavyr_scope_guard  # noqa: E402

init_main = riftavyr_init.main
ensure_scope = riftavyr_scope_guard.ensure_scope
from security_analyzer import cli  # noqa: E402

# ----------------------------------------------------------------------------
# Merged from test_riftavyr_onboarding.py
# ----------------------------------------------------------------------------


def test_init_writes_exact_authorized_scope_and_private_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env.example").write_text("RIFTAVYR_LLM_API_KEY=\n", encoding="utf-8")
    assert init_main([
        "--target", "https://example.com:8443/app", "--yes", "--subdomains", "no", "--mode", "quick",
        "--provider", "openai", "--non-interactive",
    ]) == 0
    scope = yaml.safe_load((tmp_path / "config/scope.yaml").read_text(encoding="utf-8"))
    assert scope == {
        "allowed_domains": ["example.com"],
        "include_subdomains": False,
        "allowed_schemes": ["http", "https"],
        "allowed_ports": [80, 443, 8443],
        "excluded_paths": ["/logout", "/signout", "/admin/delete"],
        "allow_private_ips": False,
    }
    config_path = tmp_path / "riftavyr.yaml"
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
    config = config_path.read_text(encoding="utf-8")
    assert 'api_key: "${RIFTAVYR_LLM_API_KEY}"' in config
    assert "api_key: \"sk-" not in config
    assert (tmp_path / ".env").is_file()


@pytest.mark.parametrize("target", ["ftp://x", "javascript:alert(1)", "", "https:///no-host"])
def test_init_rejects_invalid_targets_without_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    monkeypatch.chdir(tmp_path)
    assert init_main(["--target", target, "--yes", "--subdomains", "no", "--mode", "quick", "--non-interactive"]) == 2
    assert not (tmp_path / "riftavyr.yaml").exists()
    assert not (tmp_path / "config/scope.yaml").exists()


def test_init_refuses_without_authorization_and_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert init_main(["--target", "https://example.com", "--mode", "quick"]) == 2
    assert not (tmp_path / "riftavyr.yaml").exists()
    assert not (tmp_path / "config/scope.yaml").exists()


def test_init_with_explicit_options_is_non_interactive_without_provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env.example").write_text("RIFTAVYR_LLM_API_KEY=\n", encoding="utf-8")
    monkeypatch.setattr("builtins.input", lambda _prompt: pytest.fail("unexpected prompt"))
    assert init_main([
        "--target", "https://example.com", "--yes", "--subdomains", "no", "--mode", "quick",
    ]) == 0


def test_scope_guard_adds_exact_host_and_rejects_lookalike_match(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text(
        'allowed_domains:\n  - "example.com"\ninclude_subdomains: false\n'
        'allowed_schemes:\n  - "http"\n  - "https"\nallowed_ports:\n  - 80\n  - 443\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    assert ensure_scope(scope_path, "https://example.com", yes=False) is False
    assert ensure_scope(scope_path, "https://example.com.evil.com:8443", yes=False) is True
    parsed = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    assert parsed["allowed_domains"] == ["example.com", "example.com.evil.com"]
    assert parsed["allowed_ports"] == [80, 443, 8443]


def test_doctor_fix_dry_run_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RIFTAVYR_CONFIG_FILE", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run_doctor", lambda **_kwargs: {"ready": True})
    assert cli.main(["doctor", "--fix", "--dry-run"]) == 0
    assert not (tmp_path / "output").exists()
    assert not (tmp_path / "secrets").exists()
    assert not (tmp_path / "riftavyr.yaml").exists()


def test_doctor_fix_repairs_local_permissions_and_examples(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RIFTAVYR_CONFIG_FILE", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "output").mkdir(mode=0o755)
    (tmp_path / "output").chmod(0o755)
    (tmp_path / "riftavyr.yaml").write_text("scan: {}\n", encoding="utf-8")
    (tmp_path / "riftavyr.yaml").chmod(0o644)
    (tmp_path / ".env.example").write_text("RIFTAVYR_LLM_API_KEY=\n", encoding="utf-8")
    (tmp_path / "config").mkdir()
    (tmp_path / "config/example.yaml").write_text(
        "riftavyr:\n  target: https://authorized.example\nscope:\n  allowed_domains: []\n"
        "auth_profiles:\n  identities: {}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(cli, "run_doctor", lambda **_kwargs: {"ready": True})
    monkeypatch.setattr(cli.shutil, "which", lambda _name: None)
    assert cli.main(["doctor", "--fix"]) == 0
    assert stat.S_IMODE((tmp_path / "output").stat().st_mode) == 0o700
    assert not (tmp_path / "secrets").exists()
    assert stat.S_IMODE((tmp_path / "riftavyr.yaml").stat().st_mode) == 0o600
    assert (tmp_path / ".env").is_file()
    assert (tmp_path / "config/auth_profiles.yaml").is_file()
    assert stat.S_IMODE((tmp_path / "config/auth_profiles.yaml").stat().st_mode) == 0o600
    assert not (tmp_path / "config/scope.yaml").exists()


def _launcher_fixture(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    (root / "config").mkdir()
    repo = Path(__file__).resolve().parents[1]
    for script in ("riftavyr-docker.sh", "ops.py", "docker-common.sh"):
        (root / "scripts" / script).write_bytes((repo / "scripts" / script).read_bytes())
    (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    docker = fake_bin / "docker"
    docker.write_text(
        '#!/bin/sh\n'
        'printf "target=%s args=%s\n" "$RIFTAVYR_ASSESSMENT_TARGET" "$*" >> "$RIFTAVYR_DOCKER_LOG"\n'
        'case "$*" in *"ps --status running --services"*) echo security-analyzer;; esac\n'
        'exit 0\n',
        encoding="utf-8",
    )
    docker.chmod(0o755)
    return root, fake_bin


def test_launcher_uses_cli_target_without_scope_yaml(tmp_path: Path) -> None:
    root, fake_bin = _launcher_fixture(tmp_path)
    log = tmp_path / "docker.log"
    env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", "RIFTAVYR_DOCKER_LOG": str(log)}
    proc = subprocess.run(
        ["sh", str(root / "scripts/riftavyr-docker.sh"), "-u", "https://example.com"],
        cwd=root, text=True, capture_output=True, env=env, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert not (root / "config/scope.yaml").exists()
    output = log.read_text(encoding="utf-8")
    assert "target=https://example.com" in output
    assert "exec security-analyzer riftavyr -u https://example.com" in output
    assert "riftavyr-scope-guard" not in output
    assert "RIFTAVYR_SCOPE_AUTHORIZATION" not in output


def test_launcher_refreshes_proxy_target_when_stack_is_already_running(tmp_path: Path) -> None:
    root, fake_bin = _launcher_fixture(tmp_path)
    log = tmp_path / "docker.log"
    env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", "RIFTAVYR_DOCKER_LOG": str(log)}
    proc = subprocess.run(
        ["sh", str(root / "scripts/riftavyr-docker.sh"), "-u", "https://second.example"],
        cwd=root, text=True, capture_output=True, env=env, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    output = log.read_text(encoding="utf-8")
    assert "target=https://second.example" in output
    assert "compose up -d" in output


# ----------------------------------------------------------------------------
# Merged from test_install_script.py
# ----------------------------------------------------------------------------


def test_install_aborts_on_bad_checksum_before_extract(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "docker").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (fake_bin / "curl").write_text(
        "#!/bin/sh\n"
        "while [ $# -gt 0 ]; do\n"
        "  if [ \"$1\" = -o ]; then shift; out=$1; fi\n"
        "  url=$1; shift\n"
        "done\n"
        "case \"$url\" in *.sha256) printf '%s\\n' '0000000000000000000000000000000000000000000000000000000000000000  riftavyr-bundle.tar.gz' > \"$out\" ;; *) echo invalid > \"$out\" ;; esac\n",
        encoding="utf-8",
    )
    marker = tmp_path / "tar-called"
    (fake_bin / "tar").write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n", encoding="utf-8")
    for command in fake_bin.iterdir():
        command.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "HOME": str(tmp_path / "home"),
        "RIFTAVYR_HOME": str(tmp_path / "install"),
        "RIFTAVYR_VERSION": "v9.9.9",
    }
    (tmp_path / "home").mkdir()
    result = subprocess.run(["sh", str(repo / "scripts/bootstrap.sh"), "install-release"], env=env, text=True, capture_output=True)
    assert result.returncode != 0
    assert "Checksum mismatch" in result.stderr
    assert not marker.exists()


def test_install_rejects_missing_docker(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    empty = tmp_path / "empty"
    empty.mkdir()
    result = subprocess.run(
        ["/bin/sh", str(repo / "scripts/bootstrap.sh"), "install-release"],
        env={"PATH": str(empty), "HOME": str(tmp_path), "RIFTAVYR_VERSION": "v9.9.9"},
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "Install Docker first" in result.stderr


def test_install_script_uses_posix_sh() -> None:
    script = (Path(__file__).resolve().parents[1] / "scripts/bootstrap.sh").read_text(encoding="utf-8")
    assert script.startswith("#!/usr/bin/env sh")
    assert "set -eu" in script
    assert "bash" not in script.splitlines()[0]


# ============================================================================
# merged from test_remediation_stage.py
# ============================================================================


from security_analyzer.agents.remediation_stage import (  # noqa: E402
    RemediationError,
    _safe_relative_path,
    apply_approved_replacement,
    classify_fix_replay,
    prepare_remediation,
)


class FakeWorkspace:
    scan_id = "scan_test"

    def __init__(self, root: Path):
        self.root = root
        self.payloads = {
            "verification/verified_findings.json": {
                "findings": [
                    {
                        "finding_id": "confirmed-1",
                        "verdict": "CONFIRMED",
                        "remediation": "Use parameterized SQL.",
                        "metadata": {
                            "code_locations": [{
                                "file_path": "app.py",
                                "start_line": 1,
                                "fix_before": 'query = "SELECT " + user_input',
                                "fix_after": 'query = "SELECT %s"',
                            }]
                        },
                    },
                    {"finding_id": "candidate-1", "verdict": "NEEDS_HUMAN_REVIEW"},
                ]
            }
        }

    def resolve_path(self, relative):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def read_json(self, relative):
        if relative in self.payloads:
            return self.payloads[relative]
        return json.loads(self.resolve_path(relative).read_text())

    def write_json_atomic(self, relative, value):
        path = self.resolve_path(relative)
        path.write_text(json.dumps(value), encoding="utf-8")

    def append_jsonl(self, relative, value):
        path = self.resolve_path(relative)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(value) + "\n")


def test_source_path_rejects_traversal_and_secrets():
    with pytest.raises(RemediationError):
        _safe_relative_path("../outside.py")
    with pytest.raises(RemediationError):
        _safe_relative_path(".env")


def test_prepare_only_confirmed_and_never_marks_verified(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text('query = "SELECT " + user_input\n', encoding="utf-8")
    workspace = FakeWorkspace(tmp_path / "workspace")
    result = prepare_remediation(workspace, source)
    assert result["summary"]["eligible"] == 1
    assert result["summary"]["staged"] == 1
    row = result["findings"][0]
    assert row["fix_status"] == "fix_unverified"
    assert (workspace.resolve_path(row["patch_path"])).is_file()
    assert (source / "app.py").read_text() == 'query = "SELECT " + user_input\n'


def test_no_source_returns_advisory_guidance(tmp_path):
    workspace = FakeWorkspace(tmp_path / "workspace")
    result = prepare_remediation(workspace, None)
    assert result["status"] == "SUCCESS"
    assert result["source_available"] is False
    assert "Advisory mode" in result["reason"]


def test_apply_requires_explicit_operator_approval_and_audits(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    original = 'query = "SELECT " + user_input\n'
    (source / "app.py").write_text(original, encoding="utf-8")
    workspace = FakeWorkspace(tmp_path / "workspace")
    prepare_remediation(workspace, source)
    result = apply_approved_replacement(
        workspace, source, "confirmed-1",
        approval_actor="operator", approval_reason="Approved security patch",
    )
    assert result["applied_files"] == ["app.py"]
    assert result["fix_status"] == "fix_unverified"
    assert (source / "app.py").read_text() == 'query = "SELECT %s"\n'
    audit = workspace.resolve_path("agent_runtime/governance_audit.jsonl")
    assert "remediation_patch_applied" in audit.read_text()


def test_remediation_stage_is_configurable_and_after_verification():
    from security_analyzer.core.stage_registry import definitions_for_config

    disabled = [item.stage_id for item in definitions_for_config({})]
    enabled = [item.stage_id for item in definitions_for_config({"remediation": {"enabled": True}})]
    assert "remediation" not in disabled
    assert enabled.index("evidence_verification") < enabled.index("remediation")
    assert enabled.index("remediation") < enabled.index("consolidated_reporting")


def test_cli_exposes_fix_and_apply_commands():
    from security_analyzer.cli import build_parser

    parser = build_parser()
    fix_args = parser.parse_args(["fix", "scan-123", "--source", "/tmp/app"])
    assert fix_args.command == "fix"
    assert fix_args.scan_id == "scan-123"
    apply_args = parser.parse_args([
        "apply", "scan-123", "--finding", "find-123", "--source", "/tmp/app",
        "--approve", "--actor", "operator", "--reason", "approved",
    ])
    assert apply_args.command == "apply"
    assert apply_args.approve is True


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        ({"replayed": True, "reproducible": True, "evidence_integrity": True,
          "verdict": "FALSE_POSITIVE"}, "fix_verified"),
        ({"replayed": True, "reproducible": True, "evidence_integrity": True,
          "verdict": "CONFIRMED"}, "fix_failed"),
        ({"replayed": False, "verdict": "FALSE_POSITIVE"}, "fix_unverified"),
        ({"replayed": True, "verdict": "INCONCLUSIVE"}, "fix_unverified"),
        (None, "fix_unverified"),
    ],
)
def test_fix_status_requires_completed_replay(outcome, expected):
    assert classify_fix_replay(outcome) == expected


def test_report_renderers_expose_fix_status_and_sarif_fix(tmp_path):
    from security_analyzer.reporting.html_renderer import HtmlRenderer
    from security_analyzer.reporting.markdown_renderer import MarkdownRenderer
    from security_analyzer.reporting.sarif_renderer import SarifRenderer

    finding = {
        "finding_id": "confirmed-1",
        "title": "SQL injection",
        "category": "injection",
        "severity": "HIGH",
        "verdict": "CONFIRMED",
        "confidence": 0.9,
        "description": "Unsafe query construction.",
        "remediation": "Use parameterized queries.",
        "fix_status": "fix_unverified",
        "patch_path": "remediation/patches/confirmed-1.patch",
        "fix_explanation": "Patch staged; replay not run.",
        "metadata": {
            "code_locations": [{
                "file_path": "app.py",
                "start_line": 1,
                "fix_before": "query = unsafe",
                "fix_after": "query = safe",
            }]
        },
    }
    report = {"scan_id": "scan-test", "confirmed_findings": [finding],
              "summary": {"confirmed_count": 1}}
    markdown = MarkdownRenderer().render(report)
    html = HtmlRenderer().render(report)
    sarif = SarifRenderer().render(report)
    assert "fix\\_unverified" in markdown
    assert "fix_unverified" in html
    result = sarif["runs"][0]["results"][0]
    assert result["properties"]["fixStatus"] == "fix_unverified"
    assert result["fixes"][0]["artifactChanges"][0]["artifactLocation"]["uri"] == "app.py"


# ============================================================================
# Merged from legacy tests/test_step1_sqlmap_request_replay.py
# ============================================================================
class _Scope:
    def evaluate_url(self, url, check_dns=True):
        return SimpleNamespace(allowed=True, normalized_url=url)


class _Workspace:
    def __init__(self, artifacts):
        self.artifacts = artifacts

    def read_json(self, path):
        return self.artifacts[path]


def test_body_parameter_names_supports_sanitized_form_and_json():
    form_names, form_location = _body_parameter_names(
        "product=book&quantity=2&password=%5BREDACTED%5D",
        "application/x-www-form-urlencoded",
    )
    json_names, json_location = _body_parameter_names(
        '{"product":"book","quantity":2,"credentials":{"password":"[REDACTED]"}}',
        "application/json",
    )
    assert form_names == ["product", "quantity"]
    assert form_location == "form"
    assert json_names == ["product", "quantity"]
    assert json_location == "json"


def test_sqlmap_candidate_discovery_replays_sanitized_har_post_body():
    url = "https://app.example.test/api/cart"
    har_ref = "browser/identity_anon/traffic.har"
    har = {
        "log": {
            "entries": [{
                "request": {
                    "url": url,
                    "method": "POST",
                    "postData": {
                        "mimeType": "application/json; charset=utf-8",
                        "text": '{"product":"book","quantity":2,"password":"[REDACTED]"}',
                    },
                }
            }]
        }
    }
    crawl = {
        "identity_captures": [{
            "identity_id": "anonymous",
            "artifacts": {"har": har_ref},
        }],
        "endpoints": [],
    }
    ctx = SimpleNamespace(
        upstream_artifacts={"browser_capture": {"browser/crawl_routes.json": crawl}},
        workspace=_Workspace({har_ref: har}),
        scope_engine=_Scope(),
        config={"scope": {"check_dns": False}},
    )

    candidates, unsupported, rejected = discover_sqlmap_candidates(ctx)

    assert rejected == 0
    assert unsupported == []
    assert {row["parameter"] for row in candidates} == {"product", "quantity"}
    assert all(row["parameter_location"] == "json" for row in candidates)
    assert all(row["_request_data"] == '{"product":"book","quantity":2,"password":"[REDACTED]"}' for row in candidates)
    assert all(row["auth_context_status"] == "REFERENCE_ONLY_NOT_REPLAYED" for row in candidates)


def test_sqlmap_command_builder_accepts_form_and_json_post_bodies():
    common = {
        "method": "POST", "parameter": "quantity", "risk": 1,
        "level": 1, "threads": 1, "timeout_sec": 30,
        "techniques": ["B", "E", "U"],
    }
    form_args = _sqlmap(
        "/usr/bin/sqlmap", "https://app.example.test/cart", {
            **common, "data": "product=book&quantity=2",
            "content_type": "application/x-www-form-urlencoded",
        }, None, {"sqlmap_enabled": True},
    )
    json_args = _sqlmap(
        "/usr/bin/sqlmap", "https://app.example.test/api/cart", {
            **common, "data": '{"product":"book","quantity":2}',
            "content_type": "application/json",
        }, "http://127.0.0.1:8080", {"sqlmap_enabled": True},
    )
    assert form_args[form_args.index("--data") + 1] == "product=book&quantity=2"
    assert "Content-Type: application/x-www-form-urlencoded" in form_args
    assert json_args[json_args.index("--data") + 1] == '{"product":"book","quantity":2}'
    assert "Content-Type: application/json" in json_args
    assert "http://127.0.0.1:8080" in json_args


def test_sqlmap_command_builder_rejects_unsupported_body_content_type():
    options = {
        "method": "POST", "parameter": "quantity", "data": "x=1",
        "content_type": "application/octet-stream",
    }
    try:
        _sqlmap("/usr/bin/sqlmap", "https://app.example.test", options, None, {"sqlmap_enabled": True})
    except ValueError as exc:
        assert "content_type" in str(exc)
    else:
        raise AssertionError("unsupported request content type was accepted")

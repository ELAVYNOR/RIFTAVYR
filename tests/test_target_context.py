from __future__ import annotations

import pytest

from security_analyzer.core.target_context import TargetContext


def test_context_is_created_from_cli_target() -> None:
    context = TargetContext("https://app.example.test")
    assert context.policy.root_host == "app.example.test"


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.test/",
        "https://api.app.example.test/v1",
        "http://app.example.test:8080/health",
    ],
)
def test_seed_and_subdomains_are_accepted_without_yaml(url: str) -> None:
    context = TargetContext("https://app.example.test")
    assert context.evaluate_url(url, check_dns=False).allowed


@pytest.mark.parametrize(
    "url",
    [
        "https://unrelated.example.org/",
        "https://example.test.attacker.invalid/",
        "ftp://app.example.test/",
        "https://user:password@app.example.test/",
    ],
)
def test_invalid_or_unrelated_targets_are_rejected(url: str) -> None:
    context = TargetContext("https://app.example.test")
    assert not context.evaluate_url(url, check_dns=False).allowed


def test_scope_yaml_loader_is_not_available() -> None:
    from security_analyzer.core.scope_engine import ScopePolicy

    with pytest.raises(RuntimeError, match="YAML target-scope policies have been removed"):
        ScopePolicy.from_yaml(None)


def test_target_policy_exposes_legacy_consumer_contract() -> None:
    context = TargetContext("https://app.example.test")
    assert context.policy.allowed_domains == ("app.example.test",)
    assert context.policy.allowed_schemes == ("http", "https")
    assert context.policy.allowed_ports == ()
    assert context.policy.allowed_cidrs == ()
    assert context.policy.allow_private_ips is False


def test_scope_engine_preserves_explicit_lab_target_policy() -> None:
    from security_analyzer.core.egress import policy_is_lab_only
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy

    engine = ScopeEngine(
        ScopePolicy(
            allowed_domains=["127.0.0.1"],
            allowed_ports=[8443],
            allow_private_ips=True,
        )
    )
    assert engine._is_ip_permitted("127.0.0.1") == (True, "")
    assert engine.evaluate_url("http://127.0.0.1:8443/", check_dns=False).allowed
    assert not engine.evaluate_url("http://127.0.0.1:8080/", check_dns=False).allowed
    assert policy_is_lab_only(engine.policy)


def test_target_context_respects_subdomain_policy() -> None:
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy

    engine = ScopeEngine(
        ScopePolicy(allowed_domains=["app.example.test"], include_subdomains=False)
    )
    assert engine.evaluate_url("https://app.example.test/", check_dns=False).allowed
    assert not engine.evaluate_url("https://api.app.example.test/", check_dns=False).allowed


def test_target_policy_enforces_excluded_paths_after_normalization() -> None:
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy

    engine = ScopeEngine(
        ScopePolicy(
            allowed_domains=["app.example.test"],
            excluded_paths=["/admin", "/logout"],
        )
    )
    for path in ("/ADMIN", "/admin/users", "/logout;session=1", "/%2e%2e/logout"):
        assert not engine.evaluate_url(f"https://app.example.test{path}").allowed
    assert engine.evaluate_url("https://app.example.test/administrator").allowed


def test_scope_engine_accepts_bracketed_ipv6_root_and_blocks_mapped_loopback() -> None:
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy

    engine = ScopeEngine(
        ScopePolicy(allowed_domains=["::ffff:127.0.0.1"], allow_private_ips=False)
    )
    decision = engine.evaluate_url("https://[::ffff:127.0.0.1]/", check_dns=False)
    assert not decision.allowed


def test_enforce_url_raises_scope_violation_error() -> None:
    from security_analyzer.core.exceptions import ScopeViolationError

    context = TargetContext("https://app.example.test")
    with pytest.raises(ScopeViolationError):
        context.enforce_url("https://unrelated.example.org/", check_dns=False)



def test_coverage_tracker_records_out_of_scope_decisions(tmp_path) -> None:
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://app.example.test")
    coverage = CoverageTracker(workspace)
    coverage.record_out_of_scope(
        "http_probing", "https://outside.example.org/private?token=secret", "host rejected"
    )
    record = workspace.read_json("coverage_summary.json")["out_of_scope"][0]
    assert record["stage_id"] == "http_probing"
    assert record["url"].startswith("https://outside.example.org/private")
    assert "secret" not in record["url"]
    assert record["reason"] == "host rejected"

def test_legacy_policy_matches_canonical_serialization_and_target() -> None:
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.core.target_context import TargetPolicy

    legacy = ScopePolicy(allowed_domains=("example.test",), include_subdomains=False)
    canonical = TargetPolicy(root_host="example.test", include_subdomains=False)
    assert legacy.to_dict() == canonical.to_dict()
    assert ScopeEngine(legacy).policy == ScopeEngine(canonical).policy == canonical
    assert ScopeEngine("https://example.test").policy == TargetContext("https://example.test").policy

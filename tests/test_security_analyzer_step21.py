"""Security Analyzer step 21: specialist agents, vulnerability engine and exploit chains.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_41_specialist_agents_and_delegation.py
- tests/test_42_vulnerability_engine.py
- tests/test_43_exploit_chains_and_exploitation.py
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
# Source section 1/4: test_specialist_agents.py
# ==========================================================================
import contextlib  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402

# ==========================================================================
# Source section 1/2: test_vulnerability_engine_context__methodologies__triage.py
# ==========================================================================
# ============================================================================
# merged from test_vulnerability_engine_context__methodologies.py
# ============================================================================
# ============================================================================
# merged from test_vulnerability_engine_context.py
# ============================================================================
import pytest  # noqa: E402
from security_analyzer.agent_engine.specialists.base import ToolView  # noqa: E402
from security_analyzer.agent_engine.specialists.contracts import ClassificationError  # noqa: E402
from security_analyzer.agent_engine.specialists.registry import SpecialistRegistry  # noqa: E402

from security_analyzer.agent_engine.specialists import SpecialistCoordinator, default_registry  # noqa: E402

# ==========================================================================
# Source section 1/5: test_step4_exploit_chains.py
# ==========================================================================
from security_analyzer.intelligence.exploit_chains import build_chains, check_prerequisites, validate_chain  # noqa: E402
from security_analyzer.intelligence.exploit_chains.graph_adapter import from_attack_graph  # noqa: E402
from security_analyzer.vulnerability_engine.context import AssessmentContext  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_41_specialist_agents_and_delegation.py
# ============================================================================
@contextlib.contextmanager
def _raises(exc):
    try:
        yield
    except exc:
        return
    raise AssertionError(f"{exc.__name__} not raised")


class Scope:
    def enforce_url(self, url, check_dns=True):
        if "evil" in url:
            raise PermissionError("out of scope")


def F(i, cat="sql_injection", ev=("e1",), **kw):
    return {"finding_id": f"rf_{i}", "category": cat, "severity": "HIGH", "endpoint": f"https://a.test/{i}",
            "parameter": "q", "method": "GET", "identity_id": "anonymous", "evidence_ids": list(ev),
            "evidence_complete": bool(ev), "provenance": [{"tool": "nuclei"}], **kw}


def ok_runner(inp, tools, spec):
    return {"task_id": inp["task_id"], "agent_id": spec.agent_id, "finding_id": inp["finding_id"],
            "category": inp["category"], "verdict": "supported", "summary": "s", "reasoning_summary": "r",
            "evidence_refs": ["e1"]}


def coord(runner=ok_runner, **kw):
    return SpecialistCoordinator(scope_engine=Scope(), tool_executors={"http_probe": lambda **a: "ok"},
                                 runner=runner, **kw)


def test_category_routing_and_xss_never_gets_sqli():
    reg = default_registry()
    assert reg.for_category("sql_injection").spec.agent_id == "injection_specialist"
    assert reg.for_category("cross_site_scripting").spec.agent_id == "xss_specialist"
    with _raises(ClassificationError):
        reg.get("xss_specialist").build_input({"category": "sql_injection", "task_id": "t"})


def test_tool_permissions_and_scope():
    spec = default_registry().get("xss_specialist").spec
    tv = ToolView(spec, {"http_probe": lambda **a: 1, "scanner_gateway": lambda **a: 1}, Scope(), threading.Event(),
                  time.monotonic() + 5)
    with _raises(PermissionError):
        tv.call("scanner_gateway", target="https://a.test")      # not in xss allow-list
    with _raises(PermissionError):
        tv.call("http_probe", url="https://evil.test/")          # scope enforced
    assert tv.call("http_probe", url="https://a.test/") == 1


def test_duplicate_tasks_detected_and_confirmed_skipped():
    c = coord()
    tasks, skipped = c.plan([F(1), F(1), F(2, endpoint="https://a.test/1")], exploitation=[])
    assert len(tasks) == 1
    tasks, skipped = c.plan([F(1), F(3)], exploitation=[{"finding_id": "rf_3", "status": "confirmed"}])
    assert [t["finding_id"] for t in tasks] == ["rf_1"] and skipped[0]["reason"].startswith("exploitation")


def test_failure_isolation_and_schema_enforcement():
    def runner(inp, tools, spec):
        if inp["finding_id"] == "rf_1":
            raise RuntimeError("boom")
        if inp["finding_id"] == "rf_2":
            return {"garbage": True}
        return ok_runner(inp, tools, spec)
    c = coord(runner)
    tasks, _ = c.plan([F(1), F(2), F(3)])
    rep = c.run(tasks)
    st = {d["finding_id"]: d["status"] for d in rep["decisions"]}
    assert st == {"rf_1": "failed", "rf_2": "failed", "rf_3": "completed"}
    assert len(rep["results"]) == 1


def test_reviewer_challenges_unsupported_claims():
    def runner(inp, tools, spec):
        out = ok_runner(inp, tools, spec)
        out["evidence_refs"] = ["fabricated"]
        return out
    c = coord(runner)
    rep = c.run(c.plan([F(1)])[0])
    assert rep["reviews"][0]["verdict"] == "challenged"


def test_reviewer_flags_disagreement_with_exploitation():
    def runner(inp, tools, spec):
        out = ok_runner(inp, tools, spec)
        out["verdict"] = "unsupported"
        return out
    c = coord(runner)
    tasks, _ = c.plan([F(1)])
    tasks[0]["context"]["exploitation"] = {"status": "confirmed"}
    assert c.run(tasks)["reviews"][0]["verdict"] == "disagreement"


def test_concurrency_limit_and_cancellation():
    def slow(inp, tools, spec):
        time.sleep(0.2)
        return ok_runner(inp, tools, spec)
    c = coord(slow, max_concurrency=2)
    rep = c.run(c.plan([F(i, cat=cat) for i, cat in enumerate(
        ["sql_injection", "cross_site_scripting", "server_side_request_forgery", "broken_access_control", "api_exposure"])])[0])
    assert rep["peak_concurrency"] <= 2
    c2 = coord(slow, max_concurrency=1)
    tasks = c2.plan([F(i) for i in range(4)])[0]
    c2.cancel.set()
    assert all(d["status"] == "cancelled" for d in c2.run(tasks)["decisions"])


def test_no_overwrite_of_other_agents_result():
    c = coord()
    assert c.store.write("xss_specialist", "t1", {"x": 1})
    assert not c.store.write("injection_specialist", "t1", {"x": 2})


def test_duplicate_registration_rejected():
    reg = SpecialistRegistry()
    sp = default_registry().get("xss_specialist")
    reg.register(sp)
    with _raises(ValueError):
        reg.register(sp)


def test_run_specialists_publishes_and_feeds_reconciliation(tmp_path):
    import json

    from security_analyzer.agent_engine.specialists import run_specialists
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.reconciliation import reconcile_workspace
    (tmp_path / "p").mkdir()
    ws = WorkspaceManager(project_root=tmp_path / "p")
    ws.init_scan("https://a.test", scan_id="s1")
    ws.write_json_atomic("reconciliation/reconciled_findings.json", {"data": [F(1)]})
    man = run_specialists(ws, Scope(), ok_runner, {})
    assert man["counts"]["by_status"] == {"completed": 1} and man["exploitation_candidates"] == ["rf_1"]
    res = reconcile_workspace(ws, "s1")
    assert any(p["tool"] == "injection_specialist" for f in res["reconciled"] for p in f["provenance"])
    assert json.loads(ws.resolve_path("agents/specialist_manifest.json").read_text())["files"]["findings"]["sha256"]


# ==========================================================================
# Source section 2/4: test_specialist_pipeline_integration.py
# ==========================================================================
import json  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

from security_analyzer.agent_engine.specialists.stage_hook import maybe_run_specialists  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.final_audit import audits  # noqa: E402
from security_analyzer.reconciliation import reconcile_workspace  # noqa: E402


class Scope__2:
    def enforce_url(self, url, check_dns=True):
        return None


def _finding(i, ev=("e1",)):
    return {"finding_id": f"rf_{i}", "category": "sql_injection", "severity": "HIGH",
            "endpoint": f"https://a.test/{i}", "parameter": "q", "method": "GET", "identity_id": "anonymous",
            "evidence_ids": list(ev), "evidence_complete": bool(ev), "provenance": [{"tool": "nuclei"}]}


def _ws(tmp_path, rows):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://a.test", scan_id="s1")
    ws.write_json_atomic("reconciliation/reconciled_findings.json", {"data": rows})
    return ws


def test_disabled_by_default(tmp_path):
    ws = _ws(tmp_path, [_finding(1)])
    assert maybe_run_specialists(ws, Scope__2(), {}) is None
    assert not ws.resolve_path("agents/specialist_manifest.json").exists()


def test_enabled_runs_specialists_and_feeds_reconciliation(tmp_path):
    ws = _ws(tmp_path, [_finding(1), _finding(2, ev=())])
    manifest = maybe_run_specialists(ws, Scope__2(), {"specialists": {"enabled": True}})
    assert manifest["counts"]["tasks"] == 2
    results = json.loads(ws.resolve_path("agents/specialist_results.json").read_text())["data"]
    verdicts = {r["finding_id"]: r["verdict"] for r in results}
    assert verdicts["rf_1"] == "supported" and verdicts["rf_2"] == "inconclusive"
    assert "confirmed" not in verdicts.values()
    res = reconcile_workspace(ws, "s1")
    assert any(p["tool"] == "injection_specialist" for f in res["reconciled"] for p in f["provenance"])


def test_custom_runner_path_must_be_inside_package(tmp_path):
    ws = _ws(tmp_path, [_finding(1)])
    with pytest.raises(ValueError):
        maybe_run_specialists(ws, Scope__2(), {"specialists": {"enabled": True, "runner": "os:system"}})


def test_evidence_verifier_invokes_the_hook():
    src = Path(__import__("security_analyzer.verification.evidence_verifier", fromlist=["x"]).__file__).read_text()
    assert "maybe_run_specialists" in src


def test_final_audit_a5_now_passes():
    a5 = next(c for c in audits.stage_integration_audit()["checks"] if c["id"] == "A5")
    assert a5["status"] == "PASS", a5


# ==========================================================================
# Source section 3/4: test_response_differential__specialist_profiles.py
# ==========================================================================
# ============================================================================
# merged from test_response_differential.py
# ============================================================================

from security_analyzer.deep_checks.response_diff import (  # noqa: E402
    ResponseFingerprint,
    compare_response_fingerprints,
)


def _fp(identity, status, body_hash, keys):
    return ResponseFingerprint(
        identity_id=identity,
        url="https://api.example.test/resource/1",
        method="GET",
        status_code=status,
        content_type="application/json",
        content_length=20,
        redirect_location="",
        normalized_body_sha256=body_hash,
        json_keys=keys,
        is_json=True,
        looks_like_login_page=False,
    )


def test_identity_differential_reports_added_removed_fields_without_verdict():
    left = _fp("user_a", 200, "a" * 64, ["id", "email"])
    right = _fp("user_b", 200, "b" * 64, ["id", "email", "role"])
    diff = compare_response_fingerprints(left, right)
    assert diff.status_changed is False
    assert diff.body_hash_equal is False
    assert diff.added_json_keys == ["role"]
    assert diff.removed_json_keys == []
    assert diff.same_successful_representation is False


def test_response_differential_recognizes_same_successful_representation():
    left = _fp("owner", 200, "a" * 64, ["id", "name"])
    right = _fp("attacker", 200, "a" * 64, ["id", "name"])
    assert compare_response_fingerprints(left, right).same_successful_representation is True


# ============================================================================
# merged from test_specialist_profiles.py
# ============================================================================
from security_analyzer.intelligence.specialist_profiles import (  # noqa: E402
    get_specialist_profile,
    infer_specialist_profile,
    profile_skills,
    resolve_specialist_profile,
    specialist_profiles,
)


def test_catalog_has_all_step_one_specialist_domains():
    expected = {
        "sql_injection", "xss", "ssrf", "ssti", "xxe", "command_injection",
        "path_traversal", "authentication", "authorization_idor",
        "business_logic", "api_security", "jwt_oauth", "file_upload",
        "deserialization", "csrf_cors", "http_protocol", "cloud_infrastructure",
        "reconnaissance", "browser_application", "source_code", "exploit_research",
        "verification", "reporting", "vulnerability_investigation",
    }
    assert expected == {profile.profile_id for profile in specialist_profiles()}


def test_profile_resolution_handles_canonical_aliases():
    assert resolve_specialist_profile("sql_injection").profile_id == "sql_injection"
    assert resolve_specialist_profile("cross site scripting").profile_id == "xss"
    assert resolve_specialist_profile("bola").profile_id == "authorization_idor"
    assert resolve_specialist_profile("jwt").profile_id == "jwt_oauth"
    assert resolve_specialist_profile("graphql").profile_id == "api_security"
    assert get_specialist_profile("graphql").profile_id == "api_security"


def test_profile_skills_are_unique_and_bounded():
    for profile in specialist_profiles():
        skills = profile_skills(profile)
        assert 1 <= len(skills) <= 5
        assert len(skills) == len(set(skills))


def test_inference_uses_explicit_skill_before_free_text():
    profile = infer_specialist_profile(
        name="General Specialist",
        task="Investigate an unrelated endpoint",
        skills=["vulnerabilities/xss"],
    )
    assert profile is not None
    assert profile.profile_id == "xss"


def test_unknown_explicit_profile_is_not_silently_mapped():
    assert get_specialist_profile("not_a_real_profile") is None



def test_step_one_agent_role_profiles_resolve_and_use_existing_skills():
    expected = {
        "reconnaissance": "reconnaissance",
        "browser": "browser_application",
        "source_code": "source_code",
        "exploit_research": "exploit_research",
        "evidence_verification": "verification",
        "report_generation": "reporting",
    }
    for category, profile_id in expected.items():
        profile = resolve_specialist_profile(category)
        assert profile is not None
        assert profile.profile_id == profile_id

    from security_analyzer.agent_engine.skills import validate_requested_skills

    for profile in specialist_profiles():
        assert validate_requested_skills(list(profile.skills)) is None, profile.profile_id


# ==========================================================================
# Source section 4/4: test_step6_delegation.py
# ==========================================================================
import pytest  # noqa: E402

from security_analyzer.intelligence.delegation import DelegationError, DelegationScheduler  # noqa: E402
from security_analyzer.intelligence.threat_model import ThreatModel  # noqa: E402


def test_delegation_dedup_prereq_and_priority():
    s = DelegationScheduler()
    a = s.propose(category="sql_injection", endpoint="/x?id=1", finding_id="f1", priority=1)
    assert s.propose(category="sql_injection", endpoint="/x?id=1", finding_id="f1")["task_id"] == a["task_id"]
    b = s.propose(category="broken_access_control", endpoint="/x?id=1", finding_id="f2", prerequisites=(a["task_id"],), priority=9)
    assert s.ready() == [a]  # b blocked until a completes
    s.start(a["task_id"], worker_id="sql_agent")
    s.complete(a["task_id"], confirmed_by="reviewer", confirmed=True)
    assert s.ready() == [b]


def test_agent_cannot_confirm_own_hypothesis():
    s = DelegationScheduler()
    t = s.propose(category="cross_site_scripting", endpoint="/s", creator="xss_agent")
    s.start(t["task_id"], worker_id="xss_agent")
    with pytest.raises(DelegationError):
        s.complete(t["task_id"], confirmed_by="xss_agent", confirmed=True)


def test_recovery_preserves_completed_resumes_running():
    s = DelegationScheduler()
    a = s.propose(category="ssrf", endpoint="/f", finding_id="f1")
    s.start(a["task_id"], worker_id="ssrf_agent")
    s.complete(a["task_id"], confirmed_by="reviewer", confirmed=False)
    b = s.propose(category="ssrf", endpoint="/g", finding_id="f2")
    s.start(b["task_id"], worker_id="ssrf_agent")
    r = DelegationScheduler.restore(s.snapshot())
    assert r.tasks[a["task_id"]]["status"] == "completed" and r.tasks[b["task_id"]]["status"] == "pending"


class _WS:
    scan_id = "scan1"
    def __init__(self): self.d = {}
    def write_json_atomic(self, p, v): self.d[p] = v
    def read_json(self, p): return self.d[p]


def test_threat_model_amendment_requires_provenance():
    ws = _WS(); tm = ThreatModel(ws)  # noqa: E702
    tm.generate(target="https://t", assets=[], entrypoints=[])
    m = tm.amend("unresolved_hypotheses", {"question": "idor on /api/1"}, source="recon_agent", confidence=0.6)
    e = m["unresolved_hypotheses"][0]
    assert e["_source"] == "recon_agent" and e["_confidence"] == 0.6
    with pytest.raises(ValueError):
        tm.amend("unresolved_hypotheses", {}, source="", confidence=0.5)


# ============================================================================
# Merged from legacy tests/test_42_vulnerability_engine.py
# ============================================================================
def test_context_rejects_out_of_scope_targets():
    context = AssessmentContext("scan", "agent", "api_security", lambda _url: False)
    with pytest.raises(PermissionError):
        context.validate_target("https://outside.example/")


def test_context_rejects_non_http_urls_and_credentials():
    context = AssessmentContext("scan", "agent", "api_security", lambda _url: True)
    with pytest.raises(ValueError):
        context.validate_target("file:///etc/passwd")
    with pytest.raises(ValueError):
        context.validate_target("https://user:pass@example.test/")


def test_context_accepts_in_scope_http_target():
    context = AssessmentContext("scan", "agent", "api_security", lambda _url: True)
    assert context.validate_target("https://example.test/path") == "https://example.test/path"


# ============================================================================
# merged from test_vulnerability_engine_methodologies.py
# ============================================================================
from security_analyzer.vulnerability_engine.methodologies import (  # noqa: E402
    build_safe_canary_plan,
    extract_parameter_names,
    matching_parameters,
    technology_signals,
)


def test_parameter_extraction_deduplicates_query_and_metadata():
    names = extract_parameter_names(
        "https://example.test/search?q=x&id=1",
        {"query_param_names": ["q", "page"], "parameter_names": ["id", "sort"]},
    )
    assert names == ["q", "id", "page", "sort"]


def test_category_parameter_hints_prioritize_relevant_inputs():
    assert matching_parameters("ssrf", ["page", "callback_url", "search"]) == ["callback_url"]


def test_technology_signals_are_normalized_and_bounded():
    assert technology_signals({"technologies": [" Django ", "PostgreSQL", "django"]}) == [
        "django", "postgresql"
    ]


def test_canary_plans_do_not_claim_to_send_requests():
    plan = build_safe_canary_plan("xss", "q")
    assert plan["execution"] == "manual_or_approved_read_only"
    assert plan["marker"].startswith("<qv-canary>")


# ============================================================================
# merged from test_vulnerability_engine_triage.py
# ============================================================================

from security_analyzer.vulnerability_engine.verifiers import triage_scanner_output  # noqa: E402


def test_nuclei_jsonl_becomes_unverified_candidates():
    row = {
        "template-id": "xss/reflection",
        "matched-at": "https://example.test/search?q=x",
        "info": {"name": "Reflected XSS signal", "severity": "medium"},
    }
    candidates = triage_scanner_output(
        "nuclei", json.dumps(row), category="xss", target="https://example.test/"
    )
    assert len(candidates) == 1
    assert candidates[0]["status"] == "unverified_candidate"
    assert candidates[0]["confirmed"] is False
    assert candidates[0]["verification_required"] == "stage_19"


def test_sqlmap_error_message_alone_is_not_a_candidate():
    candidates = triage_scanner_output(
        "sqlmap", "You have an error in your SQL syntax",
        category="sql_injection", target="https://example.test/",
    )
    assert candidates == []


def test_sqlmap_positive_signal_is_still_unverified():
    candidates = triage_scanner_output(
        "sqlmap", "Parameter 'id' appears to be injectable. The parameter is vulnerable.",
        category="sql_injection", target="https://example.test/item?id=1",
    )
    assert len(candidates) == 1
    assert candidates[0]["confirmed"] is False


# ==========================================================================
# Source section 2/2: test_vulnerability_engine_profiles__response_analysis.py
# ==========================================================================
# ============================================================================
# merged from test_vulnerability_engine_profiles.py
# ============================================================================
import pytest  # noqa: E402

from security_analyzer.vulnerability_engine.base import AssessmentMode, AssessmentRequest, CandidateStatus  # noqa: E402
from security_analyzer.vulnerability_engine.dispatcher import VulnerabilityDispatcher  # noqa: E402
from security_analyzer.vulnerability_engine.profiles import methodology_profiles  # noqa: E402


def test_methodology_catalog_has_all_roadmap_categories():
    expected = {
        "sql_injection", "xss", "ssrf", "ssti", "xxe", "command_injection",
        "path_traversal", "authentication", "authorization_idor", "business_logic",
        "api_security", "jwt_oauth", "file_upload", "deserialization", "csrf_cors",
        "http_protocol", "cloud_infrastructure",
    }
    assert expected <= {item.profile_id for item in methodology_profiles()}


def test_idor_and_business_logic_delegate_to_existing_stages():
    dispatcher = VulnerabilityDispatcher()
    idor = dispatcher.plan(AssessmentRequest("idor", "https://example.test/api/item/1"))
    logic = dispatcher.plan(AssessmentRequest("business_logic", "https://example.test/checkout"))
    assert idor.status is CandidateStatus.DELEGATED
    assert idor.delegated_stage == "authorization_idor"
    assert logic.status is CandidateStatus.DELEGATED
    assert logic.delegated_stage == "business_logic_checks"


def test_manual_categories_do_not_execute_scanners():
    dispatcher = VulnerabilityDispatcher()
    result = dispatcher.plan(AssessmentRequest("ssrf", "https://example.test/fetch?url=x"))
    assert result.mode == AssessmentMode.MANUAL.value
    assert result.status is CandidateStatus.NOT_TESTED


def test_unknown_category_is_rejected():
    with pytest.raises(ValueError, match="unsupported vulnerability category"):
        VulnerabilityDispatcher().plan(
            AssessmentRequest("arbitrary-command", "https://example.test/")
        )


@pytest.mark.asyncio
async def test_sql_injection_uses_only_fixed_sqlmap_options():
    calls = []

    async def runner(tool, target, options):
        calls.append((tool, target, options))
        return {"status": "succeeded", "exit_code": 0, "stdout": "no injection point found"}

    result = await VulnerabilityDispatcher().assess(
        AssessmentRequest("sqli", "https://example.test/item?id=7", parameter="id"),
        scanner_runner=runner,
    )
    assert calls[0][0] == "sqlmap"
    assert calls[0][2] == {"techniques": ["B", "E", "U"], "parameter": "id"}
    assert result.status is CandidateStatus.NO_SIGNAL


@pytest.mark.asyncio
async def test_approval_required_profile_runs_only_when_host_approval_gate_is_passed():
    calls = []

    async def runner(tool, target, options):
        calls.append(tool)
        return {"status": "succeeded", "exit_code": 0, "stdout": ""}

    dispatcher = VulnerabilityDispatcher()
    blocked = await dispatcher.assess(
        AssessmentRequest("ssti", "https://example.test/render"),
        scanner_runner=runner,
    )
    assert blocked.status is CandidateStatus.BLOCKED
    assert calls == []

    approved = await dispatcher.assess(
        AssessmentRequest("ssti", "https://example.test/render", explicit_authorization=True),
        scanner_runner=runner,
    )
    assert approved.status is CandidateStatus.NO_SIGNAL
    assert calls == ["nuclei"]


@pytest.mark.asyncio
async def test_time_based_sqlmap_is_requested_as_explicit_technique():
    calls = []

    async def runner(tool, target, options):
        calls.append(options)
        return {"status": "succeeded", "exit_code": 0, "stdout": ""}

    await VulnerabilityDispatcher().assess(
        AssessmentRequest(
            "sql_injection",
            "https://example.test/item?id=1",
            parameter="id",
            requested_techniques=("time-based",),
        ),
        scanner_runner=runner,
    )
    assert calls[0]["techniques"] == ["B", "E", "U", "T"]


def test_requested_technique_must_belong_to_profile():
    with pytest.raises(ValueError, match="unsupported techniques"):
        VulnerabilityDispatcher().plan(
            AssessmentRequest(
                "xss", "https://example.test/search?q=x",
                requested_techniques=("time-based",),
            )
        )


# ============================================================================
# merged from test_vulnerability_engine_response_analysis.py
# ============================================================================
from security_analyzer.deep_checks.response_diff import (  # noqa: E402
    ResponseFingerprint as ResponseFingerprint__42_vulnerability_engine,
)
from security_analyzer.vulnerability_engine.methodologies import (  # noqa: E402
    compare_response_fingerprints as compare_response_fingerprints__42_vulnerability_engine,
)


def _fingerprint(*, status=200, body_hash="a", length=10, content_type="application/json", redirect=""):
    return ResponseFingerprint__42_vulnerability_engine(
        identity_id="anonymous",
        url="https://example.test/api",
        method="GET",
        status_code=status,
        content_type=content_type,
        content_length=length,
        redirect_location=redirect,
        normalized_body_sha256=body_hash,
    )


def test_response_comparison_reports_deltas_without_asserting_vulnerability():
    baseline = _fingerprint()
    candidate = _fingerprint(status=500, body_hash="b", length=25, content_type="text/html")
    delta = compare_response_fingerprints__42_vulnerability_engine(baseline, candidate)
    assert delta.status_changed is True
    assert delta.content_type_changed is True
    assert delta.body_changed is True
    assert delta.content_length_delta == 15
    assert "confirmed" not in delta.to_dict()


# ============================================================================
# Merged from legacy tests/test_43_exploit_chains_and_exploitation.py
# ============================================================================
class Scope__43_exploit_chains_and_expl:
    def enforce_url(self, url, check_dns=True):
        if not url.startswith("https://authorized.test/"):
            raise PermissionError("out of scope")


SCOPE = Scope__43_exploit_chains_and_expl()
F__43_exploit_chains_and_expl = [
    {"finding_id": "f1", "category": "authentication", "endpoint": "https://authorized.test/api/users/1",
     "proof_level": 2, "proof_evidence_ids": ["e1"]},
    {"finding_id": "f2", "category": "idor_bola", "endpoint": "https://authorized.test/api/users/1",
     "proof_level": 2, "proof_evidence_ids": ["e2"]},
]


def test_candidate_chain_built_from_findings_and_scope_checked():
    chains = build_chains(F__43_exploit_chains_and_expl, scope_engine=SCOPE)
    assert chains and chains[0].state == "candidate" and len(chains[0].steps) == 2
    assert chains[0].scope_authorized


def test_unverified_transition_blocks_full_validation():
    chain = build_chains(F__43_exploit_chains_and_expl, scope_engine=SCOPE)[0]
    chain.steps[1].transition_verified = True
    result = validate_chain(chain)
    assert result.state == "partially_demonstrated"
    assert "final impact" in result.failures[0]


def test_fully_verified_requires_independent_impact_evidence():
    chain = build_chains(F__43_exploit_chains_and_expl, scope_engine=SCOPE)[0]
    chain.steps[1].transition_verified = True
    class IndependentVerifier:
        def validate_chain_impact(self, candidate):
            assert candidate.chain_id == chain.chain_id
            return {"verified": True, "validator_id": "independent-reviewer",
                    "validation_id": "iv-1", "evidence_ids": ["e1", "e2"],
                    "impact": {"cross_tenant": True, "confidentiality": True}}

    result = validate_chain(chain, impact_verifier=IndependentVerifier())
    assert result.state == "fully_verified"
    assert result.impact["impact_band"] in ("high", "critical")


def test_missing_scope_or_evidence_keeps_chain_unverified():
    out_of_scope = [{**F__43_exploit_chains_and_expl[0], "endpoint": "https://evil.test/api/users/1"},
                    {**F__43_exploit_chains_and_expl[1], "endpoint": "https://evil.test/api/users/1"}]
    chain = build_chains(out_of_scope, scope_engine=SCOPE)[0]
    chain.steps[1].transition_verified = True
    assert validate_chain(chain).state == "partially_demonstrated"
    weak = [{**row, "proof_level": 0} for row in F__43_exploit_chains_and_expl]
    chain = build_chains(weak, scope_engine=SCOPE)[0]
    assert validate_chain(chain).state == "candidate" and check_prerequisites(chain)


def test_cross_endpoint_requires_explicit_evidence_backed_relationship():
    second = {**F__43_exploit_chains_and_expl[1], "endpoint": "https://authorized.test/api/orders/1"}
    assert build_chains([F__43_exploit_chains_and_expl[0], second], scope_engine=SCOPE) == []
    relationship = {"from_finding_id": "f1", "to_finding_id": "f2", "relation": "workflow_transition",
                    "evidence_ids": ["transition-evidence"], "provenance": "verified-workflow-observation",
                    "transition_verified": True}
    chains = build_chains([F__43_exploit_chains_and_expl[0], second], scope_engine=SCOPE, relationships=[relationship])
    assert len(chains) == 1 and chains[0].steps[1].transition_verified


def test_graph_adapter_requires_real_finding_mapping_and_scope():
    graph = {"candidate_vulnerability_chains": [{"chain_id": "chain_x", "rule": "r",
              "steps": [{"category": "authentication", "hypothesis_node": "n1"},
                        {"category": "idor_bola", "hypothesis_node": "n2"}]}]}
    mapping = {
        "n1": {"finding_id": "f1", "category": "authentication", "endpoint": F__43_exploit_chains_and_expl[0]["endpoint"],
               "proof_level": 2, "proof_evidence_ids": ["e1"]},
        "n2": {"finding_id": "f2", "category": "idor_bola", "endpoint": F__43_exploit_chains_and_expl[1]["endpoint"],
               "proof_level": 1, "proof_evidence_ids": ["e2"]},
    }
    plans = from_attack_graph(graph, mapping, scope_engine=SCOPE)
    assert plans[0].steps[0].finding_id == "f1" and plans[0].steps[1].proof_level == 1
    assert plans[0].scope_authorized


# ==========================================================================
# Source section 2/5: test_step1_exploit_chain_production_integration.py
# ==========================================================================
from security_analyzer.intelligence.exploit_chains.integration import integrate_exploit_chains  # noqa: E402


class Workspace:
    scan_id = "scan-step1"

    def __init__(self):
        self.docs = {
            "reconciliation/reconciled_findings.json": {"data": [
                {"finding_id": "f-auth", "category": "authentication", "endpoint": "https://authorized.test/api/users/1",
                 "proof_level": 2, "proof_evidence_ids": ["e-auth"]},
                {"finding_id": "f-idor", "category": "idor_bola", "endpoint": "https://authorized.test/api/users/1",
                 "proof_level": 2, "proof_evidence_ids": ["e-idor"]},
            ]},
            "analysis/attack_surface_graph.json": {"scan_id": "scan-step1", "nodes": [], "edges": [],
                "candidate_vulnerability_chains": []},
        }

    def read_json(self, path):
        if path not in self.docs:
            raise FileNotFoundError(path)
        return self.docs[path]

    def write_json_atomic(self, path, value):
        self.docs[path] = value


def test_chain_integration_persists_candidates_and_planner_context():
    workspace = Workspace()
    summary = integrate_exploit_chains(workspace, Scope__43_exploit_chains_and_expl())
    artifact = workspace.docs["exploitation/exploit_chains.json"]
    assert summary["partially_demonstrated"] == 1
    assert artifact["execution_enabled"] is False
    chain = artifact["chains"][0]
    assert {step["finding_id"] for step in chain["steps"]} == {"f-auth", "f-idor"}
    assert chain["state"] == "partially_demonstrated"
    planner = workspace.docs["analysis/adaptive_investigation.json"]
    candidates = planner["pipeline_seed"]["exploit_chain_candidates"]
    assert len(candidates) == 1 and candidates[0]["dispatchable"] is False


# ==========================================================================
# Source section 3/5: test_step2_exploitation_proof.py
# ==========================================================================
import pytest as pytest__43_exploit_chains_and_expl  # noqa: E402
from security_analyzer.exploitation.task_builder import build_tasks  # noqa: E402

from security_analyzer.exploitation.proof import ProofLevel, classify  # noqa: E402
from security_analyzer.exploitation.queue_manager import InvalidTransition, QueueManager  # noqa: E402

EV = {"sha256": "a" * 64, "invocation_id": "inv1", "artifact_sha256": "b" * 64}
TASK = {"category": "sql_injection", "target_url": "https://t/x?id=1", "proof_requirement": "response_differential", "risk": "low"}


def test_proof_levels_and_confirmed_gate():
    c = classify({"outcome": "successful", "evidence": EV, "reproducible": True,
                  "deterministic": True, "proof_requirement_met": True}, TASK)
    assert c["proof_level"] == ProofLevel.CONFIRMED and c["publishable_as_confirmed"]
    partial = classify({"outcome": "successful", "evidence": EV}, TASK)
    assert partial["proof_level"] == ProofLevel.PARTIAL and not partial["publishable_as_confirmed"]


def test_failed_test_is_not_false_positive_and_has_counterevidence():
    c = classify({"outcome": "unsuccessful", "evidence": {}, "reason": "no diff"}, TASK)
    assert c["classification"] == "inconclusive"  # never "secure"
    ce = c["counterevidence"]
    assert ce["failed_attempts"] and "does not establish" in ce["remaining_uncertainty"]
    fp = classify({"outcome": "unsuccessful", "evidence": EV, "disproved": True}, TASK)
    assert fp["classification"] == "false_positive"


def test_state_changing_risk_does_not_prove_high_impact():
    state_changing = {**TASK, "risk": "state_changing"}
    result = {"outcome": "successful", "evidence": EV, "reproducible": True,
              "deterministic": True, "proof_requirement_met": True, "high_impact": True}
    assert classify(result, state_changing)["proof_level"] == ProofLevel.CONFIRMED

    result["evidence"]["evidence_id"] = "ev-1"
    result["impact_validation"] = {
        "verified": True, "validator_id": "independent-validator",
        "evidence_ids": ["ev-1"], "impact": {"cross_tenant": True},
    }
    assert classify(result, state_changing)["proof_level"] == ProofLevel.HIGH_IMPACT


def test_proof_ignores_severity_and_confidence():
    a = classify({"outcome": "successful", "evidence": EV, "reproducible": True,
                  "deterministic": True, "proof_requirement_met": True}, TASK)
    b = classify({"outcome": "successful", "evidence": EV, "reproducible": True,
                  "deterministic": True, "proof_requirement_met": True, "severity": "CRITICAL", "confidence": 0.1}, TASK)
    assert a["proof_level"] == b["proof_level"]


def test_task_contract_fields_and_prerequisites():
    tasks, skipped = build_tasks(
        [{"finding_id": "f1", "category": "sql_injection", "endpoint": "https://t/x?id=1",
          "title": "sqli?", "prerequisite_task_ids": ["xt_prev"]}], {"f1"}, "scan1")
    assert not skipped and tasks[0]["hypothesis"] == "sqli?" and tasks[0]["prerequisites"] == ["xt_prev"]
    assert tasks[0]["required_evidence"] and tasks[0]["execution_budget"]["max_attempts"] > 0


class _WS__43_exploit_chains_and_expl:
    def __init__(self): self.d = {}
    def read_json(self, p): raise ValueError("missing")
    def write_json_atomic(self, p, v): self.d[p] = v


def test_queue_blocks_until_prerequisites_completed():
    qm = QueueManager(_WS__43_exploit_chains_and_expl(), "s", "e")
    qm.register({"task_id": "a", "finding_id": "f1", "prerequisites": ["b"]})
    qm.register({"task_id": "b", "finding_id": "f2"})
    for s in ("VALIDATED", "QUEUED"):
        qm.transition("a", s)
    with pytest__43_exploit_chains_and_expl.raises(InvalidTransition):
        qm.transition("a", "ASSIGNED")
    for s in ("VALIDATED", "QUEUED", "ASSIGNED", "RUNNING", "COMPLETED"):
        qm.transition("b", s)
    assert qm.transition("a", "ASSIGNED")["state"] == "ASSIGNED"  # traceable a->b chain unblocked


# ==========================================================================
# Source section 4/5: test_exploitation_collector.py
# ==========================================================================
from security_analyzer.exploitation.policy import ExploitationPolicy  # noqa: E402

from security_analyzer.exploitation.collector import ExploitationCollector  # noqa: E402

REC = [{"finding_id": "rf_1", "reconciliation_id": "rec_1", "category": "sql_injection", "severity": "HIGH",
        "endpoint": "https://a.test/s?q=", "method": "GET", "parameter": "q", "evidence_ids": ["e1"],
        "evidence_complete": True},
       {"finding_id": "rf_src", "category": "sql_injection", "severity": "HIGH", "endpoint": "", "evidence_ids": []}]
NOW = "2026-01-01T00:00:00+00:00"


def _col():
    tasks, skipped = build_tasks(REC, {"rf_1", "rf_src"}, "s1")
    return tasks, skipped, ExploitationCollector(tasks, {"rf_1", "rf_src"}, {"inv1"})


def _res(task, **kw):
    return {"task_id": task["task_id"], "finding_id": task["finding_id"], "outcome": "successful",
            "agent_or_tool": "t", "stage_id": "s", "timestamp": NOW, **kw}


def test_tasks_only_from_queue_and_source_only_skipped():
    tasks, skipped, _ = _col()
    assert len(tasks) == 1 and skipped[0]["finding_id"] == "rf_src"


def test_unknown_finding_rejected():
    tasks, _, c = _col()
    assert c.submit({**_res(tasks[0]), "finding_id": "nope"}) is None and c.rejected


def test_ai_claim_without_evidence_not_confirmed():
    tasks, _, c = _col()
    r = c.submit(_res(tasks[0], source_kind="ai_claim", reproducible=True, deterministic=True, proof_requirement_met=True))
    assert r["status"] == "inconclusive"


def test_invalid_evidence_reference_rejected():
    tasks, _, c = _col()
    ev = {"invocation_id": "ghost", "sha256": "a" * 64, "artifact_sha256": "b" * 64, "finding_id": "rf_1"}
    assert c.submit(_res(tasks[0], evidence=ev)) is None


def test_confirmed_with_evidence_and_repeat_no_duplicate():
    tasks, _, c = _col()
    ev = {"invocation_id": "inv1", "sha256": "a" * 64, "artifact_sha256": "b" * 64, "finding_id": "rf_1",
          "request_id": "q", "response_id": "r"}
    kw = dict(evidence=ev, reproducible=True, deterministic=True, proof_requirement_met=True, reproduction_steps=["x"])
    assert c.submit(_res(tasks[0], **kw))["status"] == "confirmed"
    c.submit(_res(tasks[0], timestamp="2026-01-02T00:00:00+00:00", **kw))
    assert len(c.results) == 1


def test_failed_replay_is_inconclusive_not_false_positive():
    tasks, _, c = _col()
    assert c.submit(_res(tasks[0], outcome="unsuccessful"))["status"] == "inconclusive"


def test_policy_blocks_out_of_scope_and_state_changing():
    class Scope:
        def enforce_url(self, url, check_dns=True):
            if "evil" in url:
                raise PermissionError("out")
    t = build_tasks(REC, {"rf_1"}, "s1")[0][0]
    assert ExploitationPolicy(Scope()).evaluate(t)[0]
    assert not ExploitationPolicy(Scope()).evaluate({**t, "target_url": "https://evil.test/"})[0]
    assert not ExploitationPolicy(Scope()).evaluate({**t, "method": "POST", "risk": "state_changing"})[0]


# ==========================================================================
# Source section 5/5: test_application_intelligence_graph.py
# ==========================================================================

from security_analyzer.agent_engine.specialists import run_specialists  # noqa: E402
from security_analyzer.integrations.sast.agentic import run_agentic_analysis  # noqa: E402
from security_analyzer.integrations.sast.agentic.graph_query import view_for  # noqa: E402
from security_analyzer.integrations.sast.agentic.graph_validator import validate_graph  # noqa: E402

APP = '''
from flask import Flask, request
from auth import login_required
app = Flask(__name__)

@app.route("/search")
def search():
    q = request.args.get("q")
    cur.execute(f"SELECT * FROM items WHERE n = '{q}'")
    return "ok"

@app.route("/admin/delete", methods=["POST"])
@login_required
def delete():
    return "x"
'''


class Scope__5:
    def enforce_url(self, url, check_dns=True):
        return None


def setup(tmp_path, runtime=None, openapi=None):
    (tmp_path / "p").mkdir()
    ws = WorkspaceManager(project_root=tmp_path / "p")
    ws.init_scan("https://a.test", scan_id="s1")
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text(APP)
    (src / "bad.py").write_text("def broken(:\n")
    (src / "Main.java").write_text("class Main {}\n")
    res = run_agentic_analysis(ws, src, runtime_routes=runtime, openapi=openapi, reconcile=False)
    graph = ws.read_json("sast/application_graph.json")["data"]
    return ws, src, res, graph


def test_graph_chain_provenance_and_honesty(tmp_path):
    ws, src, res, g = setup(tmp_path)
    assert validate_graph(g) == [] and g["hypothesis_only"] is True
    types = {n["type"] for n in g["nodes"]}
    assert {"route", "user_input", "database", "potential_vulnerability", "business_logic", "authentication"} <= types
    sink = next(n for n in g["nodes"] if n["type"] == "database")
    assert sink["location"]["path"] == "app.py" and sink["location"]["start_line"] and sink["analysis_status"] == "hypothesis"
    assert g["unsupported_languages"] == {"java": 1}
    assert any(e["path"] == "bad.py" for e in g["parse_errors"])
    assert not any(n["analysis_status"] == "confirmed" for n in g["nodes"])
    assert res["counts"]["graph_nodes"] == len(g["nodes"])


def test_runtime_correlation_and_mismatches(tmp_path):
    runtime = [{"path": "/search", "method": "GET", "parameters": ["q"], "identity_id": "userA", "status": 200},
               {"url": "https://a.test/admin/delete", "method": "POST", "identity_id": "anonymous", "status": 200},
               {"path": "/search", "method": "DELETE"}, {"path": "/ghost", "method": "GET"}]
    ws, src, res, g = setup(tmp_path, runtime=runtime)
    kinds = {m["kind"] for m in g["mismatches"]}
    assert {"auth_mismatch", "method_mismatch", "runtime_without_source"} <= kinds
    ep = next(n for n in g["nodes"] if n["type"] == "endpoint" and n["endpoint"] == "/search" and n["method"] == "GET")
    assert ep["evidence_refs"] and ep["identity"] == "userA"
    assert any(e["type"] == "implemented_by" and e["src"] == ep["id"] and e["analysis_status"] == "correlated" for e in g["edges"])
    assert any(n["analysis_status"] == "unresolved" for n in g["nodes"] if n["endpoint"] == "/ghost")


def test_source_not_observed_and_openapi(tmp_path):
    doc = {"paths": {"/search": {"get": {"parameters": [{"name": "q"}]}}}}
    ws, src, res, g = setup(tmp_path, openapi=[doc])
    assert any(m["kind"] == "source_not_observed" and m["path"] == "/admin/delete" for m in g["mismatches"])


def test_specialist_views_are_scoped_and_reach_agents(tmp_path):
    ws, src, res, g = setup(tmp_path)
    inj = view_for(g, "injection_specialist", route_key="/search", method="GET")
    assert inj["hypothesis_only"] and {"database", "user_input"} <= {n["type"] for n in inj["nodes"]}
    assert not {"authentication", "authorization"} & {n["type"] for n in inj["nodes"]}
    ssrf = view_for(g, "ssrf_specialist", route_key="/search", method="GET")
    assert ssrf is None or not any(n["type"] == "database" for n in ssrf["nodes"])
    az = view_for(g, "authorization_specialist", route_key="/admin/delete", method="POST")
    assert any(n["type"] == "authentication" for n in az["nodes"])
    seen = {}

    def runner(inp, tools, spec):
        seen[inp["task_id"]] = inp["context"].get("graph")
        return {"task_id": inp["task_id"], "agent_id": spec.agent_id, "finding_id": inp["finding_id"],
                "category": inp["category"], "verdict": "inconclusive", "summary": "s", "reasoning_summary": "r",
                "evidence_refs": []}
    ws.write_json_atomic("reconciliation/reconciled_findings.json", {"data": [{
        "finding_id": "rf_1", "category": "sql_injection", "severity": "HIGH", "endpoint": "https://a.test/search",
        "parameter": "q", "method": "GET", "identity_id": "anonymous", "evidence_ids": [], "evidence_complete": False,
        "provenance": [{"tool": "x"}]}]})
    run_specialists(ws, Scope__5(), runner, {})
    assert list(seen.values())[0]["hypothesis_only"] is True


def test_source_repository_not_modified(tmp_path):
    ws, src, res, g = setup(tmp_path)
    assert (src / "app.py").read_text() == APP

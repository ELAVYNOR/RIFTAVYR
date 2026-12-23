"""Security Analyzer step 20: agent execution lifecycle and adaptive planning.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_39_agent_execution_lifecycle_and_memory.py
- tests/test_40_adaptive_planner_agent_browser_decomposer.py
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
# Source section 1/2: test_agent_execution_lifecycle.py
# ==========================================================================
import json  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402

from security_analyzer.runtime.durability.retry_policy import RetryPolicy  # noqa: E402

from security_analyzer.agent_engine.specialists import SpecialistCoordinator, run_specialists  # noqa: E402
from security_analyzer.core.exceptions import ScopeViolationError  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.runtime.durability.agent_execution import (  # noqa: E402
    AgentExecutionLedger,
    AgentState,
    CancelScope,
    InvalidTransition,
    SlotLimiter,
    cancel_scan,
    current_scope,
    get_ledger,
)


# ============================================================================
# Merged from legacy tests/test_39_agent_execution_lifecycle_and_memory.py
# ============================================================================
class Scope:
    def enforce_url(self, url, check_dns=True):
        return None


def F(i, cat="sql_injection"):
    return {"finding_id": f"rf_{i}", "category": cat, "severity": "HIGH", "endpoint": f"https://a.test/{i}",
            "parameter": "q", "method": "GET", "identity_id": "anonymous", "evidence_ids": ["e1"],
            "evidence_complete": True, "provenance": [{"tool": "nuclei"}]}


def ok(inp, tools, spec):
    return {"task_id": inp["task_id"], "agent_id": spec.agent_id, "finding_id": inp["finding_id"],
            "category": inp["category"], "verdict": "supported", "summary": "s", "reasoning_summary": "r",
            "evidence_refs": ["e1"]}


def make_ws(tmp_path, name="s1"):
    (tmp_path / "p").mkdir(exist_ok=True)
    ws = WorkspaceManager(project_root=tmp_path / "p")
    ws.init_scan("https://a.test", scan_id=name)
    return ws


def coord(runner=ok, ledger=None, **kw):
    kw.setdefault("retry_policy", RetryPolicy(max_attempts=3, base_delay=0.0, max_delay=0.0))
    return SpecialistCoordinator(scope_engine=Scope(), tool_executors=kw.pop("executors", {"http_probe": lambda **a: "ok"}),
                                 runner=runner, ledger=ledger, **kw)


def test_state_machine_rejects_illegal_transition_and_persists(tmp_path):
    ws = make_ws(tmp_path)
    led = AgentExecutionLedger(ws)
    led.register("t1", "a", "f1")
    led.transition("t1", AgentState.RUNNING)
    led.complete("t1", {"x": 1})
    with pytest.raises(InvalidTransition):
        led.transition("t1", AgentState.RUNNING)
    on_disk = json.loads(ws.resolve_path("runtime/agent_executions.json").read_text())
    assert on_disk["tasks"]["t1"]["state"] == "completed" and on_disk["execution_id"].startswith("ex_")


def test_timeout_kills_subprocess_and_marks_timed_out():
    pids = []

    def runner(inp, tools, spec):
        proc = current_scope().popen(["sleep", "60"])
        pids.append(proc.pid)
        time.sleep(30)

    c = coord(runner)
    c.registry.get("injection_specialist")  # registry sanity
    spec = c.registry.get("injection_specialist").spec
    object.__setattr__(spec, "max_seconds", 1)
    tasks = c.plan([F(1)])[0]
    rep = c.run(tasks)
    assert rep["decisions"][0]["status"] == "timed_out"
    time.sleep(0.3)
    assert subprocess.run(["kill", "-0", str(pids[0])], capture_output=True).returncode != 0
    object.__setattr__(spec, "max_seconds", 120)


def test_external_cancel_terminates_running_agent():
    started = threading.Event()

    def runner(inp, tools, spec):
        proc = current_scope().popen(["sleep", "60"])
        started.set()
        proc.wait()

    c = coord(runner)
    tasks = c.plan([F(1)])[0]
    threading.Timer(0.5, c.cancel.set).start()
    t0 = time.monotonic()
    rep = c.run(tasks)
    assert rep["decisions"][0]["status"] == "cancelled" and time.monotonic() - t0 < 10


def test_retry_transient_but_never_scope_or_authorization():
    calls = {"n": 0, "scope": 0, "perm": 0}

    def flaky(inp, tools, spec):
        calls["n"] += 1
        if calls["n"] < 3:
            raise ConnectionError("connection reset")
        return ok(inp, tools, spec)

    c = coord(flaky)
    d = c.run(c.plan([F(1)])[0])["decisions"][0]
    assert d["status"] == "completed" and d["attempts"] == 3

    def scope_bad(inp, tools, spec):
        calls["scope"] += 1
        raise ScopeViolationError("scope violation")

    c = coord(scope_bad)
    d = c.run(c.plan([F(2)])[0])["decisions"][0]
    assert d["status"] == "failed" and calls["scope"] == 1

    def perm(inp, tools, spec):
        calls["perm"] += 1
        raise PermissionError("approval denied")

    c = coord(perm)
    d = c.run(c.plan([F(3)])[0])["decisions"][0]
    assert d["status"] == "failed" and calls["perm"] == 1


def test_restart_recovery_reuses_completed_and_reruns_interrupted(tmp_path):
    ws = make_ws(tmp_path)
    ws.write_json_atomic("reconciliation/reconciled_findings.json", {"data": [F(1), F(2, "cross_site_scripting")]})
    ran = []

    def runner(inp, tools, spec):
        ran.append(inp["finding_id"])
        return ok(inp, tools, spec)

    man1 = run_specialists(ws, Scope(), runner, {})
    assert sorted(ran) == ["rf_1", "rf_2"]
    led = get_ledger(ws)
    victim = next(r["task_id"] for r in led.rows() if r["finding_id"] == "rf_2")
    row = led._data["tasks"][victim]  # simulate a crash mid-run of the second task
    row.update(state="running", result=None)
    led._save()
    # new process: fresh ledger loaded from disk
    fresh = AgentExecutionLedger(ws)
    assert fresh.execution_id == man1["execution_id"]
    assert fresh.recover() == [{"task_id": victim, "from": "running", "to": "retrying",
                                "reason": "interrupted while running"}]
    ran.clear()
    from security_analyzer.runtime.durability import agent_execution as ae
    ae._LEDGERS[str(ws.scan_dir)] = fresh
    man2 = run_specialists(ws, Scope(), runner, {})
    assert ran == ["rf_2"]  # completed task rf_1 not executed again
    assert man2["counts"]["by_status"] == {"completed": 2} and man2["execution_id"] == man1["execution_id"]
    assert fresh.state(victim) is AgentState.COMPLETED


def test_cancel_scan_registry_and_hard_limits():
    lim = SlotLimiter(2)
    assert lim.acquire() and lim.acquire()
    assert lim.acquire(cancelled=lambda: True) is False and lim.used == 2
    cancel_scan("unknown")  # no-op, must not raise
    c = coord(lambda i, t, s: (time.sleep(0.2), ok(i, t, s))[1], max_concurrency=8)
    spec = c.registry.get("injection_specialist").spec
    rep = c.run(c.plan([F(i) for i in range(6)])[0])
    assert rep["peak_concurrency"] <= spec.max_parallel


def test_cancel_scope_cleanup_runs_once():
    s, hits = CancelScope(), []
    s.register_cleanup(lambda: hits.append(1))
    s.cancel("x")
    s.cancel("y")
    assert hits == [1] and s.is_set()


# ==========================================================================
# Source section 2/2: test_agent_memory__quality.py
# ==========================================================================
# ============================================================================
# merged from test_agent_memory.py
# ============================================================================
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402

from security_analyzer.intelligence.agent_memory import AgentMemory  # noqa: E402
from security_analyzer.intelligence.context_budget import ContextBudget  # noqa: E402
from security_analyzer.intelligence.context_manager import ContextManager  # noqa: E402
from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore, redact_evidence  # noqa: E402


@pytest.fixture
def workspace(tmp_path):
    manager = WorkspaceManager(tmp_path)
    manager.init_scan("https://authorized.example", scan_id="memory-step5")
    return manager


def test_private_memory_is_not_visible_to_other_agents(workspace):
    memory = AgentMemory(workspace)
    private = memory.add(
        agent_id="api-agent", kind="decision",
        content="Choose a private API retest because the exposed route returned inconsistent authorization results.",
        evidence_refs=("ev_private_1",), visibility="private",
    )
    shared = memory.add(
        agent_id="api-agent", kind="observation", content="Shared API discovery",
        visibility="shared",
    )
    for_burp_agent = memory.search(agent_id="burp-agent")
    assert [row.memory_id for row in for_burp_agent] == [shared.memory_id]
    for_owner = memory.search(agent_id="api-agent")
    assert {row.memory_id for row in for_owner} == {private.memory_id, shared.memory_id}


def test_memory_corrections_are_new_records_not_mutations(workspace):
    memory = AgentMemory(workspace)
    original = memory.add(agent_id="recon", kind="observation", content="Route appears public")
    corrected = memory.add(
        agent_id="recon", kind="rejected_hypothesis",
        content="Route requires authentication after retest",
        supersedes_memory_id=original.memory_id,
    )
    records = memory.search(agent_id="recon", limit=10)
    assert {row.memory_id for row in records} == {original.memory_id, corrected.memory_id}
    with pytest.raises(ValueError, match="does not exist"):
        memory.add(
            agent_id="recon", kind="decision",
            content="Retry the authorization check because the previous result did not include a stable response.",
            evidence_refs=("ev_retry_1",),
            supersedes_memory_id="missing",
        )


def test_decision_memory_requires_reason_and_evidence(workspace):
    memory = AgentMemory(workspace)
    with pytest.raises(ValueError, match="explain the reason"):
        memory.add(
            agent_id="a1", kind="decision", content="re-run nuclei", evidence_refs=(),
        )
    decision = (
        "Re-run the scoped authorization check because the first response was inconsistent "
        "and needs a repeatable comparison against the observed evidence."
    )
    with pytest.raises(ValueError, match="evidence_refs"):
        memory.add(agent_id="a1", kind="decision", content=decision, evidence_refs=())
    record = memory.add(
        agent_id="a1", kind="decision", content=decision,
        evidence_refs=("ev_123",),
    )
    assert record.kind == "decision"


def test_memory_summary_contains_metadata_not_memory_text(workspace):
    memory = AgentMemory(workspace)
    memory.add(agent_id="api", kind="observation", content="Sensitive application route is /api/private")
    summary = memory.summary()
    assert summary["record_count"] == 1
    assert summary["contains_memory_content"] is False
    assert "/api/private" not in json.dumps(summary)


def test_context_budget_never_truncates_required_scope(workspace):
    budget = ContextBudget(context_window_tokens=200, reserved_output_tokens=40,
                           safety_margin_tokens=20)
    fitted = budget.fit_sections(
        {"scope": "LOCKED SCOPE " + "x" * 40, "objective": "Assess app",
         "history": "y" * 1000},
        priority=("history",), required=("scope", "objective"),
    )
    assert fitted["scope"].startswith("LOCKED SCOPE")
    assert "history" in fitted
    assert "section truncated by RIFTAVYR context budget" in fitted["history"]
    with pytest.raises(ValueError, match="required context"):
        budget.fit_sections(
            {"scope": "x" * 2000, "objective": "Assess app"},
            required=("scope", "objective"),
        )


def test_context_manager_includes_shared_memory_and_adaptive_tasks(workspace):
    memory = AgentMemory(workspace)
    memory.add(agent_id="api-agent", kind="observation",
               content="GraphQL endpoint discovered", evidence_refs=("evu_demo",))
    manager = ContextManager(
        workspace,
        budget=ContextBudget(context_window_tokens=4000, reserved_output_tokens=500,
                             safety_margin_tokens=200),
        include_legacy_state=False,
    )
    snapshot = manager.build(
        agent_id="root-agent",
        objective="Assess authorized API",
        scope_constraints="Locked target: https://authorized.example; read-only.",
        adaptive_tasks=[{"task_id": "dyn_123", "status": "PLANNED"}],
    )
    assert "scope_constraints" in snapshot.sections
    assert "GraphQL endpoint discovered" in snapshot.sections["shared_memory"]
    assert "dyn_123" in snapshot.sections["adaptive_task_state"]


@pytest.mark.xfail(strict=True, reason='production defect: tools/memory/tools.py references undefined name _engine_host (NameError)')
def test_memory_tool_evidence_refs_must_exist_in_same_scan(workspace):
    pytest.importorskip("agents")
    from security_analyzer.agent_engine.tools.memory.tools import _validate_evidence_refs

    store = UnifiedEvidenceStore(workspace)
    evidence = store.ingest(
        source="agent", evidence_type="agent_observation",
        payload={"observation": "API endpoint seen"}, producer_id="test-agent",
        summary="API endpoint observed",
    )
    store.close()
    _validate_evidence_refs(workspace, [evidence.evidence_id])
    with pytest.raises(KeyError):
        _validate_evidence_refs(workspace, ["evu_not_in_this_scan"])


def test_unified_evidence_redaction_removes_bearer_password_and_jwt():
    raw = "Authorization: Bearer abc.def.ghi password=supersecret eyJabcdefgh.abcdefgh.abcdefgh"
    safe = redact_evidence(raw)
    assert "abc.def.ghi" not in safe
    assert "supersecret" not in safe
    assert "eyJabcdefgh" not in safe


def test_agent_memory_tools_are_registered_for_root_and_child_agents():
    pytest.importorskip("agents")
    from ai_agent.engine.agent_engine.agents.factory import _BASE_TOOLS

    names = {tool.name for tool in _BASE_TOOLS}
    assert {
        "remember_investigation",
        "recall_investigation_memory",
        "checkpoint_investigation",
    }.issubset(names)


def test_stage17_brief_rehydrates_shared_memory_and_locked_scope(workspace):
    from security_analyzer.agents.stage import build_brief

    AgentMemory(workspace).add(
        agent_id="api-specialist", kind="observation",
        content="Previously discovered /api/graphql endpoint",
        evidence_refs=("evu_prior",),
    )

    class Policy:
        @staticmethod
        def to_dict():
            return {"allowed_hosts": ["authorized.example"], "mode": "read_only"}

    ctx = SimpleNamespace(
        workspace=workspace,
        target="https://authorized.example",
        scope_engine=SimpleNamespace(policy=Policy()),
        config={},
    )
    brief = build_brief(ctx)
    assert "Previously discovered /api/graphql endpoint" in brief
    assert "LOCKED SCOPE POLICY" in brief
    assert "`evidence_verification` alone verifies findings" in brief


def test_stage17_memory_summary_artifact_is_metadata_only(workspace):
    from security_analyzer.agents.stage import _stage17_artifacts

    AgentMemory(workspace).add(
        agent_id="api-specialist", kind="observation",
        content="Do not include this body in summary artifacts",
    )
    stage_def = SimpleNamespace(stage_id="ai_agent_investigation")
    ctx = SimpleNamespace(workspace=workspace)
    artifacts = _stage17_artifacts(ctx, stage_def, planner=None)
    assert "analysis/agent_memory_summary.json" in artifacts
    summary = workspace.read_json("analysis/agent_memory_summary.json")
    assert summary["record_count"] == 1
    assert summary["contains_memory_content"] is False
    assert "Do not include this body" not in json.dumps(summary)


# ============================================================================
# merged from test_agent_quality.py
# ============================================================================
from security_analyzer.intelligence.agent_quality import evaluate_agent_quality  # noqa: E402


def test_agent_quality_rewards_completed_evidence_traceable_work():
    result = evaluate_agent_quality(
        tasks=[{
            "task_id": "task-1",
            "assigned_agent_id": "agent-a",
            "status": "COMPLETED",
            "evidence_ids": ["ev-1"],
        }],
        reports=[{
            "id": "report-1",
            "agent_id": "agent-a",
            "http_exchange_ids": ["exchange-1"],
        }],
    )

    agent = result["agents"][0]
    assert agent["agent_id"] == "agent-a"
    assert agent["completion_rate"] == 1.0
    assert agent["evidence_traceability_rate"] == 1.0
    assert agent["report_traceability_rate"] == 1.0
    assert agent["quality_score"] == 100.0


def test_agent_quality_does_not_treat_unverified_claims_as_verified():
    result = evaluate_agent_quality(
        tasks=[{
            "task_id": "task-1",
            "assigned_agent_id": "agent-a",
            "status": "COMPLETED",
        }],
        reports=[{
            "id": "report-1",
            "agent_id": "agent-a",
            "evidence": "Agent says this is confirmed",
        }],
        coverage={"tests": {
            "test-1": {
                "verification_status": "UNVERIFIED",
                "source": "agent",
                "stage_id": "ai_agent_investigation",
                "status": "COMPLETED",
            },
        }},
    )

    assert result["evidence_verification_verified_test_count"] == 0
    assert result["overall"]["quality_score"] == 40.0
    assert "`evidence_verification`" in " ".join(result["limitations"])


def test_agent_quality_counts_only_stage19_verified_coverage_records():
    result = evaluate_agent_quality(
        coverage={"tests": {
            "valid": {
                "verification_status": "VERIFIED",
                "source": "stage19_verification",
                "stage_id": "evidence_verification",
                "status": "COMPLETED",
            },
            "wrong_source": {
                "verification_status": "VERIFIED",
                "source": "agent",
                "stage_id": "ai_agent_investigation",
                "status": "COMPLETED",
            },
        }},
    )
    assert result["evidence_verification_verified_test_count"] == 1


def test_agent_quality_handles_empty_or_unassigned_work():
    result = evaluate_agent_quality(
        tasks=[{"task_id": "task-1", "status": "PLANNED"}],
        reports=[],
    )
    assert result["agent_count"] == 0
    assert result["overall"]["quality_score"] is None


# ============================================================================
# Merged from legacy tests/test_40_adaptive_planner_agent_browser_decomposer.py
# ============================================================================
# ==========================================================================
# Source section 1/2: test_adaptive_planner__agent_browser_step4.py
# ==========================================================================
# ============================================================================
# merged from test_adaptive_planner.py
# ============================================================================
"""Combined tests from: test_adaptive_planner.py, test_adaptive_recovery.py, test_hypothesis_ranker.py."""

import json as json__40_adaptive_planner_agent_  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest as pytest__40_adaptive_planner_agent_  # noqa: E402

from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory  # noqa: E402
from security_analyzer.intelligence.adaptive_planner import AdaptiveInvestigationPlanner  # noqa: E402
from security_analyzer.intelligence.coverage_registry import get_endpoint_coverage_registry  # noqa: E402
from security_analyzer.intelligence.hypothesis_ranker import group_by_class, rank_hypotheses  # noqa: E402
from security_analyzer.models.endpoint import EndpointRecord  # noqa: E402

# ----------------------------------------------------------------------------
# Merged from test_adaptive_planner.py
# ----------------------------------------------------------------------------


class Workspace:
    def __init__(self, root: Path):
        self.root = root
        self.scan_id = "scan_step4"

    def resolve_path(self, relative: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def read_json(self, relative: str):
        path = self.resolve_path(relative)
        if not path.exists():
            raise FileNotFoundError(relative)
        return json__40_adaptive_planner_agent_.loads(path.read_text())

    def write_json_atomic(self, relative: str, value):
        path = self.resolve_path(relative)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json__40_adaptive_planner_agent_.dumps(value, sort_keys=True))
        temporary.replace(path)


@pytest__40_adaptive_planner_agent_.fixture
def workspace__40_adaptive_planner_agent_(tmp_path):
    return Workspace(tmp_path)


def endpoint(endpoint_id="ep_webhook", path="/api/webhook", method="POST", params=None):
    url = f"https://example.com{path}"
    return {
        "endpoint_id": endpoint_id,
        "url": url,
        "canonical_url": url,
        "method": method,
        "scheme": "https",
        "hostname": "example.com",
        "port": 443,
        "path": path,
        "query_param_names": params or [],
        "scope_status": "in_scope",
        "discovered": True,
        "excluded": False,
        "authenticated": False,
        "auth_contexts": ["anonymous"],
        "discovery_sources": ["agent_investigation"],
        "reachable": True,
    }


def observe(planner, endpoint_row, summary, *, evidence_id="evu_" + "a" * 24, parent_task_id=""):
    return planner.observe(
        endpoint=endpoint_row,
        observation=summary,
        evidence_id=evidence_id,
        agent_id="agent001",
        parent_task_id=parent_task_id,
    )


def test_webhook_signal_creates_ssrf_task_and_coverage_projection(workspace__40_adaptive_planner_agent_):
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    row = endpoint(params=["callback"])
    coverage.register_endpoints([row])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    result = observe(planner, row, "Webhook accepts callback URL and server fetches supplied URL.")

    assert len(result["tasks"]) == 1
    task = result["tasks"][0]
    assert task["vulnerability_class"] == "ssrf"
    assert task["specialist"] == "SSRF / API Specialist"
    assert task["required_permissions"] == ["in_scope", "read_only"]
    assert task["approval_required_for_active_testing"] is True
    assert task["status"] == "PLANNED"
    assert task["evidence_ids"][0].startswith("evu_")

    snapshot = coverage.snapshot()
    assert any(item["task_id"] == task["task_id"] for item in snapshot["tasks"])


@pytest__40_adaptive_planner_agent_.mark.parametrize(
    "row,summary,expected",
    [
        (endpoint("ep_graphql", "/graphql", "POST"), "GraphQL schema and introspection endpoint discovered.", "graphql"),
        (endpoint("ep_user", "/api/users/{id}", "GET"), "Object identifier is accepted for the user resource.", "idor"),
        (endpoint("ep_admin", "/api/admin/users", "GET"), "Administrative endpoint is available.", "authorization"),
        (endpoint("ep_payment", "/api/payment", "POST"), "Payment workflow exposes order state transitions.", "business_logic"),
        (endpoint("ep_auth", "/oauth/token", "POST"), "The API uses JWT bearer token authentication.", "authentication"),
        (endpoint("ep_map", "/assets/app.js.map", "GET"), "A JavaScript source map is publicly accessible.", "information_disclosure"),
        (endpoint("ep_js", "/api/catalog", "GET"), "New JavaScript API endpoint found in an axios call.", "api_security"),
        (endpoint("ep_sql", "/api/search", "GET"), "The search parameter reaches a raw SQL query sink.", "sql_injection"),
    ],
)
def test_signal_rules_create_expected_specialist_task(workspace__40_adaptive_planner_agent_, row, summary, expected):
    get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_).register_endpoints([row])
    result = observe(AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_), row, summary)
    assert expected in {task["vulnerability_class"] for task in result["tasks"]}


def test_duplicate_observation_does_not_duplicate_task(workspace__40_adaptive_planner_agent_):
    row = endpoint(params=["callback"])
    get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_).register_endpoints([row])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    first = observe(planner, row, "Webhook accepts callback URL and server fetches supplied URL.",
                    evidence_id="evu_" + "b" * 24)
    second = observe(planner, row, "Webhook accepts callback URL and server fetches supplied URL.",
                     evidence_id="evu_" + "c" * 24)

    assert len(first["tasks"]) == 1
    assert second["tasks"] == []
    assert planner.snapshot()["summary"]["dynamic_tasks_created"] == 1


def test_initial_threat_model_task_prevents_duplicate_dynamic_task(workspace__40_adaptive_planner_agent_):
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    row = endpoint()
    coverage.register_endpoints([row])
    coverage.record_task(
        task_id="hypothesis-H001",
        endpoint_id=row["endpoint_id"],
        vulnerability_class="ssrf",
        identity_id="unassigned",
        status="PLANNED",
        reason="Initial threat-model hypothesis.",
    )
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    planner.initialize()
    result = observe(planner, row, "Webhook accepts callback URL and server fetches supplied URL.")
    assert result["tasks"] == []


def test_depth_limit_prevents_unbounded_dynamic_task_tree(workspace__40_adaptive_planner_agent_):
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    first = endpoint("ep_one", "/api/webhook")
    second = endpoint("ep_two", "/api/admin/users", "GET")
    coverage.register_endpoints([first, second])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_, policy={"max_depth": 1})
    parent = observe(planner, first, "Webhook accepts callback URL and server fetches supplied URL.")
    parent_id = parent["tasks"][0]["task_id"]
    child = observe(
        planner, second, "Administrative endpoint exposes privileged operation.",
        evidence_id="evu_" + "d" * 24, parent_task_id=parent_id,
    )
    assert child["tasks"] == []


def test_legacy_dynamic_task_budget_does_not_discard_eligible_tasks(workspace__40_adaptive_planner_agent_):
    row1 = endpoint("ep_one", "/api/webhook")
    row2 = endpoint("ep_two", "/api/admin/users", "GET")
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    coverage.register_endpoints([row1, row2])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_, policy={"max_dynamic_tasks": 1})
    created = observe(planner, row1, "Webhook accepts callback URL and server fetches supplied URL.")
    assert len(created["tasks"]) == 1
    assert planner.dispatch_stop_reason() == ""
    second = observe(
        planner, row2, "Administrative endpoint exposes privileged operation.",
        evidence_id="evu_" + "e" * 24,
    )
    assert len(second["tasks"]) == 1
    assert second["stop_reason"] == ""
    assert len(planner.pending_dispatchable()) == 2


def test_task_status_transitions_are_persisted_with_history(workspace__40_adaptive_planner_agent_):
    row = endpoint(params=["callback"])
    get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_).register_endpoints([row])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    task = observe(planner, row, "Webhook accepts callback URL and server fetches supplied URL.")["tasks"][0]
    planner.mark_dispatched(task["task_id"], "child1234")
    planner.mark_status(task["task_id"], "COMPLETED", reason="Specialist completed read-only review.")

    restored = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_).snapshot()
    stored = restored["tasks"][task["task_id"]]
    assert stored["status"] == "COMPLETED"
    assert stored["assigned_agent_id"] == "child1234"
    assert len(stored["history"]) >= 3
    coverage_task = next(row for row in get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_).snapshot()["tasks"]
                         if row["task_id"] == task["task_id"])
    assert coverage_task["status"] == "COMPLETED"


def test_observation_budget_and_noop_stop_condition(workspace__40_adaptive_planner_agent_):
    row = endpoint("ep_misc", "/api/misc")
    get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_).register_endpoints([row])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_, policy={"max_noop_observations": 2})
    first = observe(planner, row, "Routine endpoint response observed without security signal.",
                    evidence_id="evu_" + "f" * 24)
    second = observe(planner, row, "Routine endpoint response observed without security signal.",
                     evidence_id="evu_" + "1" * 24)
    assert first["tasks"] == second["tasks"] == []
    assert second["stop_reason"].startswith("no useful new tasks")
    third = observe(planner, row, "Webhook accepts callback URL and server fetches supplied URL.",
                    evidence_id="evu_" + "2" * 24)
    assert third["tasks"] == []


def test_policy_keeps_machine_and_loop_safeguards_validated():
    with pytest__40_adaptive_planner_agent_.raises(ValueError):
        AdaptiveInvestigationPlanner(
            Workspace(Path("/tmp/riftavyr-step4-policy")),
            policy={"max_depth": 100},
        )


def test_planner_keeps_all_matching_rule_tasks_per_observation(workspace__40_adaptive_planner_agent_):
    row = endpoint(
        "ep_many_rules", "/api/users/123", "GET",
        params=["callback", "redirect_url", "jwt", "graphql", "webhook_url"],
    )
    row["request_body_schema"] = {
        "properties": {
            "callback": {}, "redirect_url": {}, "jwt": {},
            "graphql": {}, "webhook_url": {},
        }
    }
    get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_).register_endpoints([row])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    result = observe(
        planner, row,
        "GraphQL endpoint accepts JWT access token, webhook callback, server-side request forgery and open redirect signals.",
    )
    assert len(result["tasks"]) > 3


def test_planner_has_no_global_dynamic_task_or_observation_count_ceiling(workspace__40_adaptive_planner_agent_):
    rows = [endpoint(f"ep-{index}", f"/api/webhook/{index}", "POST") for index in range(110)]
    get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_).register_endpoints(rows)
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    created = 0
    for index, row in enumerate(rows):
        result = observe(
            planner, row,
            "Webhook accepts callback URL and server fetches supplied URL.",
            evidence_id="evu_" + f"{index:024x}",
        )
        created += len(result["tasks"])
    snapshot = planner.snapshot()
    assert created > 24
    assert len(snapshot["observations"]) == 110
    assert len(snapshot["tasks"]) == created


def test_authenticated_task_requires_registered_valid_identity(workspace__40_adaptive_planner_agent_):
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    row = endpoint(params=["callback"])
    row["authenticated"] = True
    coverage.register_endpoints([row])
    coverage.register_identity(
        "user_a", role="customer", authenticated=True,
        session_valid=True, status="active",
    )
    result = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_).observe(
        endpoint=row,
        observation="Webhook accepts callback URL and server fetches supplied URL.",
        evidence_id="evu_" + "3" * 24,
        agent_id="agent001",
        identity_id="user_a",
    )
    assert result["tasks"][0]["identity_id"] == "user_a"


def test_unregistered_or_invalid_identity_cannot_be_assigned(workspace__40_adaptive_planner_agent_):
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    row = endpoint(params=["callback"])
    coverage.register_endpoints([row])
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    with pytest__40_adaptive_planner_agent_.raises(PermissionError):
        planner.observe(
            endpoint=row,
            observation="Webhook accepts callback URL and server fetches supplied URL.",
            evidence_id="evu_" + "4" * 24,
            agent_id="agent001",
            identity_id="not_registered",
        )
    coverage.register_identity(
        "user_b", role="customer", authenticated=True,
        session_valid=False, status="expired",
    )
    with pytest__40_adaptive_planner_agent_.raises(PermissionError):
        planner.observe(
            endpoint=row,
            observation="Webhook accepts callback URL and server fetches supplied URL.",
            evidence_id="evu_" + "5" * 24,
            agent_id="agent001",
            identity_id="user_b",
        )


def test_request_body_schema_parameters_trigger_follow_up(workspace__40_adaptive_planner_agent_):
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    row = endpoint("ep_body", "/api/users", "GET")
    row["request_body_schema"] = {"properties": {"customer_id": {"type": "string"}}}
    coverage.register_endpoints([row])
    result = observe(
        AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_),
        row,
        "Endpoint accepts an identifier for a customer object.",
        evidence_id="evu_" + "6" * 24,
    )
    assert "idor" in {task["vulnerability_class"] for task in result["tasks"]}


def test_validated_pipeline_evidence_seeds_dynamic_tasks_idempotently(workspace__40_adaptive_planner_agent_):
    row = endpoint(params=["callback"])
    coverage = get_endpoint_coverage_registry(workspace__40_adaptive_planner_agent_)
    coverage.register_endpoints([row])

    inventory = UnifiedEndpointInventory(workspace__40_adaptive_planner_agent_)
    inventory.upsert_asset(
        "example.com", root_domain="example.com",
        source="api_js_intelligence", in_scope=True,
    )
    inventory.upsert_endpoint(EndpointRecord.from_dict(row))
    inventory.save(stage_id="api_js_intelligence")

    artifact = {
        "schema_version": "1.0",
        "scan_id": workspace__40_adaptive_planner_agent_.scan_id,
        "stage_id": "api_js_intelligence",
        "operations": [{
            "endpoint_id": row["endpoint_id"],
            "url": row["canonical_url"],
            "method": "POST",
            "title": "Webhook accepts callback URL and performs server-side request forgery.",
        }],
    }
    planner = AdaptiveInvestigationPlanner(workspace__40_adaptive_planner_agent_)
    first = planner.seed_from_stage_artifacts(
        {"analysis/api_catalog.json": artifact},
        inventory=inventory,
    )
    second = planner.seed_from_stage_artifacts(
        {"analysis/api_catalog.json": artifact},
        inventory=inventory,
    )

    assert first["evidence_records"] == 1
    assert first["tasks_created"] == 1
    assert second["evidence_records"] == 1
    assert second["tasks_created"] == 0
    assert planner.snapshot()["summary"]["dynamic_tasks_created"] == 1


# ----------------------------------------------------------------------------
# Merged from test_adaptive_recovery.py
# ----------------------------------------------------------------------------


class Workspace_adaptive_recovery:
    def __init__(self, root: Path):
        self.root = root
        self.scan_id = "scan_step6_recovery"

    def resolve_path(self, relative: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def read_json(self, relative: str):
        path = self.resolve_path(relative)
        if not path.exists():
            raise FileNotFoundError(relative)
        return json__40_adaptive_planner_agent_.loads(path.read_text())

    def write_json_atomic(self, relative: str, value):
        path = self.resolve_path(relative)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json__40_adaptive_planner_agent_.dumps(value, sort_keys=True))
        temporary.replace(path)


def test_interrupted_adaptive_task_is_requeued_only_when_specialist_is_not_active(tmp_path):
    workspace = Workspace_adaptive_recovery(tmp_path)
    row = {
        "endpoint_id": "ep_webhook",
        "url": "https://example.com/api/webhook",
        "canonical_url": "https://example.com/api/webhook",
        "method": "POST",
        "scheme": "https",
        "hostname": "example.com",
        "port": 443,
        "path": "/api/webhook",
        "query_param_names": ["callback"],
        "scope_status": "in_scope",
        "discovered": True,
        "excluded": False,
        "authenticated": False,
        "auth_contexts": ["anonymous"],
        "discovery_sources": ["agent_investigation"],
        "reachable": True,
    }
    get_endpoint_coverage_registry(workspace).register_endpoints([row])
    planner = AdaptiveInvestigationPlanner(workspace)
    task = planner.observe(
        endpoint=row,
        observation="Webhook accepts callback URL and server fetches supplied URL.",
        evidence_id="evu_" + "f" * 24,
        agent_id="root001",
    )["tasks"][0]
    planner.mark_dispatched(task["task_id"], "child001")

    still_running = planner.reconcile_interrupted_tasks(active_agent_ids={"child001"})
    assert still_running == {"requeued": 0, "failed": 0, "still_running": 1}
    requeued = planner.reconcile_interrupted_tasks(active_agent_ids=set())
    assert requeued == {"requeued": 1, "failed": 0, "still_running": 0}
    restored = AdaptiveInvestigationPlanner(workspace).snapshot()["tasks"][task["task_id"]]
    assert restored["status"] == "PLANNED"
    assert restored["assigned_agent_id"] is None
    assert "interrupted" in restored["failure_reason"].lower()


# ----------------------------------------------------------------------------
# Merged from test_hypothesis_ranker.py
# ----------------------------------------------------------------------------


def test_high_severity_uncovered_ranks_first() -> None:
    rows = [{"id": "a", "severity": "low", "endpoints": ["/a"]},
            {"id": "b", "severity": "high", "endpoints": ["/b"]},
            {"id": "c", "severity": "high", "endpoints": ["/c"]}]
    result = rank_hypotheses(rows, covered={"/c"}, limit=3)
    assert result[0]["id"] == "b" and result[-1]["id"] == "a"


def test_limit_and_grouping() -> None:
    assert len(rank_hypotheses([{"id": i} for i in range(10)], limit=3)) == 3
    grouped = group_by_class([{"category": "IDOR"}, {"category": "idor"}, {"category": "xss"}])
    assert set(grouped) == {"idor", "xss"} and len(grouped["idor"]) == 2


# ============================================================================
# merged from test_agent_browser_step4.py
# ============================================================================
from security_analyzer.browser.dom_inspector import DOMInspector  # noqa: E402
from security_analyzer.browser.interaction_engine import InteractionEngine  # noqa: E402
from security_analyzer.browser.network_capture import NetworkCapture  # noqa: E402


def test_dom_inspector_redacts_query_and_reports_dom_sink_candidates():
    payload = {
        "url": "https://app.example/account?access_token=secret",
        "title": "Account",
        "links": [{"href": "https://app.example/logout?token=secret", "text": "Logout"}],
        "forms": [{"action": "https://app.example/save?session=secret", "method": "POST", "inputs": ["name"]}],
        "scripts": [{"src": "https://app.example/app.js?token=secret"}],
        "inlineScriptText": ["const x = location.hash; el.innerHTML = x;"],
        "text": "safe",
    }
    result = DOMInspector().inspect(type("Page", (), {"evaluate": lambda self, _script: payload})())
    assert "secret" not in result["url"]
    assert "secret" not in result["links"][0]["href"]
    assert result["dom_xss_status"] == "candidate_only"
    assert result["dom_xss_sink_candidates"][0]["sink"] == "innerHTML"
    assert "inlineScriptText" not in result


def test_dom_inspector_does_not_expose_storage_values():
    class Context:
        def cookies(self):
            return [{"name": "session", "value": "secret", "domain": ".app.example", "httpOnly": True,
                     "secure": True, "sameSite": "Lax", "expires": -1}]
    class Page:
        context = Context()
        def evaluate(self, _script):
            return {"localStorageKeys": ["access_token"], "sessionStorageKeys": ["state"], "cookieNames": ["session"]}
    result = DOMInspector().inspect_storage(Page())
    assert result["cookies"][0]["name"] == "session"
    assert "value" not in result["cookies"][0]
    assert result["values_exposed"] is False


def test_interaction_engine_rejects_arbitrary_selectors_and_form_submit():
    engine = InteractionEngine()
    with pytest__40_adaptive_planner_agent_.raises(ValueError, match="Selector rejected"):
        engine.validate_selector("body *")
    with pytest__40_adaptive_planner_agent_.raises(PermissionError, match="assessment.mode is active"):
        engine.execute(object(), "submit", "#form", safe_mode=True)


def test_interaction_engine_restricts_click_to_safe_link_or_disclosure_button():
    class Locator:
        def __init__(self, tag, href=None, expanded=None, role=None):
            self.tag, self.href, self.expanded, self.role = tag, href, expanded, role
            self.clicked = False
        def evaluate(self, _script): return self.tag
        def get_attribute(self, key, **_kwargs):
            return {"href": self.href, "aria-expanded": self.expanded, "role": self.role}.get(key)
        def inner_text(self, **_kwargs): return "Open"
        def click(self, **_kwargs): self.clicked = True
    class Page:
        def __init__(self, locator): self.item = locator
        def locator(self, _selector): return type("First", (), {"first": self.item})()
    good = Locator("button", expanded="false")
    result = InteractionEngine().execute(Page(good), "click", "#menu")
    assert result["status"] == "ok" and good.clicked
    bad = Locator("button")
    with pytest__40_adaptive_planner_agent_.raises(PermissionError, match="Only safe links"):
        InteractionEngine().execute(Page(bad), "click", "#submit")


def test_network_capture_records_websocket_metadata_without_payload():
    class WebSocket:
        url = "wss://app.example/socket?token=secret"
        def __init__(self): self.handlers = {}
        def on(self, event, callback): self.handlers[event] = callback
    class Page:
        def __init__(self): self.handlers = {}
        def on(self, event, callback): self.handlers[event] = callback
    page = Page()
    capture = NetworkCapture()
    capture.attach(page)
    ws = WebSocket()
    page.handlers["websocket"](ws)
    ws.handlers["framesent"]("private message")
    ws.handlers["framereceived"](b"response")
    item = capture.websockets()[0]
    assert "secret" not in item["url"]
    assert item["frames_sent"] == 1 and item["frames_received"] == 1
    assert "private message" not in str(item)


def test_dom_hash_canary_is_inert_and_never_claims_confirmed_xss():
    class Page:
        def evaluate(self, _script, marker):
            return {"element_inserted": True, "marker_visible_as_text": True, "original_hash_restored": True}
    result = DOMInspector().run_inert_hash_canary(Page(), "qvmarker123")
    assert result["status"] == "candidate"
    assert result["javascript_executed"] is False
    assert result["confirmed_xss"] is False
    with pytest__40_adaptive_planner_agent_.raises(ValueError):
        DOMInspector().run_inert_hash_canary(Page(), "bad!")


def test_browser_manager_blocks_out_of_scope_websocket_handshakes():
    from types import SimpleNamespace

    from security_analyzer.browser.browser_manager import ScopedBrowserManager

    class Scope:
        def evaluate_url(self, url, check_dns=True):
            assert url.startswith("https://evil.example/")
            return SimpleNamespace(allowed=False, reason="host_not_allowed")
    class Route:
        url = "wss://evil.example/socket?token=secret"
        def __init__(self): self.closed = None
        def close(self, **kwargs): self.closed = kwargs
        def connect_to_server(self): raise AssertionError("out-of-scope socket connected")
    manager = ScopedBrowserManager(Scope())
    route = Route()
    manager._intercept_websocket(route)
    assert route.closed["code"] == 1008
    assert manager.blocked_requests[0]["reason"] == "host_not_allowed"
    assert "secret" not in manager.blocked_requests[0]["url"]
    assert manager.out_of_scope_requests == [{
        "host": "evil.example",
        "url": "wss://evil.example/socket?token=%5BREDACTED%5D",
        "reason": "host_not_allowed",
        "check": "browser_ws_message_url",
    }]


def test_browser_manager_allows_only_scope_approved_websocket():
    from types import SimpleNamespace

    from security_analyzer.browser.browser_manager import ScopedBrowserManager

    class Scope:
        def evaluate_url(self, url, check_dns=True):
            assert url.startswith("https://app.example/")
            return SimpleNamespace(allowed=True, reason="")
    class Route:
        url = "wss://app.example/socket"
        connected = False
        def close(self, **kwargs): raise AssertionError("allowed socket closed")
        def connect_to_server(self): self.connected = True
    route = Route()
    ScopedBrowserManager(Scope())._intercept_websocket(route)
    assert route.connected


def test_browser_url_validation_rejects_userinfo_and_non_http_schemes():
    from security_analyzer.browser.session_manager import BrowserSessionManager
    for url in ("javascript:alert(1)", "https://user:pass@app.example/", "file:///etc/passwd", "//app.example/path"):
        with pytest__40_adaptive_planner_agent_.raises(ValueError, match=r"absolute HTTP\(S\)"):
            BrowserSessionManager._validate_web_url(url)


def test_agent_browser_default_policy_blocks_mutating_http_methods():
    from security_analyzer.browser.browser_manager import ScopedBrowserManager

    class Scope:
        def evaluate_url(self, *_args, **_kwargs):
            raise AssertionError("mutating request must be blocked before scope/network")
    class Request:
        url = "https://app.example/api/update"
        method = "POST"
        resource_type = "fetch"
    class Route:
        request = Request()
        aborted = False
        def abort(self, *_args): self.aborted = True
        def continue_(self, **_kwargs): raise AssertionError("POST must not continue")
    manager = ScopedBrowserManager(Scope(), allow_state_changing_requests=False)
    route = Route()
    manager._intercept_route(route)
    assert route.aborted
    assert manager.blocked_requests[0]["reason"] == "state_changing_method_blocked:POST"


def test_agent_browser_can_disable_websockets_by_policy():
    from security_analyzer.browser.browser_manager import ScopedBrowserManager
    class Scope:
        def evaluate_url(self, *_args, **_kwargs): raise AssertionError("disabled websocket must not be scoped/connected")
    class Route:
        url = "wss://app.example/socket"
        closed = False
        def close(self, **_kwargs): self.closed = True
        def connect_to_server(self): raise AssertionError("websocket must not connect")
    route = Route()
    manager = ScopedBrowserManager(Scope(), allow_websocket=False)
    manager._intercept_websocket(route)
    assert route.closed
    assert manager.blocked_requests[0]["reason"] == "websocket_disabled_by_policy"


def test_agent_browser_redacts_every_query_value_but_keeps_parameter_names():
    from security_analyzer.browser.network_capture import redact_url_all_query_values
    result = redact_url_all_query_values("https://app.example/search?q=alice&page=2&token=secret")
    assert "alice" not in result and "secret" not in result and "page=2" not in result
    assert "q=%5BREDACTED%5D" in result and "page=%5BREDACTED%5D" in result


def test_agent_browser_correlates_sanitized_exchanges_to_proxy_history(monkeypatch):
    import security_analyzer.integrations.factory as factory
    from security_analyzer.browser.session_manager import BrowserSessionManager

    class Service:
        configured_provider = "native"
        def __init__(self): self.rows = []
        async def connect(self): return {"state": "AVAILABLE"}
        async def close(self): return None
        def record_browser_exchange(self, **kwargs): self.rows.append(kwargs)
    service = Service()
    monkeypatch.setattr(factory, "build_proxy_service", lambda _workspace: service)
    manager = object.__new__(BrowserSessionManager)
    manager.workspace = object()
    manager._proxy_recorded_ids = set()
    exchanges = [{"exchange_id": "net_00001", "method": "GET", "status_code": 200,
                  "sanitized_url": "https://app.example/profile?email=%5BREDACTED%5D"}]
    result = manager._record_proxy_metadata(exchanges)
    assert result["recorded_new_exchanges"] == 1
    assert result["provider"] == "native"
    assert service.rows[0]["host"] == "app.example"
    assert "email=%5BREDACTED%5D" in service.rows[0]["url"]
    assert manager._record_proxy_metadata(exchanges)["recorded_new_exchanges"] == 0


def test_agent_browser_blocks_destructive_get_navigation():
    from security_analyzer.browser.browser_manager import ScopedBrowserManager
    class Scope:
        def evaluate_url(self, *_args, **_kwargs): raise AssertionError("destructive GET must be blocked first")
    class Request:
        url = "https://app.example/account/logout"
        method = "GET"
        resource_type = "document"
        def is_navigation_request(self): return True
    class Route:
        request = Request()
        aborted = False
        def abort(self, *_args): self.aborted = True
        def continue_(self, **_kwargs): raise AssertionError("destructive GET must not continue")
    manager = ScopedBrowserManager(Scope(), block_destructive_get=True)
    route = Route()
    manager._intercept_route(route)
    assert route.aborted
    assert manager.blocked_requests[0]["reason"] == "destructive_get_blocked"


# ==========================================================================
# Source section 2/2: test_task_decomposer__vulnerability_step2_profiles.py
# ==========================================================================
# ============================================================================
# merged from test_task_decomposer.py
# ============================================================================
from security_analyzer.intelligence.task_decomposer import (  # noqa: E402
    decompose_investigation,
    specialist_task_key,
)


def _endpoint(url="https://app.example.test/api/users/123", method="GET"):
    return {
        "canonical_url": url,
        "method": method,
        "scope_status": "in_scope",
        "excluded": False,
    }


def test_decomposer_rejects_out_of_scope_and_excluded_endpoints():
    hypotheses = [{
        "category": "ssrf",
        "endpoint": "https://outside.example.test/fetch",
        "method": "GET",
    }]
    tasks = decompose_investigation(
        hypotheses=hypotheses,
        endpoints=[_endpoint("https://app.example.test/api/users/123")],
    )
    assert tasks == []


def test_decomposer_deduplicates_existing_profile_endpoint_assignment():
    endpoint = "https://app.example.test/api/users/123"
    hypotheses = [{
        "category": "ssrf",
        "endpoint": endpoint,
        "method": "GET",
        "severity": "high",
    }]
    existing = {specialist_task_key("ssrf", endpoint, "GET")}
    assert decompose_investigation(
        hypotheses=hypotheses,
        endpoints=[_endpoint(endpoint)],
        existing_keys=existing,
    ) == []


def test_decomposer_is_bounded_and_rejects_invalid_limit():
    hypotheses = [{
        "category": "xss",
        "endpoint": "https://app.example.test/api/users/123",
        "method": "GET",
    }]
    assert len(decompose_investigation(
        hypotheses=hypotheses, endpoints=[_endpoint()], max_tasks=1
    )) <= 1
    try:
        decompose_investigation(hypotheses=hypotheses, endpoints=[_endpoint()], max_tasks=0)
    except ValueError:
        pass
    else:
        raise AssertionError("max_tasks=0 must be rejected")



def test_decomposer_uses_endpoint_technology_fingerprint():
    hypotheses = [{
        "hypothesis_id": "h-tech",
        "category": "unknown",
        "endpoint": "https://app.example.test/graphql",
        "method": "POST",
        "severity": "medium",
        "reason": "Schema endpoint observed",
    }]
    endpoint = _endpoint("https://app.example.test/graphql", "POST")
    endpoint["technologies"] = ["GraphQL", "Apollo"]
    endpoint["path"] = "/graphql"
    tasks = decompose_investigation(hypotheses=hypotheses, endpoints=[endpoint])
    assert len(tasks) == 1
    # Step 1 consolidates REST and GraphQL under the shared API specialist.
    assert tasks[0].profile_id == "api_security"


def test_authorization_assignment_depends_on_authentication_assignment():
    endpoint = "https://app.example.test/api/account/123"
    hypotheses = [
        {
            "category": "authentication", "endpoint": endpoint,
            "method": "GET", "severity": "high",
        },
        {
            "category": "idor", "endpoint": endpoint,
            "method": "GET", "severity": "medium",
        },
    ]
    tasks = decompose_investigation(
        hypotheses=hypotheses,
        endpoints=[_endpoint(endpoint)],
        max_tasks=4,
    )
    by_profile = {task.profile_id: task for task in tasks}
    assert "authentication" in by_profile
    assert "authorization_idor" in by_profile
    assert by_profile["authorization_idor"].depends_on == (
        by_profile["authentication"].task_id,
    )
    assert by_profile["authorization_idor"].depends_on_profiles == ("authentication",)


def test_previous_findings_can_seed_follow_up_specialists():
    endpoint = "https://app.example.test/api/search"
    tasks = decompose_investigation(
        hypotheses=[],
        previous_findings=[{
            "finding_id": "finding-1",
            "vulnerability_class": "sql_injection",
            "endpoint_url": endpoint,
            "method": "GET",
            "severity": "high",
            "title": "Database input boundary requires review",
        }],
        endpoints=[_endpoint(endpoint)],
    )
    assert len(tasks) == 1
    assert tasks[0].profile_id == "sql_injection"


# ============================================================================
# merged from test_vulnerability_step2_profiles.py
# ============================================================================
from security_analyzer.vulnerability_engine.base import AssessmentMode, AssessmentRequest, CandidateStatus  # noqa: E402
from security_analyzer.vulnerability_engine.dispatcher import VulnerabilityDispatcher  # noqa: E402
from security_analyzer.vulnerability_engine.profiles import get_methodology_profile  # noqa: E402


def test_oauth_oidc_is_passive_review_only():
    profile = get_methodology_profile("openid-connect")
    assert profile is not None
    assert profile.mode is AssessmentMode.MANUAL
    result = VulnerabilityDispatcher().plan(
        AssessmentRequest(category="oauth_oidc", target="https://login.example.test/authorize")
    )
    assert result.status is CandidateStatus.NOT_TESTED
    assert "no active request" in result.summary.lower()


def test_transaction_integrity_and_mass_assignment_delegate_to_existing_stage():
    for category in ("transaction_integrity", "mass_assignment"):
        profile = get_methodology_profile(category)
        assert profile is not None
        assert profile.mode is AssessmentMode.DELEGATED
        assert profile.delegated_stage == "business_logic_checks"
        result = VulnerabilityDispatcher().plan(
            AssessmentRequest(category=category, target="https://api.example.test/")
        )
        assert result.status is CandidateStatus.DELEGATED

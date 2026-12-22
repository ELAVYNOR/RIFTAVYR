"""Security Analyzer step 18: durable recovery and the execution ledger.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_35_durable_recovery_convergence_governor.py
- tests/test_36_execution_ledger_commit_lifecycle.py
- tests/test_step1_completion_driven.py
- tests/test_step2_completion_driven.py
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
# Source section 1/4: test_step5_durable_workflow_recovery.py
# ==========================================================================
import json  # noqa: E402

# ==========================================================================
# Source section 1/2: test_step3_execution_ledger__step8_ai_commit_ledger.py
# ==========================================================================
# ============================================================================
# merged from test_step3_execution_ledger.py
# ============================================================================
import json as json__36_execution_ledger_commit  # noqa: E402
import json as json__step2_completion_driven  # noqa: E402
from pathlib import Path as Path__step1_completion_driven  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

import pytest as pytest__36_execution_ledger_commit  # noqa: E402
import pytest as pytest__step1_completion_driven  # noqa: E402
from security_analyzer.runtime.convergence import Limits as Limits__step1_completion_driven  # noqa: E402
from security_analyzer.runtime.durability.retry_policy import RetryPolicy, run_with_retry  # noqa: E402
from security_analyzer.runtime.stage_tool_client import StageToolClient  # noqa: E402
from security_analyzer.runtime.tool_gateway import ScannerToolGateway  # noqa: E402
from security_analyzer.runtime.tool_registry import ScannerToolRegistry  # noqa: E402
from security_analyzer.runtime.tool_schemas import ScannerToolSpec  # noqa: E402

from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import ScopeViolationError, StageExecutionError  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator  # noqa: E402
from security_analyzer.core.resource_governor import ResourceGovernor, ResourceLimitExceeded  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_contracts import COMPLETION_DRIVEN_STAGE_IDS  # noqa: E402
from security_analyzer.core.stage_registry import (  # noqa: E402
    ArtifactSpec,
    StageDefinition,
    StageResult,
    StageStatus,
    definition_by_id,
)
from security_analyzer.core.stage_registry import StageStatus as StageStatus__step2_completion_driven  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.discovery import redirect_analysis  # noqa: E402
from security_analyzer.integrations.sast.engine import SourceAnalysisEngine  # noqa: E402
from security_analyzer.intelligence.api_intelligence import _arjun_candidates  # noqa: E402
from security_analyzer.intelligence.graphql_analyzer import GraphQlAnalyzer  # noqa: E402
from security_analyzer.intelligence.js_bundle_analyzer import JsBundleAnalyzer  # noqa: E402
from security_analyzer.intelligence.js_route_regex import extract_routes  # noqa: E402
from security_analyzer.intelligence.openapi_analyzer import OpenApiAnalyzer  # noqa: E402
from security_analyzer.main import load_settings, resolve_settings_path  # noqa: E402
from security_analyzer.runtime.artifact_bus import ArtifactBus  # noqa: E402
from security_analyzer.runtime.durability.artifact_lineage import downstream_of  # noqa: E402
from security_analyzer.runtime.durability.checkpoint_validator import load_checkpoint  # noqa: E402
from security_analyzer.runtime.durability.failure_classifier import FailureClass, classify_failure  # noqa: E402
from security_analyzer.runtime.durability.heartbeat import Heartbeat  # noqa: E402
from security_analyzer.runtime.durability.idempotency import IdempotencyLedger, idempotency_key  # noqa: E402
from security_analyzer.runtime.final_commit import (  # noqa: E402
    FinalCommitError,
    validate_artifacts_before_commit,
    write_final_commit_manifest,
)
from security_analyzer.runtime.investigation_ledger import (  # noqa: E402
    InvestigationLedger as InvestigationLedger__36_execution_ledger_commit,
)

# ============================================================================
# Merged from legacy tests/test_35_durable_recovery_convergence_governor.py
# ============================================================================
IDS = ["s1", "s2", "s3", "consolidated_reporting"]


def _defs():
    out = []
    for i, sid in enumerate(IDS):
        deps = () if i == 0 else (IDS[i - 1],)
        out.append(StageDefinition(sid, sid, "discovery", dependencies=deps, logical_order=i,
                                   artifacts=(ArtifactSpec(f"analysis/{sid}.json"),)))
    return tuple(out)


class Env:
    def __init__(self, tmp_path, scope=("lab.example.test",), config=None):
        self.ws = WorkspaceManager(project_root=tmp_path)
        self.ws.init_scan(scan_id="dur", target="https://lab.example.test")
        self.scope = scope
        self.config = config or {}
        self.calls: list[str] = []
        self.fail_on: dict[str, BaseException] = {}

    def orch(self):
        o = PipelineOrchestrator(
            target="https://lab.example.test", workspace=self.ws,
            scope_engine=ScopeEngine(ScopePolicy(allowed_domains=list(self.scope))),
            coverage=CoverageTracker(self.ws), config=self.config, definitions=_defs())
        for sid in IDS:
            o.register_runner(sid, self._runner(sid))
        return o

    def _runner(self, sid):
        def run(ctx, definition):
            self.calls.append(sid)
            if sid in self.fail_on:
                raise self.fail_on[sid]
            path = f"analysis/{sid}.json"
            ctx.workspace.write_json_atomic(path, {"schema_version": "1.0",
                                                   "scan_id": ctx.workspace.scan_id, "stage_id": sid})
            return StageResult(sid, StageStatus.SUCCESS, summary="ok", artifacts=[path])
        return run


def test_workflow_state_versioned_and_checkpoint_valid(tmp_path):
    env = Env(tmp_path)
    env.orch().run()
    loaded = load_checkpoint(env.ws)
    assert loaded.valid, loaded.problems
    st = loaded.state
    assert st["schema_version"] == "1.0" and st["workflow_version"] and st["scan_id"] == "dur"
    assert st["scope_fingerprint"] and st["config_fingerprint"]
    assert set(st["stages"]) == set(IDS)
    assert st["stages"]["s2"]["depends_on"] == ["s1"] and st["stages"]["s1"]["attempt"] == 1
    for name in ("workflow_state", "checkpoint_manifest", "artifact_manifest", "artifact_lineage",
                 "execution_history", "failure_records", "recovery_records", "final_commit_manifest"):
        if name == "recovery_records":
            continue  # only written on resume
        assert env.ws.resolve_path(f"runtime/{name}.json").is_file(), name


def test_resume_after_interruption_does_not_repeat_completed_stages(tmp_path):
    env = Env(tmp_path)
    env.fail_on["s3"] = KeyboardInterrupt()
    assert env.orch().run() == StageStatus.FAILED
    assert env.calls == ["s1", "s2", "s3"]
    env.fail_on.clear(); env.calls.clear()  # noqa: E702
    env.orch().run(resume=True)
    assert "s1" not in env.calls and "s2" not in env.calls and "s3" in env.calls
    rec = json.loads(env.ws.resolve_path("runtime/recovery_records.json").read_text())
    assert rec["records"][-1]["allowed"] and "s1" in rec["records"][-1]["reuse"]


def test_repeated_recovery_is_stable(tmp_path):
    env = Env(tmp_path)
    env.orch().run()
    for _ in range(3):
        env.calls.clear()
        env.orch().run(resume=True)
        assert env.calls == []
    rec = json.loads(env.ws.resolve_path("runtime/recovery_records.json").read_text())
    assert len(rec["records"]) == 3


def test_corrupted_checkpoint_rejected(tmp_path):
    env = Env(tmp_path)
    env.orch().run()
    env.ws.resolve_path("runtime/workflow_state.json").write_text("{not json")
    with pytest.raises(StageExecutionError, match="Unsafe resume refused"):
        env.orch().run(resume=True)
    env.calls.clear()
    # tampered content with valid JSON is also caught by the digest
    env.ws.resolve_path("runtime/workflow_state.json").write_text(
        json.dumps({"checkpoint_sha256": "x", "state": {"schema_version": "1.0"}}))
    with pytest.raises(StageExecutionError, match="Unsafe resume refused"):
        env.orch().run(resume=True)
    assert env.calls == []


def test_changed_scope_rejected(tmp_path):
    env = Env(tmp_path)
    env.orch().run()
    env.scope = ("other.example.test",)
    with pytest.raises(StageExecutionError, match="scope changed"):
        env.orch().run(resume=True)


def test_legacy_workspace_without_checkpoint_still_resumes(tmp_path):
    env = Env(tmp_path)
    env.orch().run()
    for n in ("workflow_state", "checkpoint_manifest"):
        env.ws.resolve_path(f"runtime/{n}.json").unlink()
    env.calls.clear()
    env.orch().run(resume=True)
    assert env.calls == []


def test_modified_artifact_detected_and_downstream_planned(tmp_path):
    from security_analyzer.runtime.durability.resume_planner import plan_resume
    env = Env(tmp_path)
    o = env.orch(); o.run()  # noqa: E702
    env.ws.write_json_atomic("analysis/a.json", {"v": 1})
    st = load_checkpoint(env.ws).state
    st["stages"]["s1"]["status"] = "SUCCESS"
    st["stages"]["s1"]["artifact_hashes"] = {"analysis/a.json": env.ws.file_sha256("analysis/a.json")}
    env.ws.write_json_atomic("analysis/a.json", {"v": 2})
    plan = plan_resume(env.ws, st)
    assert plan["corrupted_artifacts"]["s1"][0]["problem"] == "sha256_mismatch"
    assert {"s1", "s2", "s3"} <= set(plan["rerun"])
    assert downstream_of({"s1"}, {"s2": ["s1"], "s3": ["s2"]}) == {"s1", "s2", "s3"}


def test_orchestrator_reruns_stage_with_modified_artifact(tmp_path):
    env = Env(tmp_path)
    env.orch().run()
    env.ws.write_json_atomic("analysis/a.json", {"v": 1})
    st = json.loads(env.ws.resolve_path("scan_state.json").read_text())
    st["stages"]["s2"]["artifact_hashes"] = {"analysis/a.json": env.ws.file_sha256("analysis/a.json")}
    st["stages"]["s2"]["artifacts"] = ["analysis/a.json"]
    env.ws.write_json_atomic("scan_state.json", st)
    o = env.orch(); o.durability.checkpoint(o.state, reason="test")  # noqa: E702
    env.ws.write_json_atomic("analysis/a.json", {"v": 2})  # tamper after checkpoint
    d = o.durability.validate_resume()
    assert "s2" in d.plan["corrupted_artifacts"] and "s2" in o.durability.forced_rerun


def test_failure_classification_and_bounded_retry():
    assert classify_failure(TimeoutError("t")) is FailureClass.TRANSIENT
    assert classify_failure(ConnectionError("reset")) is FailureClass.TRANSIENT
    assert classify_failure(ScopeViolationError("x")) is FailureClass.SCOPE
    assert classify_failure(PermissionError("denied")) is FailureClass.AUTHORIZATION
    assert classify_failure(RuntimeError("HTTP 403 forbidden")) is FailureClass.AUTHORIZATION
    assert classify_failure(RuntimeError("HTTP 503")) is FailureClass.TRANSIENT
    sleeps: list[float] = []
    n = {"c": 0}

    def flaky():
        n["c"] += 1
        if n["c"] < 3:
            raise ConnectionError("temporary network failure")
        return "ok"
    assert run_with_retry(flaky, RetryPolicy(max_attempts=3), sleep=sleeps.append) == "ok"
    assert sleeps == [0.5, 1.0]
    n["c"] = -100
    with pytest.raises(ConnectionError):
        run_with_retry(flaky, RetryPolicy(max_attempts=2), sleep=lambda s: None)


@pytest.mark.parametrize("exc", [PermissionError("authorization denied"), ScopeViolationError("out of scope")])
def test_authorization_and_scope_failures_not_retried(exc):
    n = {"c": 0}

    def fn():
        n["c"] += 1
        raise exc
    with pytest.raises(type(exc)):
        run_with_retry(fn, RetryPolicy(max_attempts=5), sleep=lambda s: None)
    assert n["c"] == 1


def test_failure_recorded_in_failure_records(tmp_path):
    env = Env(tmp_path)
    env.fail_on["s2"] = PermissionError("authorization denied")
    env.orch().run()
    rec = json.loads(env.ws.resolve_path("runtime/failure_records.json").read_text())["records"]
    assert rec and rec[-1]["class"] == "authorization" and rec[-1]["retryable"] is False


def test_idempotency_blocks_duplicate_non_idempotent_execution(tmp_path):
    env = Env(tmp_path)
    led = IdempotencyLedger(env.ws)
    key = idempotency_key("exploit", "create_task", {"url": "https://lab.example.test/x"})
    assert led.begin(key, stage_id="exploit", operation="create_task", idempotent=False) == "run"
    # crash after task creation: new process / ledger instance
    led2 = IdempotencyLedger(env.ws)
    assert led2.interrupted() == [key]
    assert led2.begin(key, stage_id="exploit", operation="create_task", idempotent=False) == "blocked"
    ik = idempotency_key("agent", "read_only_probe", 1)
    assert led2.begin(ik, stage_id="agent", operation="probe", idempotent=True) == "run"
    assert led2.begin(ik, stage_id="agent", operation="probe", idempotent=True) == "run"  # safe retry
    led2.complete(ik, {"found": 3})
    assert led2.begin(ik, stage_id="agent", operation="probe", idempotent=True) == "reuse"
    assert led2.result(ik) == {"found": 3}


def test_partial_results_preserved_after_agent_interrupt(tmp_path):
    env = Env(tmp_path)
    env.fail_on["s3"] = KeyboardInterrupt()
    env.orch().run()
    st = load_checkpoint(env.ws).state
    assert {"s1", "s2"} <= set(st["buckets"]["completed"])
    assert "s3" in st["buckets"]["failed"]
    assert load_checkpoint(env.ws).valid


def test_heartbeat_tracks_last_successful_operation():
    t = {"now": 0.0}
    hb = Heartbeat(stale_after_sec=10, clock=lambda: t["now"])
    hb.beat("s1", "fetched_page_3")
    hb.beat("s1", "broken", success=False)
    assert hb.snapshot()["s1"]["last_successful_operation"] == "fetched_page_3"
    t["now"] = 11
    assert hb.is_stale("s1")


def test_final_commit_and_reporting_refuse_invalid_artifacts(tmp_path):
    env = Env(tmp_path)
    env.ws.write_json_atomic("analysis/a.json", {"v": 1})
    good = env.ws.file_sha256("analysis/a.json")
    validate_artifacts_before_commit(env.ws, {"analysis/a.json": good})
    env.ws.write_json_atomic("analysis/a.json", {"v": 9})
    with pytest.raises(FinalCommitError):
        validate_artifacts_before_commit(env.ws, {"analysis/a.json": good})
    m = write_final_commit_manifest(env.ws, {"stages": {"s1": {"status": "SUCCESS",
                                    "artifact_hashes": {"analysis/a.json": good}}}})
    assert m["valid"] is False and m["manifest_sha256"]
    # orchestrator: reporting stage refuses when upstream artifact was modified
    (tmp_path / "second").mkdir()
    env2 = Env(tmp_path / "second")
    o = env2.orch()
    env2.ws.write_json_atomic("analysis/b.json", {"v": 1})
    o.state["stages"]["s1"].update(status="SUCCESS",
        artifact_hashes={"analysis/b.json": env2.ws.file_sha256("analysis/b.json")})
    env2.ws.write_json_atomic("analysis/b.json", {"v": 2})
    assert o.durability.report_input_problems(o.state) == ["analysis/b.json(sha256_mismatch)"]


def test_retry_policy_validates_bounds():
    with pytest.raises(ValueError):
        RetryPolicy(max_attempts=0)


def test_reporting_stage_fails_when_upstream_artifact_modified_before_resume(tmp_path):
    env = Env(tmp_path)
    env.orch().run()
    # tamper with s1's artifact AND silence stage-level reuse checks by keeping recorded hashes
    env.ws.write_json_atomic("analysis/s1.json", {"schema_version": "1.0", "scan_id": "dur",
                                                  "stage_id": "s1", "tampered": True})
    env.calls.clear()
    env.orch().run(resume=True)
    assert "s1" in env.calls  # modified artifact forces re-run instead of silent reuse
    st = json.loads(env.ws.resolve_path("scan_state.json").read_text())["stages"]
    assert st["s1"]["status"] == "SUCCESS"
    manifest = json.loads(env.ws.resolve_path("runtime/final_commit_manifest.json").read_text())
    assert manifest["valid"] is True


# ==========================================================================
# Source section 2/4: test_step7_convergence.py
# ==========================================================================

from security_analyzer.runtime.command_planner import CommandPlanner, PlannedTask  # noqa: E402
from security_analyzer.runtime.tool_knowledge import ToolKnowledge  # noqa: E402

from security_analyzer.runtime import convergence as C  # noqa: E402
from security_analyzer.runtime.investigation_ledger import InvestigationLedger  # noqa: E402
from security_analyzer.runtime.result_merge import CumulativeStore  # noqa: E402


def task(tool="subfinder", strategy="followup", status="planned"):
    return PlannedTask("domain_enumeration", tool, strategy, f"{tool}/{strategy}@x", "passive", status,
                       {}, (), (), "t", "followup")


TREE = {"api.example.test": "staging.example.test", "dev.example.test": "",
        "staging.example.test": "admin.example.test", "admin.example.test": ""}


class Exec:
    def __init__(self, fail=None):
        self.calls, self.fail = [], fail

    def __call__(self, t, item, rnd):
        self.calls.append((rnd, t.tool, item))
        if self.fail and self.fail == (rnd, t.tool, item):
            return C.ToolRun(False, "", "failed", "boom")
        if item is None:
            return C.ToolRun(True, "api.example.test\ndev.example.test")
        return C.ToolRun(True, TREE.get(item, ""))


def loop(execute, *, follow=None, limits=None, in_scope=None, ledger=None):
    return C.ConvergenceLoop(stage="domain_enumeration", store=CumulativeStore("domain_enumeration", "subdomain"),
                             execute=execute, initial_tasks=[task("subfinder", "deep")],
                             followup_tasks=follow or [task()], limits=limits, in_scope=in_scope, ledger=ledger)


def test_four_rounds_four_unique_and_only_new_items_get_tasks():
    ex = Exec()
    res = loop(ex).run()
    assert res.converged and res.total_items == 4 and len(res.rounds) == 4
    assert [r.new for r in res.rounds] == [2, 1, 1, 0]
    by_round = {}
    for rnd, _tool, item in ex.calls:
        by_round.setdefault(rnd, set()).add(item)
    assert by_round == {1: {None}, 2: {"api.example.test", "dev.example.test"},
                        3: {"staging.example.test"}, 4: {"admin.example.test"}}


def test_failed_task_in_round_two_refuses_convergence():
    res = loop(Exec(fail=(2, "assetfinder", "api.example.test")),
               follow=[task("subfinder"), task("assetfinder")]).run()
    assert res.state == C.INCOMPLETE and not res.converged
    assert any(u["tool"] == "assetfinder" for u in res.unfinished)


def test_round_limit_gives_budget_exhausted_not_converged():
    res = loop(Exec(), limits=C.Limits(max_rounds=2)).run()
    assert res.state == C.BUDGET_EXHAUSTED and "max_rounds" in res.reason


def test_task_budget_stops_with_pending_work_even_if_nothing_new():
    res = loop(Exec(), limits=C.Limits(max_tasks=2)).run()
    assert res.state == C.BUDGET_EXHAUSTED


def test_time_budget_uses_injected_clock():
    t = {"now": 0.0}
    ex = Exec()
    lp = loop(ex, limits=C.Limits(max_seconds=5), )
    lp.clock = lambda: t["now"]
    lp._started = 0.0
    t["now"] = 10.0
    assert lp.run().state == C.BUDGET_EXHAUSTED


def test_out_of_scope_items_are_recorded_and_never_investigated(tmp_path):
    class WS:
        scan_id, scan_dir = "s", tmp_path
        def resolve_path(self, r): return tmp_path / r
        def write_json_atomic(self, r, v):
            p = tmp_path / r; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(json.dumps(v))  # noqa: E702
    InvestigationLedger.reset_registry()
    ledger = InvestigationLedger(WS())
    ex = Exec()
    res = loop(ex, in_scope=lambda h: (h != "dev.example.test", "outside scope"), ledger=ledger).run()
    assert "dev.example.test" not in {c[2] for c in ex.calls}
    assert any(r["status"] == "skipped-out-of-scope" for r in ledger.records())
    assert res.converged


def test_per_item_cap_and_unrunnable_profiles():
    res = loop(Exec(), follow=[task("subfinder"), task("assetfinder"), task("amass")],
               limits=C.Limits(max_tasks_per_item=1)).run()
    # the cap leaves tasks unrun for each item: a limit was hit, so never "converged"
    assert res.state == C.BUDGET_EXHAUSTED and "max_tasks_per_item" in res.reason
    bad = loop(Exec(), follow=[task(status="profile_unavailable")]).run()
    assert bad.state == C.INCOMPLETE


def test_ingest_then_followups_and_missing_binary_is_only_a_note():
    ex = Exec()
    lp = loop(ex)
    lp.ingest(1, "subfinder", C.subdomain_items(["api.example.test", "dev.example.test"]))
    lp.note_failure("bbot", None, "not_installed", "not installed")
    res = lp.run_followups(2)
    assert res.converged and res.total_items == 4


def test_deterministic_result_and_progress_callback():
    seen = []
    a = loop(Exec()); a.on_progress = seen.append  # noqa: E702
    r1, r2 = a.run(), loop(Exec()).run()
    assert r1.fingerprint == r2.fingerprint and len(seen) == 4 and "round 1" in seen[0].line()


def test_followup_planner_requires_documented_safe_flags():
    profiles = {"stages": {"domain_enumeration": {"subfinder": [{
        "strategy": "followup_subdomain", "phase": "followup", "mode": "passive",
        "options": {"max_time_sec": 10, "all_sources": True}, "flags": [{"flag": "-all"}],
    }]}}}
    kb = ToolKnowledge({"tools": {"subfinder": {
        "available": True, "status": "ok",
        "flags": [{"primary": "-all", "names": ["-all"], "risk": "safe"}],
    }}})
    planned = CommandPlanner(profiles, kb).plan_tool(
        "domain_enumeration", "subfinder", phase="followup")
    assert len(planned) == 1 and planned[0].runnable
    assert planned[0].options["all_sources"] is True

    incomplete = ToolKnowledge({"tools": {"subfinder": {
        "available": True, "status": "partial", "flags": [],
    }}})
    blocked = CommandPlanner(profiles, incomplete).plan_tool(
        "domain_enumeration", "subfinder", phase="followup")
    assert not blocked[0].runnable and blocked[0].status == "profile_unavailable"


def test_followup_strategies_are_filtered_by_finding_kind_trigger():
    directory_task = PlannedTask(
        "directory_discovery", "ffuf", "new_path", "directory/ffuf/new_path/followup",
        "controlled", "planned", {}, (), (), "validated", "followup",
        trigger_on=("new_directory",),
    )
    host_only_task = PlannedTask(
        "directory_discovery", "gau", "new_host", "directory/gau/new_host/followup",
        "passive", "planned", {}, (), (), "validated", "followup",
        trigger_on=("new_host",),
    )
    store = CumulativeStore("directory_discovery", "directory")
    item = __import__("security_analyzer.runtime.result_merge", fromlist=["make_item"]).make_item(
        "directory", {"url": "https://authorized.example/new/"}
    )
    store.merge(1, "baseline", [item])
    lp = C.ConvergenceLoop(
        stage="directory_discovery", store=store,
        execute=lambda *_: C.ToolRun(True, "https://authorized.example/child/"),
        initial_tasks=[], followup_tasks=[directory_task, host_only_task],
        limits=C.Limits(max_rounds=2),
    )
    pending = lp._pending()
    assert [(identity, task.tool) for identity, task in pending] == [
        ("https://authorized.example/new/", "ffuf")
    ]


def test_unresolved_ledger_rows_are_filtered_by_exact_target_and_strategy():
    class Ledger:
        def unresolved(self, _stage):
            return [
                {"tool": "subfinder", "target": "https://api.example.test/",
                 "strategy_id": "followup", "status": "failed", "error": "matching"},
                {"tool": "assetfinder", "target": "https://other.example.test/",
                 "strategy_id": "followup", "status": "failed", "error": "different target"},
                {"tool": "amass", "target": "https://api.example.test/",
                 "strategy_id": "different-strategy", "status": "failed", "error": "different strategy"},
            ]

    lp = loop(Exec(), ledger=Ledger())
    lp._executed.add((C.L.canonical_target("https://api.example.test/"), "followup"))
    result = lp._result()
    assert result.state == C.INCOMPLETE
    assert len(result.unfinished) == 1
    assert result.unfinished[0]["reason"] == "matching"


# ==========================================================================
# Source section 3/4: test_convergence_deadline.py
# ==========================================================================
import time  # noqa: E402

from security_analyzer.runtime.convergence import ConvergenceLoop, Limits, ToolRun  # noqa: E402


def test_convergence_batch_does_not_wait_past_deadline():
    class Store:
        def __len__(self):
            return 0

        def snapshot_identities(self):
            return ()

        def fingerprint(self):
            return "test"

        def new_in_round(self, _round):
            return ()

    task = SimpleNamespace(
        runnable=True,
        strategy_id="test-strategy",
        tool="test-tool",
        why="",
        options={},
        target="https://example.com/",
    )

    def slow_execute(_task, _item, _round):
        time.sleep(3)
        return ToolRun(True, "example.com")

    loop = ConvergenceLoop(
        stage="test",
        store=Store(),
        execute=slow_execute,
        initial_tasks=[task],
        followup_tasks=[],
        limits=Limits(
            max_rounds=1,
            max_tasks=1,
            max_tasks_per_item=1,
            max_parallel=1,
            max_seconds=0.2,
            max_items=10,
        ),
    )
    started = time.monotonic()
    report = loop._run_batch(1, [(None, task)])
    elapsed = time.monotonic() - started
    assert elapsed < 1.5
    assert report.tasks_done == 1
    assert report.failed == 1
    assert loop._budget_hit == "max_seconds"


# ==========================================================================
# Source section 4/4: test_governor_ledger_replay.py
# ==========================================================================
import sys  # noqa: E402

import pytest  # noqa: E402


def _cmd(counter):
    code = (
        "import sys;p=sys.argv[1];n=int(open(p).read() or 0) if __import__('os').path.exists(p) else 0;"
        "open(p,'w').write(str(n+1));print('answer-line');print('warn',file=sys.stderr)"
    )
    return [sys.executable, "-c", code, str(counter)]


def _gov(tmp_path):
    ws = DiskWorkspace(tmp_path)
    return ws, ResourceGovernor({"max_concurrent_processes": 1}, workspace=ws)


def test_duplicate_inside_one_attempt_is_still_blocked(tmp_path):
    _, gov = _gov(tmp_path)
    counter = tmp_path / "n"
    with gov.stage_execution("dns", "fp"):
        gov.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path)
        with pytest.raises(ResourceLimitExceeded, match="investigation ledger"):
            gov.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path)
    assert counter.read_text() == "1"


def test_retry_replays_previous_success_without_rerunning(tmp_path):
    _, gov = _gov(tmp_path)
    counter = tmp_path / "n"
    seen = []
    with gov.stage_execution("dns", "fp"):
        first = gov.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path)
        gov.begin_stage_attempt()  # what the watcher does on [r]
        again = gov.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path, stdout_line_callback=seen.append)
    assert counter.read_text() == "1", "command must not execute a second time"
    assert (again.returncode, again.stdout, again.stderr) == (first.returncode, first.stdout, first.stderr)
    assert seen == ["answer-line"]


def test_resume_in_new_process_replays(tmp_path):
    ws, gov = _gov(tmp_path)
    counter = tmp_path / "n"
    with gov.stage_execution("dns", "fp"):
        first = gov.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path)
    InvestigationLedger.reset_registry()
    gov2 = ResourceGovernor({}, workspace=DiskWorkspace(tmp_path))
    with gov2.stage_execution("dns", "fp"):
        again = gov2.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path)
    assert counter.read_text() == "1" and again.stdout == first.stdout


def test_legacy_ledger_entry_without_stored_output_is_rerun_not_blocked(tmp_path):
    ws, gov = _gov(tmp_path)
    counter = tmp_path / "n"
    with gov.stage_execution("dns", "fp"):
        gov.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path)
    ledger = InvestigationLedger.for_workspace(ws)
    key = ledger.records()[0]["key"]
    ledger.finish(key, "ok", stdout="")  # what the old code stored: success with an empty payload
    gov.begin_stage_attempt()
    with gov.stage_execution("dns", "fp"):
        again = gov.run_process(_cmd(counter), timeout_sec=30, cwd=tmp_path)
    assert again.returncode == 0 and "answer-line" in again.stdout
    assert counter.read_text() == "2"


# ============================================================================
# Merged from legacy tests/test_36_execution_ledger_commit_lifecycle.py
# ============================================================================
class DiskWorkspace:
    def __init__(self, root: Path):
        self.project_root = root
        self.scan_id = "step3-scan"
        self.scan_dir = root / "output" / self.scan_id
        self.scan_dir.mkdir(parents=True, exist_ok=True)

    def resolve_path(self, relative: str) -> Path:
        return (self.scan_dir / relative).resolve()

    def write_text_atomic(self, relative: str, value: str):
        path = self.resolve_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def write_json_atomic(self, relative: str, value):
        return self.write_text_atomic(relative, json__36_execution_ledger_commit.dumps(value, sort_keys=True))

    def read_json(self, relative: str):
        return json__36_execution_ledger_commit.loads(self.resolve_path(relative).read_text(encoding="utf-8"))

    def append_jsonl(self, relative: str, value):
        path = self.resolve_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json__36_execution_ledger_commit.dumps(value) + "\\n")


def _cross_process_claim(root: str, barrier, queue) -> None:
    workspace = DiskWorkspace(Path(root))
    ledger = InvestigationLedger__36_execution_ledger_commit(workspace)
    barrier.wait(timeout=10)
    claim = ledger.claim(
        stage="parallel-stage", tool="subfinder", target="example.test",
        strategy_id="same-task", options={}, scope="scope-hash",
    )
    queue.put(claim.granted)


def test_ledger_records_scope_invocation_and_artifact_provenance(tmp_path):
    workspace = DiskWorkspace(tmp_path)
    ledger = InvestigationLedger__36_execution_ledger_commit(workspace)
    claim = ledger.claim(
        stage="dns_discovery", tool="nmap", target="https://example.test/",
        strategy_id="tcp-service-discovery", options={"ports": "80,443"},
        scope="scope-123", invocation_id="inv-123", executed_tool="nmap",
    )
    ledger.finish(
        claim.key, "ok", exit_code=0, invocation_id="inv-123",
        executed_tool="nmap", output_refs=["agent_runtime/tool_runs/inv-123/stdout.txt"],
        duration_sec=1.25,
    )
    record = ledger.records()[0]
    assert record["scan_id"] == workspace.scan_id
    assert record["scope_fingerprint"] == "scope-123"
    assert record["invocation_id"] == "inv-123"
    assert record["executed_tool"] == "nmap"
    assert record["output_refs"] == ["agent_runtime/tool_runs/inv-123/stdout.txt"]
    assert record["duration_sec"] == 1.25
    assert record["status"] == "succeeded"


def test_secret_options_are_hashed_not_persisted_and_distinguish_credentials(tmp_path):
    workspace = DiskWorkspace(tmp_path)
    ledger = InvestigationLedger__36_execution_ledger_commit(workspace)
    first = ledger.claim(
        stage="auth", tool="httpx", target="https://example.test/",
        strategy_id="authenticated-probe", options={"authorization": "Bearer TOPSECRET"},
    )
    second = ledger.claim(
        stage="auth", tool="httpx", target="https://example.test/",
        strategy_id="authenticated-probe", options={"authorization": "Bearer OTHERSECRET"},
    )
    assert first.granted and second.granted
    raw = workspace.resolve_path("agent_runtime/investigation_ledger.json").read_text()
    assert "TOPSECRET" not in raw and "OTHERSECRET" not in raw
    assert first.key != second.key


class Scope:
    class Policy:
        fingerprint = "scope-fingerprint"

    policy = Policy()

    def enforce_url(self, url, check_dns=True):
        return url


def _gateway(tmp_path, workspace, spec):
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "permissions.yaml").write_text(
        "schema_version: 1\n"
        "default_max_risk: controlled_test\n"
        "deny_destructive: true\n"
        f"tools:\n  {spec.name}:\n    risk: read_only\n"
        "agents:\n  recon-agent:\n    max_risk: controlled_test\n"
        "    allowed_capabilities:\n      - scanner_execution\n",
        encoding="utf-8",
    )
    config = {
        "enabled": True, "max_concurrency": 2, "max_output_bytes": 1024 * 1024,
        "max_timeout_sec": 30, "default_timeout_sec": 10, "max_rate": 5,
        "max_threads": 2, "max_calls_per_scan": 10, "max_calls_per_agent": 10,
        "max_calls_per_tool": 10, "require_egress_proxy": True,
        "allow_direct_network_tools": False, "allow_fallbacks": False,
        "wordlist_path": "", "templates_dir": "",
    }
    gateway = ScannerToolGateway(
        project_root=tmp_path, workspace=workspace, scope_engine=Scope(),
        scan_id=workspace.scan_id, configuration=config,
    )
    gateway.proxy_url = "http://127.0.0.1:9999"
    gateway.registry = ScannerToolRegistry((spec,))
    return gateway


def test_gateway_records_direct_stage_tool_execution_and_cache_hit_does_not_duplicate(tmp_path):
    workspace = DiskWorkspace(tmp_path)
    spec = ScannerToolSpec(
        "ledger_probe", ("python3",), "test", "http_probing",
        ToolRisk.READ_ONLY, (AgentRole.RECON,), 10, 1, frozenset(),
        lambda binary, target, options, proxy, config: [
            sys.executable, "-c", "print('probe-result')"
        ],
        ("--version",), False, False, (), True,
    )
    client = StageToolClient(_gateway(tmp_path, workspace, spec), stage_id="http_probing")
    first = client.run("ledger_probe", "https://example.test/")
    second = client.run("ledger_probe", "https://example.test/")
    assert first.ok and not first.cache_hit
    assert second.ok and second.cache_hit
    records = InvestigationLedger__36_execution_ledger_commit(workspace).records()
    assert len(records) == 1
    assert records[0]["stage"] == "http_probing"
    assert records[0]["invocation_id"] == first.invocation_id
    assert records[0]["executed_tool"] == "ledger_probe"
    assert records[0]["output_refs"]
    assert records[0]["status"] == "succeeded"


class FakeSourceRunner:
    def __init__(self):
        self.calls = []

    def run(self, executable, args, *, cwd, timeout_sec=None):
        self.calls.append((executable, tuple(args)))
        return 0, json__36_execution_ledger_commit.dumps({"results": []}), ""


def test_sast_local_runner_is_ledger_managed_without_persisting_raw_argv(tmp_path):
    workspace = DiskWorkspace(tmp_path)
    source = tmp_path / "source"
    source.mkdir()
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "basic.yaml").write_text("rules: []", encoding="utf-8")
    runner = FakeSourceRunner()
    engine = SourceAnalysisEngine(workspace, source, rules_root=rules, runner=runner)
    result = engine.run_sast()
    assert result.status == "succeeded"
    records = InvestigationLedger__36_execution_ledger_commit(workspace).records()
    assert len(records) == 1
    record = records[0]
    assert record["stage"] == "source_intake_analysis"
    assert record["tool"] in {"opengrep", "semgrep"}
    assert record["strategy_id"] == "sast:sast"
    assert record["output_refs"] == [result.artifact_path]
    raw = workspace.resolve_path("agent_runtime/investigation_ledger.json").read_text()
    assert str(source) not in raw and str(rules) not in raw


def test_resource_governor_processes_in_stage_context_are_ledger_managed(tmp_path):
    workspace = DiskWorkspace(tmp_path)
    governor = ResourceGovernor(
        {"max_external_processes": 3, "max_concurrent_processes": 1},
        workspace=workspace,
    )
    governor.raw_sink = ArtifactBus(workspace).record_process
    with governor.stage_execution("directory_discovery", "scope-fingerprint"):
        result = governor.run_process(
            [sys.executable, "-c", "print('directory-result'); print('Authorization: Bearer SUPERSECRET')"],
            timeout_sec=30, cwd=tmp_path,
        )
        assert result.returncode == 0 and "directory-result" in result.stdout
        records = InvestigationLedger__36_execution_ledger_commit(workspace).records()
        assert len(records) == 1
        assert records[0]["stage"] == "directory_discovery"
        assert records[0]["tool"] == Path(sys.executable).name
        assert records[0]["scope_fingerprint"] == "scope-fingerprint"
        assert records[0]["status"] == "succeeded"
        assert records[0]["invocation_id"]
        assert records[0]["output_refs"]
        artifact = workspace.read_json(records[0]["output_refs"][0])
        assert "SUPERSECRET" not in json__36_execution_ledger_commit.dumps(artifact)
        with pytest__36_execution_ledger_commit.raises(ResourceLimitExceeded, match="investigation ledger"):
            governor.run_process(
                [sys.executable, "-c", "print('directory-result'); print('Authorization: Bearer SUPERSECRET')"],
                timeout_sec=30, cwd=tmp_path,
            )


def test_resource_governor_without_stage_context_keeps_utility_processes_unledgered(tmp_path):
    workspace = DiskWorkspace(tmp_path)
    governor = ResourceGovernor({"max_external_processes": 2}, workspace=workspace)
    result = governor.run_process(
        [sys.executable, "-c", "print('utility')"], timeout_sec=30, cwd=tmp_path,
    )
    assert result.returncode == 0
    assert InvestigationLedger__36_execution_ledger_commit(workspace).records() == []


def test_convergence_refuses_successful_ledger_record_with_corrupt_replay(tmp_path):
    from security_analyzer.runtime.command_planner import PlannedTask
    from security_analyzer.runtime.convergence import INCOMPLETE, ConvergenceLoop

    from security_analyzer.runtime.result_merge import CumulativeStore

    workspace = DiskWorkspace(tmp_path)
    ledger = InvestigationLedger__36_execution_ledger_commit(workspace)
    task = PlannedTask(
        "stage-x", "subfinder", "deep", "deep@seed", "passive", "planned",
        {}, (), (), "example.test", "initial",
    )
    claim = ledger.claim(
        stage="stage-x", tool="subfinder", target="example.test",
        strategy_id=task.strategy_id, options=task.options,
    )
    ledger.finish(claim.key, "ok", stdout="api.example.test")
    record = ledger.records()[0]
    workspace.write_text_atomic(record["result_file"], "tampered")
    assert ledger.read_result(record) is None

    def must_not_execute(_task, _item, _round):
        raise Assertion("a completed task must not be re-executed")  # noqa: F821

    result = ConvergenceLoop(
        stage="stage-x", store=CumulativeStore("stage-x", "subdomain"),
        execute=must_not_execute, initial_tasks=[task], followup_tasks=[],
        ledger=ledger,
    ).run()
    assert result.state == INCOMPLETE and not result.converged
    assert result.unfinished, result.to_dict()


# ============================================================================
# merged from test_step8_ai_commit_ledger.py
# ============================================================================

from security_analyzer.runtime.command_planner import CommandPlanner as CommandPlanner__36_execution_ledger_commit  # noqa: E402
from security_analyzer.runtime.command_planner import PlannedTask as PlannedTask__36_execution_ledger_commit  # noqa: E402

from security_analyzer.runtime import ai_tool_access as A  # noqa: E402
from security_analyzer.runtime.final_commit import FinalCommitError as FinalCommitError__36_execution_ledger_commit  # noqa: E402
from security_analyzer.runtime.final_commit import commit_final  # noqa: E402


class WS:
    scan_id = "scan-1"

    def __init__(self, root):
        self.scan_dir = root

    def resolve_path(self, rel):
        return self.scan_dir / rel

    def write_text_atomic(self, rel, text):
        path = self.resolve_path(rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def write_json_atomic(self, rel, payload):
        import json
        self.write_text_atomic(rel, json.dumps(payload))

    def read_json(self, rel):
        import json
        return json.loads(self.resolve_path(rel).read_text(encoding="utf-8"))


KEY = dict(stage="s", tool="subfinder", target="https://a.example.test/", strategy_id="x", options={})


def test_success_never_repeats_but_any_changed_part_is_accepted(tmp_path):
    ledger = InvestigationLedger__36_execution_ledger_commit(WS(tmp_path))
    first = ledger.claim(**KEY)
    assert first.granted and not ledger.claim(**KEY).granted  # concurrent duplicate
    ledger.finish(first.key, "ok", stdout="a")
    assert ledger.claim(**KEY).reason == "skipped-already-run"
    for change in ({"target": "https://b.example.test/"}, {"strategy_id": "y"}, {"tool": "amass"}):
        assert ledger.claim(**{**KEY, **change}).granted


def test_orphaned_same_process_running_claim_is_recoverable(tmp_path):
    ws = WS(tmp_path)
    ledger = InvestigationLedger__36_execution_ledger_commit(ws)
    first = ledger.claim(**KEY)
    assert first.granted
    # A genuinely active duplicate must still be rejected.
    assert ledger.claim(**KEY).reason == "already running"

    # Simulate a cancelled coroutine: the RIFTAVYR PID remains alive, but this
    # interpreter no longer has an active execution owning the claim.
    active_key = (str(ws.scan_dir), str(ws.scan_id), first.key)
    with InvestigationLedger__36_execution_ledger_commit._active_claims_lock:
        InvestigationLedger__36_execution_ledger_commit._active_claims.discard(active_key)

    recovered = ledger.claim(**KEY)
    assert recovered.granted
    record = ledger.records()[0]
    assert record["attempts"] == 2
    assert record["category"] == ""
    ledger.finish(recovered.key, "ok", stdout="recovered output")
    assert ledger.claim(**KEY).reason == "skipped-already-run"


def test_failure_retry_is_bounded_and_crash_is_reconciled(tmp_path):
    ws = WS(tmp_path)
    InvestigationLedger__36_execution_ledger_commit(ws).claim(**KEY)
    # Simulate a process crash: the recorded owner no longer exists.
    payload = ws.read_json("agent_runtime/investigation_ledger.json")
    payload["records"][0]["owner_pid"] = 2_000_000_000
    ws.write_json_atomic("agent_runtime/investigation_ledger.json", payload)
    ledger = InvestigationLedger__36_execution_ledger_commit(ws)
    assert ledger.unresolved("s")[0]["category"] == "interrupted"
    second = ledger.claim(**KEY)
    assert second.granted
    ledger.finish(second.key, "failed")
    assert ledger.claim(**KEY).reason == "retry limit reached"


def test_damaged_ledger_is_not_silently_reset(tmp_path):
    ws = WS(tmp_path)
    ws.write_text_atomic("agent_runtime/investigation_ledger.json", "{broken")
    with pytest__36_execution_ledger_commit.raises(RuntimeError):
        InvestigationLedger__36_execution_ledger_commit(ws)


def test_resume_replays_results_without_executing_again(tmp_path):
    ws, calls = WS(tmp_path), []
    task = PlannedTask__36_execution_ledger_commit("s", "subfinder", "d", "s/d", "passive", "planned", {}, (), (), "t", "initial")

    def execute(t, item, rnd):
        calls.append(item)
        return C.ToolRun(True, "api.example.test")

    def run():
        return C.ConvergenceLoop(
            stage="s", store=CumulativeStore("s", "subdomain"), execute=execute,
            initial_tasks=[task], followup_tasks=[], ledger=InvestigationLedger__36_execution_ledger_commit(ws)).run()

    assert run().total_items == 1
    again = run()
    assert again.converged and again.total_items == 1 and calls == [None]


def test_commit_is_verified_and_cleanup_is_limited(tmp_path):
    ws = WS(tmp_path)
    ws.write_text_atomic("tmp/scratch.txt", "x")
    ws.write_text_atomic("agent_runtime/investigation_ledger.json", "{}")
    payload = {"schema_version": "1.0", "stage_id": "s", "scan_id": "scan-1"}
    with pytest__36_execution_ledger_commit.raises(FinalCommitError__36_execution_ledger_commit):
        commit_final(ws, "out.json", payload, stage_id="s",
                     temp_paths=["agent_runtime/investigation_ledger.json"])
    assert not (tmp_path / "out.json").exists()
    receipt = commit_final(ws, "out.json", payload, stage_id="s", temp_paths=["tmp/scratch.txt"])
    assert len(receipt["sha256"]) == 64 and not (tmp_path / "tmp/scratch.txt").exists()
    with pytest__36_execution_ledger_commit.raises(FinalCommitError__36_execution_ledger_commit):
        commit_final(ws, "out.json", {**payload, "scan_id": "other"}, stage_id="s")


def _knowledge(available=True, status="ok"):
    return ToolKnowledge({"tools": {"httpx": {"available": available, "status": status,
                                              "features": ["json_output"], "flags": []}}})


def test_ai_view_is_read_only_and_proposals_are_validated():
    knowledge, registry = _knowledge(), ScannerToolRegistry()
    assert "json_output" in A.knowledge_brief(knowledge, ["httpx"])
    assert A.proposal_problem(knowledge, registry, "httpx", {}) is None
    assert "unsupported" in A.proposal_problem(knowledge, registry, "httpx", {"cmd": "id"})
    assert A.proposal_problem(knowledge, registry, "bash", {})
    assert A.proposal_problem(_knowledge(False), registry, "httpx", {})
    assert not any(n.startswith(("save", "write", "set")) for n in dir(ToolKnowledge))


def test_planner_inherent_max_and_optional_flag():
    knowledge = ToolKnowledge({"tools": {
        "assetfinder": {"available": True, "status": "partial", "flags": []},
        "subfinder": {"available": True, "status": "ok", "flags": []}}})
    profiles = {"stages": {"s": {
        "assetfinder": [{"strategy": "d", "inherent_max": True}],
        "subfinder": [{"strategy": "d", "options": {"all_sources": True},
                       "flags": [{"flag": "-all", "required": False, "option": "all_sources"}]}]}}}
    planner = CommandPlanner__36_execution_ledger_commit(profiles, knowledge)
    assert planner.plan_tool("s", "assetfinder", phase="initial")[0].runnable
    sf = planner.plan_tool("s", "subfinder", phase="initial")[0]
    assert sf.runnable and sf.options == {} and "-all" in sf.why


# ==========================================================================
# Source section 2/2: test_step4_stage_lifecycle__step6_final_commit_lifecycle.py
# ==========================================================================
# ============================================================================
# merged from test_step4_stage_lifecycle.py
# ============================================================================
from types import SimpleNamespace as SimpleNamespace__36_execution_ledger_commit  # noqa: E402

from security_analyzer.runtime.convergence import run_stage_lifecycle  # noqa: E402
from security_analyzer.runtime.stage_tool_client import StageToolResult  # noqa: E402

from security_analyzer.core.workspace import WorkspaceManager as WorkspaceManager__36_execution_ledger_commit  # noqa: E402
from security_analyzer.runtime.result_merge import make_item  # noqa: E402


def _task() -> PlannedTask__36_execution_ledger_commit:
    return PlannedTask__36_execution_ledger_commit(
        stage="directory_discovery", tool="ffuf", strategy="targeted_path_followup",
        strategy_id="directory_discovery/ffuf/targeted_path_followup/followup",
        mode="controlled", status="planned", options={}, flags=(), missing_flags=(),
        why="validated", phase="followup", trigger_on=("new_directory",),
    )


def test_generic_stage_lifecycle_executes_followups_through_stage_tool_client(tmp_path, monkeypatch):
    workspace = WorkspaceManager__36_execution_ledger_commit(project_root=tmp_path)
    workspace.init_scan("https://authorized.example")
    scope = ScopeEngine(ScopePolicy(allowed_domains=["authorized.example"]))
    coverage = CoverageTracker(workspace)
    ctx = SimpleNamespace__36_execution_ledger_commit(
        workspace=workspace, scope_engine=scope, coverage=coverage,
        config={"scope": {"check_dns": False}, "convergence": {"max_rounds": 4}},
    )

    class Planner:
        def plan_tool(self, stage, tool, **kwargs):
            assert stage == "directory_discovery"
            assert tool == "ffuf"
            return [_task()]

    class Client:
        def __init__(self):
            self.calls = []

        def run_task(self, task, target, *, round_no, extra_options=None):
            self.calls.append((target, round_no))
            return StageToolResult(
                True, "https://authorized.example/child/", category="ok",
                invocation_id=f"inv-{len(self.calls)}", executed_tool="ffuf",
            )

    client = Client()
    monkeypatch.setattr(CommandPlanner__36_execution_ledger_commit, "from_context", classmethod(lambda cls, context: Planner()))
    monkeypatch.setattr(StageToolClient, "from_context", classmethod(lambda cls, context, stage: client))
    InvestigationLedger__36_execution_ledger_commit.reset_registry()

    baseline = make_item("directory", {"url": "https://authorized.example/"})
    result, store = run_stage_lifecycle(
        ctx, stage="directory_discovery", kind="directory",
        baseline=[("initial_probe", baseline)], followup_tools=("ffuf",),
    )

    assert result.converged
    assert result.total_items == 2
    assert len(client.calls) == 2  # root path, then newly discovered child path
    assert {row[0] for row in client.calls} == {
        "https://authorized.example/", "https://authorized.example/child/"
    }
    assert store.snapshot_identities() == [
        "https://authorized.example/", "https://authorized.example/child/"
    ]
    records = InvestigationLedger__36_execution_ledger_commit.for_workspace(workspace).records()
    assert len(records) == 2
    assert all(record["status"] == "succeeded" for record in records)


def test_generic_stage_lifecycle_never_executes_out_of_scope_baseline(tmp_path, monkeypatch):
    workspace = WorkspaceManager__36_execution_ledger_commit(project_root=tmp_path)
    workspace.init_scan("https://authorized.example")
    scope = ScopeEngine(ScopePolicy(allowed_domains=["authorized.example"]))
    ctx = SimpleNamespace__36_execution_ledger_commit(
        workspace=workspace, scope_engine=scope,
        config={"scope": {"check_dns": False}},
    )

    class Planner:
        def plan_tool(self, stage, tool, **kwargs):
            return [_task()]

    class Client:
        calls = 0

        def run_task(self, *args, **kwargs):
            self.calls += 1
            raise AssertionError("out-of-scope target must not execute")

    client = Client()
    monkeypatch.setattr(CommandPlanner__36_execution_ledger_commit, "from_context", classmethod(lambda cls, context: Planner()))
    monkeypatch.setattr(StageToolClient, "from_context", classmethod(lambda cls, context, stage: client))
    InvestigationLedger__36_execution_ledger_commit.reset_registry()

    baseline = make_item("directory", {"url": "https://outside.example/secret/"})
    result, _store = run_stage_lifecycle(
        ctx, stage="directory_discovery", kind="directory",
        baseline=[("initial_probe", baseline)], followup_tools=("ffuf",),
    )

    assert result.converged
    assert client.calls == 0
    assert result.rounds == []
    records = InvestigationLedger__36_execution_ledger_commit.for_workspace(workspace).records()
    assert len(records) == 1
    assert records[0]["status"] == "skipped-out-of-scope"


# ============================================================================
# merged from test_step6_final_commit_lifecycle.py
# ============================================================================
from pathlib import Path  # noqa: E402

from security_analyzer.runtime.final_commit import (  # noqa: E402
    commit_stage_artifacts,
    verify_stage_commit,
)


def _workspace(tmp_path: Path) -> WorkspaceManager__36_execution_ledger_commit:
    ws = WorkspaceManager__36_execution_ledger_commit(project_root=tmp_path)
    ws.init_scan("https://authorized.example/", scan_id="step6")
    return ws


def _spec(path: str, keys=("schema_version", "scan_id", "stage_id", "findings")):
    return ArtifactSpec(path, keys)


def test_stage_commit_preserves_existing_provenance_and_commits_all_artifacts(tmp_path):
    ws = _workspace(tmp_path)
    ws.write_json_atomic("analysis/one.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage",
        "findings": [{"id": "f1"}], "provenance": {"tool_runs": ["r1"]},
    })
    ws.write_json_atomic("analysis/two.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage",
        "findings": [],
    })
    specs = [_spec("analysis/one.json"), _spec("analysis/two.json")]
    receipt = commit_stage_artifacts(
        ws, specs, stage_id="unit_stage", execution_status="SUCCESS",
        input_fingerprint="input-1", scope_fingerprint="scope-1",
    )
    assert receipt["status"] == "COMMITTED"
    assert set(receipt["artifact_hashes"]) == {"analysis/one.json", "analysis/two.json"}
    assert ws.read_json("analysis/one.json")["provenance"]["tool_runs"] == ["r1"]
    assert ws.read_json("analysis/one.json")["provenance"]["riftavyr_commit"]["stage_id"] == "unit_stage"
    assert verify_stage_commit(ws, "unit_stage", expected_input_fingerprint="input-1") is not None
    assert verify_stage_commit(ws, "unit_stage", expected_input_fingerprint="wrong") is None


def test_commit_rejects_failed_partial_schema_and_wrong_scan_before_receipt(tmp_path):
    ws = _workspace(tmp_path)
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage", "findings": [],
    })
    spec = _spec("analysis/out.json")
    with pytest__36_execution_ledger_commit.raises(FinalCommitError__36_execution_ledger_commit):
        commit_stage_artifacts(ws, [spec], stage_id="unit_stage", execution_status="FAILED")
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage",
    })
    with pytest__36_execution_ledger_commit.raises(FinalCommitError__36_execution_ledger_commit, match="missing required keys"):
        commit_stage_artifacts(ws, [spec], stage_id="unit_stage", execution_status="SUCCESS")
    assert not ws.resolve_path("meta/commits/unit_stage.json").exists()


def test_registered_temp_paths_are_cleaned_only_after_verified_commit(tmp_path):
    ws = _workspace(tmp_path)
    temp = ws.resolve_path("tmp/unit_stage/scratch.json")
    temp.parent.mkdir(parents=True)
    temp.write_text("disposable", encoding="utf-8")
    ws.register_disposable_path("unit_stage", "tmp/unit_stage/scratch.json")
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage", "findings": [],
    })
    receipt = commit_stage_artifacts(
        ws, [_spec("analysis/out.json")], stage_id="unit_stage",
        execution_status="SUCCESS",
    )
    assert receipt["cleanup_status"] == "cleaned"
    assert not temp.exists()
    assert ws.disposable_paths("unit_stage") == []
    assert verify_stage_commit(ws, "unit_stage") is not None


def test_symlink_cleanup_is_rejected_and_canonical_commit_remains_valid(tmp_path):
    ws = _workspace(tmp_path)
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage", "findings": [],
    })
    protected = ws.resolve_path("agent_runtime/investigation_ledger.json")
    protected.parent.mkdir(parents=True, exist_ok=True)
    protected.write_text('{"records":[]}', encoding="utf-8")
    link = ws.resolve_path("tmp/link.json")
    link.parent.mkdir(parents=True, exist_ok=True)
    link.write_text("placeholder", encoding="utf-8")
    ws.register_disposable_path("unit_stage", "tmp/link.json")
    link.unlink()
    link.symlink_to(protected)
    with pytest__36_execution_ledger_commit.raises(FinalCommitError__36_execution_ledger_commit):
        commit_stage_artifacts(
            ws, [_spec("analysis/out.json")], stage_id="unit_stage",
            execution_status="SUCCESS", temp_paths=["tmp/link.json"],
        )
    assert protected.read_text(encoding="utf-8") == '{"records":[]}'
    assert not ws.resolve_path("meta/commits/unit_stage.json").exists()


def test_cleanup_failure_does_not_revoke_verified_canonical_artifact(tmp_path):
    ws = _workspace(tmp_path)
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage", "findings": [],
    })
    nested = ws.resolve_path("tmp/unit_stage")
    nested.mkdir(parents=True)
    (nested / "safe.txt").write_text("x", encoding="utf-8")
    ws.register_disposable_path("unit_stage", "tmp/unit_stage")
    (nested / "link").symlink_to(nested / "safe.txt")
    receipt = commit_stage_artifacts(
        ws, [_spec("analysis/out.json")], stage_id="unit_stage",
        execution_status="PARTIAL", temp_paths=["tmp/unit_stage"],
    )
    assert receipt["status"] == "COMMITTED"
    assert receipt["execution_status"] == "PARTIAL"
    assert receipt["cleanup_status"] == "failed"
    assert verify_stage_commit(ws, "unit_stage") is not None
    assert (nested / "safe.txt").exists()


def test_legacy_single_artifact_commit_returns_sha256(tmp_path):
    ws = _workspace(tmp_path)
    payload = {"schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage"}
    receipt = commit_final(ws, "analysis/final.json", payload, stage_id="unit_stage")
    assert len(receipt["sha256"]) == 64
    assert receipt["status"] == "COMMITTED"
    assert verify_stage_commit(ws, "unit_stage") is not None


def test_commit_rejects_artifact_with_wrong_scan_id(tmp_path):
    ws = _workspace(tmp_path)
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "other", "stage_id": "unit_stage", "findings": [],
    })
    with pytest__36_execution_ledger_commit.raises(FinalCommitError__36_execution_ledger_commit):
        commit_stage_artifacts(
            ws, [_spec("analysis/out.json")], stage_id="unit_stage",
            execution_status="SUCCESS",
        )


def test_orchestrator_commits_every_declared_stage_artifact(tmp_path):
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import PipelineOrchestrator
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.core.stage_registry import StageResult

    ws = _workspace(tmp_path)
    definition = StageDefinition(
        "unit_stage", "Unit stage", "analysis",
        artifacts=(
            _spec("analysis/one.json"),
            _spec("analysis/two.json"),
        ),
    )
    orchestrator = PipelineOrchestrator(
        target="https://authorized.example/",
        workspace=ws,
        scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["authorized.example"])),
        coverage=CoverageTracker(ws),
        config={},
        definitions=(definition,),
    )

    def runner(ctx, stage_def):
        for path in ("analysis/one.json", "analysis/two.json"):
            ctx.workspace.write_json_atomic(path, {
                "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "findings": [],
            })
        return StageResult(stage_id=stage_def.stage_id, status=StageStatus.SUCCESS, summary="ok")

    orchestrator.register_runner("unit_stage", runner)
    status = orchestrator.run()
    assert status == StageStatus.SUCCESS
    state = ws.read_json("scan_state.json")
    assert state["stages"]["unit_stage"]["status"] == "SUCCESS"
    assert set(state["stages"]["unit_stage"]["artifact_hashes"]) == {
        "analysis/one.json", "analysis/two.json",
    }
    assert verify_stage_commit(ws, "unit_stage") is not None


def test_interrupted_running_stage_recovers_only_matching_committed_attempt(tmp_path):
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import PipelineOrchestrator
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy

    ws = _workspace(tmp_path)
    definition = StageDefinition("unit_stage", "Unit stage", "analysis",
                                 artifacts=(_spec("analysis/out.json"),))
    orchestrator = PipelineOrchestrator(
        target="https://authorized.example/",
        workspace=ws,
        scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["authorized.example"])),
        coverage=CoverageTracker(ws),
        config={},
        definitions=(definition,),
    )
    fingerprint = orchestrator.compute_stage_fingerprint(definition)
    attempt_id = "2026-12-01T10:00:00+00:00"
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": ws.scan_id,
        "stage_id": "unit_stage", "findings": [],
    })
    commit_stage_artifacts(
        ws, definition.artifacts, stage_id="unit_stage",
        execution_status="SUCCESS", input_fingerprint=fingerprint,
        attempt_id=attempt_id,
    )
    orchestrator.state["stages"]["unit_stage"].update({
        "status": "RUNNING", "fingerprint": fingerprint,
        "started_at": attempt_id, "upstream_fingerprints": {},
    })
    orchestrator._recover_interrupted_stage_commits()
    assert orchestrator.state["stages"]["unit_stage"]["status"] == "SUCCESS"
    assert orchestrator.state["stages"]["unit_stage"]["metrics"]["canonical_commit"]["recovered_after_interruption"] is True

    orchestrator.state["stages"]["unit_stage"].update({
        "status": "RUNNING", "started_at": "different-attempt",
    })
    orchestrator._recover_interrupted_stage_commits()
    assert orchestrator.state["stages"]["unit_stage"]["status"] == "FAILED"
    assert orchestrator.state["stages"]["unit_stage"]["error"] == "interrupted_before_commit"


def test_commit_receipt_is_bound_to_attempt_identity(tmp_path):
    ws = _workspace(tmp_path)
    spec = _spec("analysis/out.json")
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6",
        "stage_id": "unit_stage", "findings": [],
    })
    commit_stage_artifacts(
        ws, [spec], stage_id="unit_stage", execution_status="SUCCESS",
        input_fingerprint="same-input", attempt_id="attempt-1",
    )
    assert verify_stage_commit(
        ws, "unit_stage", expected_input_fingerprint="same-input",
        expected_attempt_id="attempt-1",
    ) is not None
    assert verify_stage_commit(
        ws, "unit_stage", expected_input_fingerprint="same-input",
        expected_attempt_id="attempt-2",
    ) is None


def test_stage_cannot_clean_another_stages_registered_temp_path(tmp_path):
    ws = _workspace(tmp_path)
    temp = ws.resolve_path("tmp/stage_b/scratch.txt")
    temp.parent.mkdir(parents=True)
    temp.write_text("keep", encoding="utf-8")
    ws.register_disposable_path("stage_b", "tmp/stage_b/scratch.txt")
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "stage_a", "findings": [],
    })
    receipt = commit_stage_artifacts(
        ws, [_spec("analysis/out.json")], stage_id="stage_a",
        execution_status="SUCCESS",
    )
    assert receipt["status"] == "COMMITTED"
    assert temp.read_text(encoding="utf-8") == "keep"
    assert ws.disposable_paths("stage_b") == ["tmp/stage_b/scratch.txt"]


def test_atomic_artifact_write_failure_keeps_temp_files_and_creates_no_commit(tmp_path, monkeypatch):
    ws = _workspace(tmp_path)
    temp = ws.resolve_path("tmp/unit_stage/scratch.txt")
    temp.parent.mkdir(parents=True)
    temp.write_text("retain-until-commit", encoding="utf-8")
    ws.register_disposable_path("unit_stage", "tmp/unit_stage/scratch.txt")
    ws.write_json_atomic("analysis/out.json", {
        "schema_version": "1.0", "scan_id": "step6", "stage_id": "unit_stage", "findings": [],
    })
    original = ws.write_json_atomic

    def fail_artifact(relative, payload):
        if str(relative) == "analysis/out.json":
            raise OSError("synthetic atomic write failure")
        return original(relative, payload)

    monkeypatch.setattr(ws, "write_json_atomic", fail_artifact)
    with pytest__36_execution_ledger_commit.raises(OSError, match="synthetic atomic write failure"):
        commit_stage_artifacts(
            ws, [_spec("analysis/out.json")], stage_id="unit_stage",
            execution_status="SUCCESS",
        )
    assert temp.read_text(encoding="utf-8") == "retain-until-commit"
    assert not ws.resolve_path("meta/commits/unit_stage.json").exists()


# ============================================================================
# Merged from legacy tests/test_step1_completion_driven.py
# ============================================================================
def test_default_settings_loads_authoritative_yaml_not_python_defaults() -> None:
    settings = load_settings(None)
    assert settings["assessment"]["mode"] == "inactive"
    assert Path__step1_completion_driven(settings["_settings_source_path"]).name == "settings.yaml"
    assert settings["limits"]["max_urls_per_stage"] == 5000
    assert settings["scanner_tools"]["max_timeout_sec"] == 86400
    assert settings["scanner_tools"]["max_subfinder_time_sec"] == 86400
    assert settings["scanner_tools"]["max_amass_time_min"] == 1440


def test_domain_enumeration_convergence_supports_completion_driven_null_limits() -> None:
    limits = Limits__step1_completion_driven.from_config({
        "max_rounds": None,
        "max_tasks": None,
        "max_tasks_per_item": None,
        "max_seconds": None,
        "max_items": None,
        "max_parallel": 3,
    })
    assert limits.max_rounds is None
    assert limits.max_tasks is None
    assert limits.max_tasks_per_item is None
    assert limits.max_seconds is None
    assert limits.max_items is None
    assert limits.max_parallel == 3


def test_convergence_rejects_invalid_nonpositive_limits() -> None:
    with pytest__step1_completion_driven.raises(ValueError, match="max_tasks"):
        Limits__step1_completion_driven.from_config({"max_tasks": 0})
    with pytest__step1_completion_driven.raises(ValueError, match="max_seconds"):
        Limits__step1_completion_driven.from_config({"max_seconds": 0})


def test_selected_settings_file_is_recorded_for_preflight_hashing(tmp_path: Path__step1_completion_driven) -> None:
    selected = tmp_path / "custom-settings.yaml"
    selected.write_text("assessment:\n  mode: inactive\noutput_root: scans\n", encoding="utf-8")
    settings = load_settings(selected, project_root=tmp_path)
    assert Path__step1_completion_driven(settings["_settings_source_path"]) == selected.resolve()


def test_step1_settings_contains_stage_scoped_convergence_override() -> None:
    import yaml

    settings_path = Path__step1_completion_driven(__file__).resolve().parents[1] / "config" / "settings.yaml"
    settings = yaml.safe_load(settings_path.read_text(encoding="utf-8"))
    limits = settings["convergence"]["domain_enumeration"]
    assert all(limits[key] is None for key in (
        "max_rounds", "max_tasks", "max_tasks_per_item", "max_seconds", "max_items",
    ))
    # Other stages retain the existing shared convergence policy.
    assert settings["convergence"]["max_rounds"] == 3
    assert settings["convergence"]["max_tasks"] == 3000
    assert "network_service_mapping" not in settings["convergence"]
    followup = settings["command_profiles"]["stages"]["domain_enumeration"]["subfinder"][0]
    assert followup["options"]["max_time_sec"] == 86400


def test_settings_resolution_uses_explicit_project_root(tmp_path: Path__step1_completion_driven) -> None:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "settings.yaml").write_text(
        "assessment:\n  mode: inactive\noutput_root: scans\n",
        encoding="utf-8",
    )
    settings = load_settings(None, project_root=tmp_path)
    assert settings["output_root"] == "scans"
    assert settings["assessment"]["mode"] == "inactive"


def test_stage_tool_client_exposes_truncated_output_as_partial(monkeypatch) -> None:
    from security_analyzer.runtime.stage_tool_client import StageToolClient

    from security_analyzer.runtime import stage_tool_client as module

    class Gateway:
        workspace = None

        def execute(self, **_kwargs):
            return {
                "status": "partial",
                "stdout": "api.example.com",
                "stderr": "",
                "stdout_truncated": True,
                "artifact_paths": [],
                "exit_code": 0,
            }

    monkeypatch.setattr(module, "run_coro_sync", lambda _coro: {
        "status": "partial", "stdout": "api.example.com", "stderr": "",
        "stdout_truncated": True, "artifact_paths": [], "exit_code": 0,
    })
    result = StageToolClient(Gateway(), stage_id="domain_enumeration").run(
        "subfinder", "https://example.com/", {},
    )
    assert result.ok is False
    assert result.category == "partial"
    assert result.output_truncated is True
    assert "full output was not retained" in result.reason


def test_default_relative_settings_path_prefers_explicit_project_root(tmp_path: Path__step1_completion_driven) -> None:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    expected = config_dir / "settings.yaml"
    expected.write_text("output_root: selected-project\n", encoding="utf-8")
    assert resolve_settings_path(Path__step1_completion_driven("config/settings.yaml"), project_root=tmp_path) == expected


def test_preflight_hashes_the_exact_selected_settings_file(tmp_path: Path__step1_completion_driven) -> None:
    import hashlib

    from security_analyzer.core.preflight import _collect_config_hashes

    project = tmp_path / "project"
    project.mkdir()
    (project / "config").mkdir()
    (project / "config" / "settings.yaml").write_text("output_root: project\n", encoding="utf-8")
    selected = tmp_path / "external-settings.yaml"
    selected.write_text("output_root: selected\n", encoding="utf-8")

    hashes, sources = _collect_config_hashes(project, settings_path=selected)
    assert hashes["settings_yaml"] == hashlib.sha256(selected.read_bytes()).hexdigest()
    assert sources["settings_yaml"] == "selected"


# ============================================================================
# Merged from legacy tests/test_step2_completion_driven.py
# ============================================================================
class _Response:
    def __init__(self, *, status_code=200, payload=None, body=b"", content_type="application/json", headers=None):
        self.status_code = status_code
        self._payload = payload
        self.content = body
        self.text = body.decode("utf-8", errors="replace")
        self.headers = {"Content-Type": content_type, **(headers or {})}

    def json(self):
        if self._payload is not None:
            return self._payload
        return json__step2_completion_driven.loads(self.text)


class _Scope:
    def evaluate_url(self, url, check_dns=False):
        return SimpleNamespace(allowed=True, normalized_url=url, reason="in test scope")


class _ApiClient:
    def __init__(self, response):
        self.response = response
        self.scope_engine = _Scope()
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        return self.response

    def request(self, method, url, **kwargs):
        self.calls.append((method, url))
        if "__schema" in (kwargs.get("json_body") or {}).get("query", ""):
            return self.response
        return _Response(payload={"data": {"__typename": "Query"}})


def test_step2_stages_bypass_legacy_cumulative_work_quotas():
    assert {"redirect_analysis", "api_js_intelligence"} <= COMPLETION_DRIVEN_STAGE_IDS


def test_arjun_candidates_include_every_eligible_inventory_endpoint():
    endpoints = [
        SimpleNamespace(
            path=f"/api/v1/resources/{index}",
            canonical_url=f"https://example.com/api/v1/resources/{index}",
            url=f"https://example.com/api/v1/resources/{index}",
            method="GET",
            tags=["api_candidate"],
        )
        for index in range(275)
    ]

    class Inventory:
        @staticmethod
        def get_endpoints(include_excluded=False):
            return endpoints

    candidates = _arjun_candidates([], Inventory(), _Scope(), check_dns=False)
    assert len(candidates) == len(endpoints)
    assert set(candidates) == {endpoint.url for endpoint in endpoints}


def test_openapi_analyzer_parses_more_than_legacy_operation_ceiling():
    paths = {
        f"/api/v1/resources/{index}": {"get": {"operationId": f"getResource{index}"}}
        for index in range(3_205)
    }
    raw = json__step2_completion_driven.dumps({"openapi": "3.0.3", "info": {"title": "Large API"}, "paths": paths}).encode()
    client = _ApiClient(_Response(body=raw))
    analyzer = OpenApiAnalyzer(client, check_dns=False)

    specs, operations, _findings = analyzer.discover_and_parse(
        [], ["https://example.com/openapi.json"]
    )

    assert len(specs) == 1
    assert len(operations) == 3_205
    assert analyzer.target_outcomes[0]["status"] == "analyzed"


def test_graphql_analyzer_processes_more_than_100_candidates_and_fields():
    fields = [
        {"name": f"resource{index}", "args": [], "type": {"kind": "SCALAR", "name": "String"}}
        for index in range(125)
    ]
    schema = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "types": [{"name": "Query", "kind": "OBJECT", "fields": fields}],
            }
        }
    }
    class GraphQlClient(_ApiClient):
        def request(self, method, url, **kwargs):
            self.calls.append((method, url))
            if "__schema" in (kwargs.get("json_body") or {}).get("query", ""):
                return _Response(payload=schema)
            return _Response(payload={"data": {"__typename": "Query"}})

    client = GraphQlClient(_Response(payload=schema))
    candidates = [f"https://example.com/graphql/{index}" for index in range(105)]
    analyzer = GraphQlAnalyzer(client, check_dns=False)
    endpoints, operations, _findings = analyzer.analyze([], candidates)

    assert len(endpoints) == 105
    assert len(operations) == 105 * 125
    assert len(endpoints[0]["query_fields"]) == 125
    assert len(analyzer.target_outcomes) == 105


def test_javascript_analyzer_processes_all_bundles_routes_and_service_workers():
    routes = "\n".join(f'const route{index} = "/api/v1/items/{index}";' for index in range(525))
    workers = "\n".join(
        f"navigator.serviceWorker.register('/workers/worker-{index}.js');"
        for index in range(12)
    )
    bundle_body = (routes + "\n" + workers).encode()

    class JsClient:
        scope_engine = _Scope()

        def get(self, url, **kwargs):
            if url.endswith(".map"):
                return _Response(status_code=404, body=b"not found", content_type="text/plain")
            if "/workers/" in url:
                return _Response(body=b"fetch('/api/v1/worker-data');", content_type="application/javascript")
            return _Response(body=bundle_body, content_type="application/javascript")

    urls = [f"https://example.com/assets/app-{index}.js" for index in range(35)]
    analyzer = JsBundleAnalyzer(JsClient(), check_dns=False)
    records, extracted_routes, _findings = analyzer.analyze_bundles(urls)

    assert len(records) == 35
    assert len(extracted_routes) >= 525
    assert len(records[0]["service_worker_registrations"]) == 12
    assert not any(
        outcome["status"] in {"request_failed", "pending_resume", "oversize_response"}
        for outcome in analyzer.target_outcomes
    )
def test_javascript_route_extractor_has_no_500_route_ceiling():
    source = "\n".join(
        f'fetch("/api/v1/route-{index}");' for index in range(725)
    )
    extracted = extract_routes(source)
    assert len(extracted) == 725


def test_javascript_route_extractor_preserves_distinct_query_variants():
    source = 'fetch("/api/v1/items?limit=10"); fetch("/api/v1/items?limit=20");'
    extracted = extract_routes(source)
    assert "/api/v1/items?limit=10" in extracted
    assert "/api/v1/items?limit=20" in extracted


def test_redirect_analysis_follows_more_than_20_hops_and_resumes_completed_chain(tmp_path, monkeypatch):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com/")
    scope = ScopeEngine(ScopePolicy(allowed_domains=["example.com"], allowed_ports=[443]))
    coverage = CoverageTracker(workspace)
    start_url = "https://example.com/r0"
    calls = []

    class RedirectClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get(self, url, **_kwargs):
            calls.append(url)
            index = int(urlsplit(url).path.removeprefix("/r"))
            if index < 25:
                return _Response(
                    status_code=302,
                    body=b"",
                    headers={"Location": f"/r{index + 1}"},
                )
            return _Response(status_code=200, body=b"ok", content_type="text/plain")

    class Convergence:
        state = "converged"

        @staticmethod
        def to_dict():
            return {"state": "converged"}

    class Cumulative:
        @staticmethod
        def snapshot():
            return {"items": []}

    monkeypatch.setattr(redirect_analysis, "ScopedHttpClient", RedirectClient)
    ctx = SimpleNamespace(
        target="https://example.com/",
        workspace=workspace,
        scope_engine=scope,
        coverage=coverage,
        config={"scope": {"check_dns": False}, "timeouts": {"http_connect_sec": 2, "http_read_sec": 2}},
        upstream_artifacts={
            "http_probing": {
                "discovery/http_probes.json": {
                    "probes": [{"url": start_url, "reachable": True, "status_code": 302}]
                }
            }
        },
        resource_governor=None,
    )
    ctx.run_stage_convergence = lambda **_kwargs: (Convergence(), Cumulative())

    result = redirect_analysis.run_redirect_analysis(ctx, definition_by_id("redirect_analysis"))
    payload = workspace.read_json("discovery/redirects.json")
    assert result.status == StageStatus__step2_completion_driven.SUCCESS
    assert len(payload["chains"][0]["hops"]) == 26
    assert len(calls) == 26
    assert result.metrics["targets_completed"] == 1
    checkpoint_file = workspace.resolve_path("discovery/redirect_chains.jsonl")
    checkpoint_rows = [json__step2_completion_driven.loads(line) for line in checkpoint_file.read_text(encoding="utf-8").splitlines()]
    assert checkpoint_rows[-1]["state"] == "completed"
    assert len(checkpoint_rows[-1]["hops"]) == 26

    rerun = redirect_analysis.run_redirect_analysis(ctx, definition_by_id("redirect_analysis"))
    assert rerun.status == StageStatus__step2_completion_driven.SUCCESS
    assert len(calls) == 26, "completed redirect-chain tasks must be reused from the durable checkpoint"


def test_redirect_ffuf_calibration_processes_all_origins(monkeypatch, tmp_path):
    origins = [f"https://host-{index}.example.com" for index in range(135)]
    calls = []

    class Governor:
        requests_per_host_per_sec = 7

        @staticmethod
        def run_process(argv, timeout_sec):
            calls.append((argv[argv.index("-u") + 1], timeout_sec))
            output_path = Path__step1_completion_driven(argv[argv.index("-o") + 1])
            output_path.write_text(json__step2_completion_driven.dumps({"results": [{}, {}]}), encoding="utf-8")
            return SimpleNamespace(timed_out=False)

    monkeypatch.setattr(redirect_analysis, "scanner_binary", lambda _name: "/usr/bin/ffuf")
    catchall, error = redirect_analysis._detect_catchall_origins_ffuf(
        origins,
        proxy_url="http://127.0.0.1:8080",
        scope_engine=_Scope(),
        check_dns=False,
        timeout_sec=30,
        governor=Governor(),
        per_origin_timeout_sec=20,
    )

    assert error == ""
    assert len(calls) == 135
    assert len(catchall) == 135
    assert all(timeout == 20 for _url, timeout in calls)

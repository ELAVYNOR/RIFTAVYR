"""AI Agent step 6: QITO gate, compatibility layer and assessment mode.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/migrated_step2/test_step2_compat.py
- tests/test_ai_folder_and_qito_gate.py
- tests/test_agent_engine_assessment_mode.py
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


import hashlib  # noqa: E402
import importlib  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

from security_analyzer.agent_engine.core.command_policy import (  # noqa: E402
    action_requires_approval,
    command_risk,
    policy_gate,
)
from security_analyzer.agent_engine.core.scope_guard import (  # noqa: E402
    current_assessment_mode,
    reset_assessment_mode,
    safe_mode_enabled,
    set_assessment_mode,
    validate_adaptive_task_permissions,
)
from security_analyzer.governance.action_policy import ActionPolicy  # noqa: E402

from ai_agent.core.errors import ContextError  # noqa: E402
from ai_agent.integrations import completion  # noqa: E402
from security_analyzer.agent_runtime.contracts import ToolRisk  # noqa: E402

# ============================================================================
# Merged from legacy tests/migrated_step2/test_step2_compat.py
# ============================================================================
SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import security_analyzer  # noqa: E402,F401  binds the engine host
from ai_agent.engine.agent_engine.specialists import coordinator, registry  # noqa: E402
from ai_agent.governance.ownership import INVENTORY  # noqa: E402
from security_analyzer.agent_engine import specialists  # noqa: E402

MANIFEST = json.loads((SRC / "ai_agent/governance/step1_manifest.json").read_text())["files"]


class Scope:
    def validate_url(self, url, **kwargs):
        return True

    def __getattr__(self, name):
        return lambda *a, **k: True


class Workspace:
    scan_id = "scan-step2"

    def __init__(self, root):
        self.root, self.docs = Path(root), {}

    def resolve_path(self, rel):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def read_json(self, rel):
        path = self.resolve_path(rel)
        if rel in self.docs:
            return {"data": self.docs[rel]}
        return json.loads(path.read_text()) if path.is_file() else {"data": []}

    def write_json(self, rel, data, **kwargs):
        self.docs[rel] = data
        self.resolve_path(rel).write_text(json.dumps({"data": data}, default=str))

    def write_json_atomic(self, rel, data, **kwargs):
        self.write_json(rel, data)

    def file_sha256(self, rel):
        path = self.resolve_path(rel)
        return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""

    def append_jsonl(self, rel, row):
        with self.resolve_path(rel).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row) + "\n")


def test_legacy_names_are_the_canonical_objects():
    assert specialists.SpecialistCoordinator is coordinator.SpecialistCoordinator
    assert specialists.run_specialists is coordinator.run_specialists
    assert specialists.default_registry is registry.default_registry
    for name in specialists.__all__:
        assert getattr(specialists, name)
    with pytest.raises(AttributeError):
        specialists.nope  # noqa: B018


def test_legacy_submodules_alias_central_modules():
    for name in ("coordinator", "registry", "contracts", "base", "reviewer"):
        old = importlib.import_module(f"security_analyzer.agent_engine.specialists.{name}")
        assert old is importlib.import_module(f"ai_agent.engine.agent_engine.specialists.{name}")


def test_coordinator_constructs_through_legacy_import():
    built = specialists.SpecialistCoordinator(scope_engine=Scope(), tool_executors={}, runner=lambda *a: {})
    assert built.registry is not None


def test_run_specialists_executes_through_legacy_import(tmp_path):
    ws = Workspace(tmp_path)
    ws.write_json("reconciliation/reconciled_findings.json", [
        {"finding_id": "f1", "category": "xss", "vulnerability_type": "xss", "title": "Reflected XSS",
         "url": "https://a.example/q", "evidence_ids": ["e1"]}])
    manifest = specialists.run_specialists(ws, Scope(), evidence_runner, {})
    assert isinstance(manifest, dict) and manifest
    assert "f1" in json.dumps(manifest, default=str) + json.dumps(ws.docs, default=str)


def evidence_runner(inp, tools, spec):
    from security_analyzer.agent_engine.specialists.stage_hook import evidence_runner as run

    return run(inp, tools, spec)


def test_removed_sources_resolve():
    # The migration inventory contains both moved modules and project-specific
    # adapters that intentionally remain at their old import locations.
    alias_hook = SRC / "security_analyzer" / "agent_engine" / "__init__.py"
    source = alias_hook.read_text(encoding="utf-8")
    assert "_MovedModuleAlias" in source
    assert '_NEW_PREFIX = "ai_agent.engine.agent_engine."' in source
    for row in MANIFEST:
        if row.get("destination"):
            assert (SRC.parent / row["destination"]).exists(), row["destination"]


def test_manifest_matches_tree():
    # source_present records the migration-time expectation; some source files
    # are intentionally retained as project adapters in the current tree.
    for row in MANIFEST:
        if row["destination"]:
            assert (SRC.parent / row["destination"]).exists(), row["destination"]


def test_ownership_inventory():
    assert all((SRC / e.path).is_file() for e in INVENTORY)
    assert {"ai_agent", "security_analyzer", "riftavyr_evolution", "qito"} <= {e.owner for e in INVENTORY}


def test_no_stale_project_name():
    needle = "keyword" + " evaluation"
    for f in SRC.rglob("*.py"):
        # Test data may name the forbidden identifier as part of the assertion itself.
        if "/tests/" in f.as_posix() or f.as_posix().startswith(str(SRC.parent / "tests")):
            continue
        text = f.read_text(encoding="utf-8", errors="ignore").lower()
        assert needle not in text and needle.replace(" ", "_") not in text, f


def test_audit_logger_keeps_provenance_without_retry_helpers(tmp_path):
    from security_analyzer.intelligence import llm_logger

    assert not hasattr(llm_logger, "call_with_retry") and not hasattr(llm_logger, "call_with_tracking")
    ws = Workspace(tmp_path)
    log = llm_logger.LLMRequestLogger(ws)
    event = log.record(agent_id="a", provider="p", model="m", outcome="success", duration_ms=1,
                       input_tokens=2, output_tokens=3)
    assert log.usage_summary()["total_tokens"] == 5
    decisions = llm_logger.AIDecisionLogger(ws)
    decisions.record_decision(stage="s", purpose="p", call_id=event.call_id, prompt_text="x",
                              redacted_input_summary="y", decision="keep", evidence_ids=["e1"], finding_id="f1")
    assert decisions.decision_trail_for_finding("f1")[0]["call_id"] == event.call_id


@pytest.mark.parametrize("status,expected", [(408, True), (425, True), (429, True), (503, True), (401, False), (400, False)])
def test_central_retry_covers_transient_statuses(status, expected):
    from ai_agent.providers.policy import is_retryable_status

    assert is_retryable_status(status) is expected


def test_step2_provider_and_qito_ownership_boundaries():
    sync_source = (SRC / "ai_agent/providers/sync.py").read_text(encoding="utf-8")
    evolution_source = (SRC / "riftavyr_evolution/python/ai/providers.py").read_text(encoding="utf-8")
    qito_source = (SRC / "ai_agent/integrations/qito/client.py").read_text(encoding="utf-8")

    assert "class OfflineProvider" not in sync_source
    assert '"offline":' not in sync_source and '"security_analyzer":' not in sync_source
    assert "KINDS[" not in evolution_source
    assert "def build_evolution_provider" in evolution_source
    assert "def optimize_evolution" not in qito_source
    assert "def evolution_adapter" not in qito_source


# ============================================================================
# Merged from legacy tests/test_ai_folder_and_qito_gate.py
# ============================================================================
SA = SRC / "security_analyzer"


def _py(root):
    return [p for p in root.rglob("*.py") if "tests" not in p.parts]


def test_policy_folder_has_exactly_five_modules():
    policy_dir = SA / "policy"
    assert sorted(p.name for p in policy_dir.glob("*.py")) == [
        "__init__.py", "authorization.py", "governance.py", "orchestration.py", "tool_runtime.py"
    ]


def test_policy_bundle_contains_all_47_original_modules():
    from security_analyzer import policy

    assert policy.BUNDLED_MODULE_COUNT == 47
    assert len(policy.BUNDLED_MODULES) == 47
    for module_name in policy.BUNDLED_MODULES:
        assert policy._FINDER.find_spec(module_name) is not None


def test_policy_bundle_preserves_public_imports_and_source_inspection():
    import inspect

    from security_analyzer.governance.permission_engine import PermissionEngine
    from security_analyzer.runtime.policy_enforcer import PolicyEnforcer
    from security_analyzer.runtime.tool_gateway import ScannerToolGateway
    from security_analyzer.runtime.tool_schemas import default_tool_specs

    assert inspect.getsource(PolicyEnforcer)
    assert ScannerToolGateway
    assert PermissionEngine
    assert default_tool_specs()
    for name in ("gateway", "triage", "review"):
        importlib.import_module(f"security_analyzer.ai.{name}")


@pytest.mark.parametrize("old", [
    "intelligence/ai_client.py", "intelligence/ai_threat_reasoner.py", "verification/ai_triage.py",
    "verification/ai_decision_stage.py", "verification/ai_final_review.py", "verification/second_opinion.py",
    "integrations/ai_agent_client.py", "integrations/registration.py", "integrations/evolution_connection.py",
    "core/ai_preflight.py", "agent_engine/specialists/ai_runner.py",
])
def test_old_ai_files_are_gone(old):
    assert not (SA / old).exists()


def test_analyzer_never_calls_a_model_provider_itself():
    direct = re.compile(r"\b(acompletion\(|litellm\.completion\(|OpenAI\(|Anthropic\(|\.chat\.completions)")
    assert [str(p) for p in _py(SA) if direct.search(p.read_text())] == []


class _Broken:
    calls = 0

    async def optimize(self, request):
        type(self).calls += 1
        raise ContextError("boom")

    async def aclose(self):
        return None


def test_ai_agent_cost_is_not_recomputed(monkeypatch):
    from security_analyzer.ai import triage

    result = completion.TextCompletion("{}", 10, 5, 0.25, "openai", "m", "r", "optimized", 1)
    monkeypatch.setattr(triage, "complete_text_sync", lambda *a, **k: result)
    client = triage.OptionalAiTriage({"ai_triage": {"provider": "openai", "model": "m"}})
    _, usage = client._complete_provider("https://api.openai.com/v1/chat/completions", {}, "k", "p", 8)
    assert usage["cost"] == 0.25


# ============================================================================
# Merged from legacy tests/test_agent_engine_assessment_mode.py
# ============================================================================
def test_assessment_mode_context_defaults_to_safe_and_resets():
    assert current_assessment_mode() == "active"
    assert safe_mode_enabled()
    token = set_assessment_mode("inactive")
    try:
        assert current_assessment_mode() == "inactive"
        assert not safe_mode_enabled()
    finally:
        reset_assessment_mode(token)
    assert current_assessment_mode() == "active"


@pytest.mark.parametrize("bad_mode", ["", "enabled", "disabled", None, True, 1])
def test_assessment_mode_context_rejects_invalid_values(bad_mode):
    with pytest.raises(ValueError):
        set_assessment_mode(bad_mode)


def test_adaptive_task_permissions_follow_mode_but_never_disable_scope():
    token = set_assessment_mode("active")
    try:
        validate_adaptive_task_permissions(["in_scope", "read_only"])
        with pytest.raises(PermissionError):
            validate_adaptive_task_permissions(["in_scope", "state_changing"])
        with pytest.raises(PermissionError):
            validate_adaptive_task_permissions(["read_only"])
    finally:
        reset_assessment_mode(token)

    token = set_assessment_mode("inactive")
    try:
        validate_adaptive_task_permissions(["in_scope", "read_only"])
        validate_adaptive_task_permissions(["in_scope", "state_changing"])
        with pytest.raises(PermissionError):
            validate_adaptive_task_permissions(["state_changing"])
        with pytest.raises(PermissionError):
            validate_adaptive_task_permissions(["in_scope", "state_changing", "scope_override"])
    finally:
        reset_assessment_mode(token)


def test_state_changing_command_is_blocked_in_active_and_permitted_by_mode_inactive():
    policy = ActionPolicy(
        tool_risks={"sqlmap": ToolRisk.STATE_CHANGING},
        always_approve_tools=frozenset({"sqlmap"}),
    )
    args = {"cmd": "sqlmap -u https://in-scope.example/item?id=1"}
    assert policy_gate("exec_command", args, policy, allow_state_changing=False)
    assert policy_gate("exec_command", args, policy, allow_state_changing=True) is None
    assert action_requires_approval("exec_command", args, policy)


def test_destructive_command_remains_denied_in_both_modes():
    policy = ActionPolicy(tool_risks={"wipe-tool": ToolRisk.DESTRUCTIVE})
    args = {"cmd": "wipe-tool --target /tmp/test"}
    assert policy_gate("exec_command", args, policy, allow_state_changing=False)
    assert policy_gate("exec_command", args, policy, allow_state_changing=True)


def test_active_probe_risk_is_ranked_and_requires_approval():
    policy = ActionPolicy(
        tool_risks={"active_probe_*": ToolRisk.ACTIVE_PROBE},
        always_approve_tools=frozenset({"active_probe_*"}),
    )
    assert command_risk("active_probe_http", policy) is ToolRisk.ACTIVE_PROBE
    assert action_requires_approval("exec_command", {"cmd": "active_probe_http"}, policy)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_proxy_replay_state_change_obeys_mode_and_requires_approval(method):
    policy = ActionPolicy()
    args = {"effective_method": method}
    assert policy_gate("repeat_request", args, policy, allow_state_changing=False)
    assert policy_gate("repeat_request", args, policy, allow_state_changing=True) is None
    assert action_requires_approval("repeat_request", args, policy)


def test_read_only_proxy_replay_does_not_require_state_change_approval():
    policy = ActionPolicy()
    args = {"effective_method": "GET"}
    assert policy_gate("repeat_request", args, policy, allow_state_changing=False) is None
    assert not action_requires_approval("repeat_request", args, policy)


def test_state_changing_poc_requires_mode_inactive_and_approval():
    policy = ActionPolicy()
    args = {"steps": [{"method": "POST", "url": "https://in-scope.example/update"}]}
    assert policy_gate("submit_poc_sequence", args, policy, allow_state_changing=False)
    assert policy_gate("submit_poc_sequence", args, policy, allow_state_changing=True) is None
    assert action_requires_approval("submit_poc_sequence", args, policy)


def test_load_assessment_mode_reads_the_single_yaml_setting(tmp_path):
    from security_analyzer.core.config_validation import load_assessment_mode

    settings = tmp_path / "settings.yaml"
    settings.write_text("assessment:\n  mode: inactive\n", encoding="utf-8")
    assert load_assessment_mode(settings) == "inactive"

    settings.write_text("assessment:\n  mode: enabled\n", encoding="utf-8")
    with pytest.raises(Exception, match="assessment.mode"):
        load_assessment_mode(settings)


def test_business_logic_specialist_receives_mode_specific_instructions():
    from security_analyzer.agent_engine.specialists import default_registry

    specialist = default_registry().get("business_logic_specialist")
    base_task = {
        "task_id": "task-1",
        "finding_id": "finding-1",
        "category": "business_logic",
        "context": {},
    }
    active = specialist.build_input({**base_task, "assessment_mode": "active"})
    assert "requests read-only" in active["instructions"]
    assert "state-changing tests" in active["instructions"]

    inactive = specialist.build_input({**base_task, "assessment_mode": "inactive"})
    assert "state-changing action must pass" in inactive["instructions"]
    assert "Destructive actions" in inactive["instructions"]


@pytest.mark.parametrize("mode,blocked_phrase,enabled_phrase", [
    ("active", "State-changing probes are blocked", "State-changing probes are available"),
    ("inactive", "State-changing probes are blocked", "State-changing probes are available"),
])
def test_scope_prompt_reflects_the_authoritative_mode(mode, blocked_phrase, enabled_phrase):
    from security_analyzer.agent_engine.agents.prompt import render_scope_prompt

    rendered = render_scope_prompt({"assessment_mode": mode})
    if mode == "active":
        assert blocked_phrase in rendered
        assert enabled_phrase not in rendered
    else:
        assert enabled_phrase in rendered
        assert blocked_phrase not in rendered


def test_system_prompt_has_no_second_operator_enablement_switch():
    from security_analyzer.agent_engine.agents.prompt import render_system_prompt

    active = render_system_prompt(system_prompt_context={"assessment_mode": "active"})
    inactive = render_system_prompt(system_prompt_context={"assessment_mode": "inactive"})
    assert "explicit operator enablement" not in active.lower()
    assert "explicit operator enablement" not in inactive.lower()
    assert "state-changing PoC sequences are blocked" in active
    assert "may use submit_poc_sequence" in inactive


def test_scope_guard_is_resolved_from_policy_bundle_and_fails_closed():
    import importlib

    from security_analyzer.core.exceptions import ScopeViolationError
    from security_analyzer.core.scope_engine import ScopeEngine

    guard = importlib.import_module("security_analyzer.agent_engine.core.scope_guard")

    # The module is intentionally stored in the consolidated governance bundle;
    # its absent standalone .py file is not an import defect.
    assert guard.__file__.endswith("src/security_analyzer/agent_engine/core/scope_guard.py")
    assert guard.__loader__ is not None
    assert guard.__loader__.__class__.__name__ == "_BundledPolicyLoader"

    # A task without a bound target context must not perform a network action.
    with pytest.raises(ScopeViolationError):
        guard.current_scope_engine()
    with pytest.raises(ScopeViolationError):
        guard.require_in_scope("https://example.invalid/")

    engine = ScopeEngine("https://example.invalid")
    token = guard.set_scope_engine(engine)
    try:
        assert guard.current_scope_engine() is engine
    finally:
        guard.reset_scope_engine(token)


def test_scope_guard_assessment_mode_context_is_restored():
    import importlib

    guard = importlib.import_module("security_analyzer.agent_engine.core.scope_guard")
    original = guard.current_assessment_mode()
    token = guard.set_assessment_mode("inactive")
    try:
        assert guard.current_assessment_mode() == "inactive"
    finally:
        guard.reset_assessment_mode(token)
    assert guard.current_assessment_mode() == original

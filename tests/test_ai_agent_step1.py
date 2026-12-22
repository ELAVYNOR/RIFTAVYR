"""AI Agent step 1: architecture, foundation, API and the QITO lifecycle.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/ai_agent/test_architecture.py
- tests/ai_agent/test_foundation.py
- tests/ai_agent/test_step1_api_foundation.py
- tests/ai_agent/test_step2_lifecycle.py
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



@pytest.fixture
def project(tmp_path, monkeypatch):
    for name in ("RIFTAVYR_SCAN_ID", "RIFTAVYR_AI_BUDGET_DB"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    def write() -> Path:
        (tmp_path / "config").mkdir(exist_ok=True)
        (tmp_path / "config" / "settings.yaml").write_text("assessment: {}\n", encoding="utf-8")
        return tmp_path

    return write


import ast  # noqa: E402
import asyncio  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
import unittest  # noqa: E402

from ai_agent import api  # noqa: E402
from ai_agent.config import load_config, parse_config  # noqa: E402
from ai_agent.config.schema import AIAgentConfig, BudgetConfig, QitoConfig  # noqa: E402
from ai_agent.contracts import (  # noqa: E402
    AgentResult,
    AIRequest,
    ContextBundle,
    ProjectCapabilities,
    ProjectIdentity,
    ProjectRegistration,
    ProviderResult,
    TaskType,
    ToolRisk,
    ToolSpec,
)
from ai_agent.contracts.common import AIRequest as AIRequest__step1_api_foundation  # noqa: E402
from ai_agent.contracts.common import Budget  # noqa: E402
from ai_agent.contracts.common import ProjectIdentity as ProjectIdentity__step1_api_foundation  # noqa: E402
from ai_agent.contracts.common import TaskType as TaskType__step1_api_foundation  # noqa: E402
from ai_agent.contracts.project import ProjectCapabilities as ProjectCapabilities__step1_api_foundation  # noqa: E402
from ai_agent.contracts.project import ProjectRegistration as ProjectRegistration__step1_api_foundation  # noqa: E402
from ai_agent.contracts.providers import ModelSpec, ProviderSpec  # noqa: E402
from ai_agent.contracts.providers import ProviderResult as ProviderResult__step1_api_foundation  # noqa: E402
from ai_agent.core.errors import (  # noqa: E402
    ConfigurationError,
    ContractValidationError,
    DuplicateRequestError,
    InvalidModelOutputError,
    LifecycleError,
    ProjectCapabilityError,
    ProviderUnavailableError,
)
from ai_agent.core.errors import ContractValidationError as ContractValidationError__step1_api_foundation  # noqa: E402
from ai_agent.core.errors import LifecycleError as LifecycleError__step1_api_foundation  # noqa: E402
from ai_agent.engine import host  # noqa: E402
from ai_agent.governance.ownership import INVENTORY  # noqa: E402
from ai_agent.integrations.qito import messages as central_qito  # noqa: E402
from ai_agent.main import AIAgentApp  # noqa: E402
from ai_agent.monitoring.telemetry import Telemetry  # noqa: E402

# ============================================================================
# Merged from legacy tests/ai_agent/test_architecture.py
# ============================================================================
PKG = (Path(__file__).resolve().parents[1] / "src" / "ai_agent")
SRC = PKG.parent
FORBIDDEN = ("security_analyzer", "riftavyr_evolution")


def _imports(path: Path, *, runtime_only: bool = False, eager_only: bool = False):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    type_only: set[int] = set()
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    if runtime_only:
        for parent in ast.walk(tree):
            if isinstance(parent, ast.If) and "TYPE_CHECKING" in ast.unparse(parent.test):
                for child in parent.body:
                    type_only.update(range(child.lineno, child.end_lineno + 1))
    for node in ast.walk(tree):
        if runtime_only and getattr(node, "lineno", None) in type_only:
            continue
        if eager_only and isinstance(node, (ast.Import, ast.ImportFrom)):
            parent = parents.get(node)
            while parent is not None and not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                parent = parents.get(parent)
            if parent is not None:
                continue
        if isinstance(node, ast.Import):
            yield from (a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module


def _sources():
    return [p for p in PKG.rglob("*.py") if "tests" not in p.parts]


def test_no_project_imports():
    for p in _sources():
        for mod in _imports(p):
            assert mod.split(".")[0] not in FORBIDDEN, (p, mod)


def test_no_import_cycles():
    graph = {}
    for p in _sources():
        name = ".".join(p.relative_to(SRC).with_suffix("").parts).removesuffix(".__init__")
        graph[name] = {m for m in _imports(p, runtime_only=True, eager_only=True) if m.startswith("ai_agent")}
    names = set(graph)

    def resolve(module):
        while module and module not in names:
            module = module.rpartition(".")[0]
        return module

    edges = {name: {resolve(module) for module in deps} - {name, ""} for name, deps in graph.items()}
    state = {}

    def visit(name, stack):
        state[name] = 1
        for dependency in edges[name]:
            if state.get(dependency) == 1:
                raise AssertionError(f"runtime import cycle: {' -> '.join(stack + [name, dependency])}")
            if dependency not in state:
                visit(dependency, stack + [name])
        state[name] = 2

    for name in edges:
        if name not in state:
            visit(name, [])


def test_independent_import_and_stability():
    code = (f"import sys; sys.path.insert(0, {str(SRC)!r}); import ai_agent, ai_agent.api, ai_agent.main;"
            "bad=[m for m in sys.modules if m.split('.')[0] in ('security_analyzer','riftavyr_evolution','qito')];"
            "assert not bad, bad")
    subprocess.run([sys.executable, "-I", "-c", code], check=True)


def test_package_discovery():
    pytest.importorskip("setuptools")
    from setuptools import find_packages

    found = find_packages(where=str(SRC), include=["ai_agent*"])
    assert {"ai_agent", "ai_agent.contracts", "ai_agent.integrations.qito", "ai_agent.orchestration"} <= set(found)


def test_inventory_paths_exist_and_have_destinations():
    for entry in INVENTORY:
        assert (SRC / entry.path).is_file(), entry.path
        assert entry.destination and entry.owner and entry.action in {"migrate", "split", "adapter", "keep"}


# ============================================================================
# Merged from legacy tests/ai_agent/test_foundation.py
# ============================================================================
CFG = {
    "providers": [{"name": "fake", "kind": "fake", "local": True}, {"name": "paid", "kind": "fake", "api_key_env": "PAID_KEY"}],
    "models": [{"model_id": "m1", "provider": "fake", "context_window": 4000, "max_output_tokens": 500,
                "input_cost_per_1k": 0.001, "output_cost_per_1k": 0.002}],
    "routing": {"default": ["fake"]},
    "runtime": {"max_retries": 1, "backoff_sec": 0.0},
    "qito": {"enabled": True},
    "agents": [{"agent_id": "root1", "role": "root"}, {"agent_id": "spec1", "role": "specialist", "required_capabilities": ["evidence"]}],
}


class FakeProvider:
    name = "fake"

    def __init__(self, replies=None, fail=0):
        self.replies, self.fail, self.calls, self.closed = list(replies or ['{"ok": true}']), fail, 0, False

    async def generate(self, request):
        self.calls += 1
        if self.calls <= self.fail:
            from ai_agent.core.errors import ProviderError
            raise ProviderError("down", retryable=True)
        return ProviderResult(self.replies[min(self.calls - 1, len(self.replies) - 1)], 10, 5)

    async def health(self):
        return True

    async def aclose(self):
        self.closed = True


class FixtureGateway:
    def __init__(self, provider):
        self.provider = provider

    async def execute(self, request):
        from ai_agent.contracts.context import ModelOutcome
        from ai_agent.core.errors import ProviderError

        assert (request.provider, request.model) == ("qito", "qito-configured")
        for attempt in range(1, request.max_retries + 2):
            try:
                result = await self.provider.generate(request)
            except ProviderError as exc:
                if not exc.retryable or attempt > request.max_retries:
                    raise
            else:
                return ModelOutcome(result.text, self.provider.name, "m1", result.input_tokens,
                                    result.output_tokens, 0.0, True, attempts=attempt)

    async def aclose(self):
        await self.provider.aclose()


def make(provider=None, cfg=None, **kw):
    p = provider or FakeProvider()
    return AIAgentApp(cfg or CFG, qito=FixtureGateway(p), env={}, **kw), p


def req(**kw):
    base = dict(project=ProjectIdentity("security_analyzer"), task_type=TaskType.REASONING, prompt="hi")
    base.update(kw)
    return AIRequest(**base)


def run(coro):
    return asyncio.run(coro)


def test_config_validation():
    assert load_config({}, env={}).runtime.max_retries == 2
    with pytest.raises(ConfigurationError):
        parse_config({"bogus": 1})
    with pytest.raises(ConfigurationError):
        parse_config({"providers": [{"name": "x", "kind": "k", "api_key": "sk-secret"}]})
    with pytest.raises(ConfigurationError):
        parse_config({"routing": {"default": ["nope"]}})


def test_config_yaml_file(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("providers:\n  - {name: a, kind: k}\n")
    assert load_config(f).providers[0].name == "a"
    assert load_config(None, env={"RIFTAVYR_AI_AGENT_CONFIG": str(f)}).providers[0].name == "a"


def test_request_validation():
    with pytest.raises(ContractValidationError):
        req(prompt="").validate()
    with pytest.raises(ContractValidationError):
        req(task_type=TaskType.STRUCTURED).validate()
    with pytest.raises(ContractValidationError):
        req(task_type=TaskType.AGENT).validate()
    with pytest.raises(ContractValidationError):
        AIRequest(ProjectIdentity(""), TaskType.REASONING, prompt="x").validate()


def test_lifecycle_and_execute():
    async def go():
        app, p = make()
        with pytest.raises(LifecycleError):
            await app.execute(req())
        await app.start()
        assert app.init_order[0] == "providers" and app.init_order[-1] == "orchestration"
        from ai_agent.integrations.qito.client import QitoBypassError, QitoManagedProvider
        assert app.ready and isinstance(app.providers.get("paid"), QitoManagedProvider)
        with pytest.raises(QitoBypassError):
            await app.providers.get("paid").generate(None)
        r = req()
        res = await app.execute(r)
        assert res.execution.provider == "fake" and res.usage.total_tokens == 15 and res.usage.cost_known
        assert app.status(r.request_id).state.value == "succeeded"
        await app.stop()
        assert p.closed and app.state.value == "closed"
    run(go())


def test_retry_fallback_and_structured_output():
    async def go():
        app, p = make(FakeProvider(['{"a": 1}'], fail=1))
        await app.start()
        res = await app.execute(req(task_type=TaskType.STRUCTURED, output_schema={"type": "object", "required": ["a"]}))
        assert res.output == {"a": 1} and res.execution.attempts == p.calls == 2
        assert app.usage.summary()["calls"] == 1
        await app.stop()
        app2, _ = make(FakeProvider(["not json"]))
        await app2.start()
        with pytest.raises(InvalidModelOutputError):
            await app2.execute(req(task_type=TaskType.STRUCTURED, output_schema={"type": "object"}))
        await app2.stop()
    run(go())


def test_duplicate_request_and_partial_init_cleanup():
    async def go():
        gate = asyncio.Event()

        class Slow(FakeProvider):
            async def generate(self, request):
                await gate.wait()
                return await super().generate(request)
        app, _ = make(Slow())
        await app.start()
        r = req()
        t = asyncio.create_task(app.execute(r))
        await asyncio.sleep(0.05)
        with pytest.raises(DuplicateRequestError):
            await app.execute(req(request_id=r.request_id))
        gate.set()
        await t
        await app.stop()
        from unittest.mock import patch
        app3, p3 = make()
        with patch.object(app3, "_init_factory", side_effect=ProviderUnavailableError("fixture failure")):  # noqa: SIM117
            with pytest.raises(ProviderUnavailableError):
                await app3.start()
        assert p3.closed and app3.state.value == "failed"
    run(go())


class Ev:
    async def get_evidence(self, project, ref_ids):
        return {r: "data" for r in ref_ids}


class Rt:
    def __init__(self, spec):
        pass

    async def run(self, request, spec, services):
        res = await services.generate(AIRequest(request.project, TaskType.REASONING, prompt="sub"))
        return AgentResult(output={"done": True}, text=res.text)


def test_agents_specialists_and_capabilities():
    async def go():
        app, _ = make(agent_runtimes={"default": Rt})
        await app.start()
        res = await api.execute_agent("security_analyzer", "root1", app=app)
        assert res.output == {"done": True} and res.usage.total_tokens == 15
        with pytest.raises(ProjectCapabilityError):
            await api.execute_specialist("security_analyzer", "spec1", app=app)
        app.register_project(ProjectRegistration("security_analyzer", ProjectCapabilities(evidence=Ev())))
        assert (await api.execute_specialist("security_analyzer", "spec1", app=app)).ok
        res = await api.reason("security_analyzer", "x", app=app, context_refs=(api.ContextRef("e1"),))
        assert res.ok
    run(go())


def test_tool_risk_and_memory_isolation():
    async def go():
        app, _ = make()
        await app.start()
        app.tools.register(ToolSpec("w", risk=ToolRisk.STATE_CHANGING), lambda a: 1)
        with pytest.raises(ProjectCapabilityError):
            await app.tools.invoke(ProjectIdentity("p"), "w", {})
        from ai_agent.contracts import MemoryScope
        a, b = MemoryScope("security_analyzer"), MemoryScope("riftavyr_evolution")
        await app.memory.put(a, "k", 1)
        assert await app.memory.get(b, "k") is None and (await app.memory.get(a, "k")).value == 1
    run(go())


# ============================================================================
# Merged from legacy tests/ai_agent/test_step1_api_foundation.py
# ============================================================================
SRC__step1_api_foundation = (Path(__file__).resolve().parents[1] / "src")


class Sink:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class Context:
    async def get_context(self, project, task_type):
        return {"marker": project.project}


class Stub:
    name = "stub"

    def __init__(self, spec, env):
        pass

    async def generate(self, request):
        return ProviderResult__step1_api_foundation("ok", 1, 1, 0.0)

    async def health(self):
        return True

    async def aclose(self):
        pass


class NoMoney:
    def allocation(self, project, task_type):
        return Budget(max_cost_usd=0.0)


class Step1Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.app = await AIAgentApp(
            AIAgentConfig(
                providers=(ProviderSpec(name="stub", kind="stub", local=True),),
                models=(ModelSpec(model_id="m", provider="stub"),),
                budget=BudgetConfig(enforce=True),
            ),
            qito=FixtureGateway(Stub(None, {})),
        ).start()

    async def asyncTearDown(self):
        await self.app.stop()

    def register(self, name, **caps):
        api.register_project(ProjectRegistration__step1_api_foundation(name, ProjectCapabilities__step1_api_foundation(**caps)), app=self.app)

    def test_telemetry_isolated_and_not_duplicated(self):
        telemetry, a, b = Telemetry(), Sink(), Sink()
        telemetry.add_sink(a.emit, project="a")
        telemetry.add_sink(a.emit, project="a")
        telemetry.add_sink(b.emit, project="b")
        telemetry.emit("x", project="a")
        self.assertEqual((len(a.events), len(b.events)), (1, 0))

    def test_invalid_project_name(self):
        with self.assertRaises(ContractValidationError__step1_api_foundation):
            self.register("bad name")

    async def test_project_budget_is_reporting_only(self):
        self.register("poor", budget=NoMoney())
        response = await api.reason("poor", "hi", app=self.app)
        self.assertEqual(response.text, "ok")

    async def test_project_context_injected(self):
        self.register("p", context=Context())
        messages = await self.app.orchestrator._messages(
            AIRequest__step1_api_foundation(ProjectIdentity__step1_api_foundation("p"), TaskType__step1_api_foundation.REASONING, prompt="q")
        )
        self.assertIn('"marker": "p"', messages[-1]["content"])

    async def test_cancel_is_project_scoped(self):
        class Slow(Context):
            async def get_context(self, project, task_type):
                await asyncio.sleep(30)

        self.register("p", context=Slow())
        request = AIRequest__step1_api_foundation(ProjectIdentity__step1_api_foundation("p"), TaskType__step1_api_foundation.REASONING, prompt="q")
        task = asyncio.create_task(self.app.execute(request))
        await asyncio.sleep(0.05)
        self.assertFalse(api.cancel(request.request_id, project="other", app=self.app))
        self.assertTrue(api.cancel(request.request_id, project="p", app=self.app))
        with self.assertRaises(asyncio.CancelledError):
            await task

    def test_inventory_and_manifest_match_tree(self):
        self.assertEqual([entry.path for entry in INVENTORY if not (SRC__step1_api_foundation / entry.path).is_file()], [])
        rows = json.loads((SRC__step1_api_foundation / "ai_agent/governance/step1_manifest.json").read_text())["files"]
        self.assertEqual(
            [row["destination"] for row in rows
             if row.get("destination") and not (SRC__step1_api_foundation.parent / row["destination"]).exists()],
            [],
        )


class AppLeaseTests(unittest.TestCase):
    @staticmethod
    def _build(resources=None):
        return AIAgentConfig(qito=QitoConfig()), {}, resources

    def test_leases_share_one_app_and_last_release_stops_it(self):
        key = "step1-lease-sharing-test"
        created = []

        def build():
            created.append(True)
            return self._build((object(), {}))

        first = api.lease_app(key, build)
        second = api.lease_app(key, build)
        app = first.app
        self.assertIs(second.app, app)
        self.assertEqual(len(created), 1)

        first.release()
        self.assertTrue(app.ready)
        second.release()
        self.assertFalse(app.ready)
        with self.assertRaises(LifecycleError__step1_api_foundation):
            _ = second.app

    def test_pending_registration_is_applied_to_leased_app(self):
        name = "step1-pending-lease-project"
        registration = ProjectRegistration__step1_api_foundation(name, ProjectCapabilities__step1_api_foundation())
        api.register_project(registration)
        lease = api.lease_app("step1-pending-registration-test", lambda: self._build((object(), {})))
        try:
            self.assertIsNotNone(lease.app.projects.get(name))
        finally:
            lease.release()
            with api._registration_lock:
                api._pending_projects.pop(name, None)

    def test_app_scoped_registration_does_not_change_another_app(self):
        first = AIAgentApp(AIAgentConfig())
        second = AIAgentApp(AIAgentConfig())
        registration = ProjectRegistration__step1_api_foundation("step1-app-only-project", ProjectCapabilities__step1_api_foundation())

        api.register_project(registration, app=first)

        self.assertIsNotNone(first.projects.get(registration.project))
        self.assertIsNone(second.projects.get(registration.project))


class RequestScopeTests(unittest.IsolatedAsyncioTestCase):
    async def test_connection_registration_overrides_pending_default_on_its_app(self):
        from unittest import mock

        from ai_agent.contracts.project import ProjectRegistration
        from ai_agent.integrations.connection import complete_with_connection

        class FakeApp:
            def __init__(self):
                self.registrations = {}

            def register_project(self, registration, *, replace=False):
                self.registrations[registration.project] = registration

            async def start(self):
                return self

            async def execute(self, request):
                return request

            async def stop(self):
                return None

        fake = FakeApp()
        default = ProjectRegistration("security_analyzer", ProjectCapabilities__step1_api_foundation())
        request_scoped = ProjectRegistration("security_analyzer", ProjectCapabilities__step1_api_foundation(memory=object()))
        with api._registration_lock:
            previous = api._pending_projects.get(default.project)
            api._pending_projects[default.project] = default
        try:
            with mock.patch("ai_agent.integrations.connection.AIAgentApp", return_value=fake):
                await complete_with_connection(
                    {"litellm_id": "openai/test", "key": "k", "base_url": "https://api.openai.com/v1"},
                    project="security_analyzer", system="s", user="u", max_tokens=8, timeout=5,
                    gateway=object(), project_registration=request_scoped,
                )
            self.assertIs(fake.registrations[default.project], request_scoped)
        finally:
            with api._registration_lock:
                if previous is None:
                    api._pending_projects.pop(default.project, None)
                else:
                    api._pending_projects[default.project] = previous


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/ai_agent/test_step2_lifecycle.py
# ============================================================================
class FakeController:
    def __init__(self):
        self.messages, self.prompts = [], []

    def optimize_messages(self, messages, *, application=None, **kw):
        self.messages.append((application, kw.get("stage")))
        return [dict(m, _qito_optimized=True) for m in messages]

    def optimize_prompt(self, prompt, *, application=None, **kw):
        self.prompts.append((application, kw.get("stage")))
        return prompt + "!", {"application": application}


@pytest.fixture
def bound():
    saved = (host._resolver, host._project_name, host._qito_factory)
    ctrl = FakeController()
    host.bind(lambda name: (_ for _ in ()).throw(host.HostNotBoundError(name)), project="proj_a", qito=lambda: ctrl)
    central_qito.reset_invocations()
    yield ctrl
    host._resolver, host._project_name, host._qito_factory = saved


def test_engine_messages_invoke_qito_once_under_bound_project(bound):
    out = central_qito.optimize_messages([{"role": "user", "content": "x"}], stage="s1", model="m")
    assert bound.messages == [("proj_a", "s1")] and out[0]["_qito_optimized"] is True
    text, meta = central_qito.optimize_prompt("p", stage="s2")
    assert text == "p!" and meta["application"] == "proj_a" and bound.prompts == [("proj_a", "s2")]
    assert central_qito.invocation_counts() == {("proj_a", "s1"): 1, ("proj_a", "s2"): 1}


def test_engine_call_sites_use_only_the_central_lifecycle():
    offenders = []
    for path in (SRC__step1_api_foundation / "ai_agent/engine").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Attribute) and node.attr in {"optimize_messages", "optimize_prompt"} \
                    and not (isinstance(node.value, ast.Name) and node.value.id == "_qito_messages"):
                offenders.append(f"{path.name}:{node.lineno}")
    assert offenders == []


class CountingGateway:
    def __init__(self):
        self.calls = 0

    async def optimize(self, request):
        self.calls += 1
        return ContextBundle(messages=({"role": "user", "content": "opt"},), status="optimized",
                             original_tokens=100, optimized_tokens=40, receipt_token="r")

    async def aclose(self):
        pass


def _app(provider, gateway):
    return make(provider, cfg=dict(CFG, qito={"enabled": True}), qito=gateway)[0]


def test_security_adapter_binds_project_identity_and_qito_to_the_central_host():
    import security_analyzer  # noqa: F401  (binds the engine host on import)
    assert host.project_name() == "security_analyzer"
    assert host._qito_factory is not None

"""AI Agent step 4: capabilities, memory, structured output and threat reasoning.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/ai_agent/test_step3.py
- tests/ai_agent/test_step3_architecture.py
- tests/ai_agent/test_step3_capabilities.py
- tests/ai_agent/test_step3_evolution_schema.py
- tests/ai_agent/test_step3_lifecycle.py
- tests/ai_agent/test_step3_memory.py
- tests/ai_agent/test_step3_packaging.py
- tests/ai_agent/test_step3_security_memory.py
- tests/ai_agent/test_step3_structured_output.py
- tests/ai_agent/test_step3_threat_reasoner.py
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


import ast  # noqa: E402
import asyncio  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from importlib.resources import files  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.ai.gateway import StructuredAIClient  # noqa: E402

from ai_agent.agents.catalog import builtin_specialists  # noqa: E402
from ai_agent.config.schema import AIAgentConfig  # noqa: E402
from ai_agent.contracts.memory import MemoryScope  # noqa: E402
from ai_agent.core.errors import InvalidRequestError, RegistryError  # noqa: E402
from ai_agent.engine.agent_engine.skills import load_skills  # noqa: E402
from ai_agent.integrations import completion  # noqa: E402
from ai_agent.main import AIAgentApp  # noqa: E402
from ai_agent.memory.sqlite_store import SQLiteMemoryStore  # noqa: E402
from ai_agent.monitoring.telemetry import Telemetry  # noqa: E402
from ai_agent.prompts.registry import PromptRegistry  # noqa: E402
from ai_agent.prompts.texts import TEXT_PROMPTS  # noqa: E402
from ai_agent.providers import transport  # noqa: E402
from ai_agent.skills.registry import SkillRegistry  # noqa: E402
from security_analyzer.ai import gateway as ai_agent_client  # noqa: E402
from security_analyzer.integrations.memory_adapter import ScanMemoryStore  # noqa: E402

# ============================================================================
# Merged from legacy tests/ai_agent/test_step3.py
# ============================================================================
SRC = (Path(__file__).resolve().parents[1] / "src")
CONN = {"provider": "openai", "litellm_id": "openai/test", "key": "k", "base_url": "https://api.openai.com/v1"}


def reply(text):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
                           usage=SimpleNamespace(prompt_tokens=5, completion_tokens=2),
                           _hidden_params={"response_cost": 0.01})


@pytest.fixture
def calls(monkeypatch):
    seen = {"qito": 0, "kwargs": []}

    original = ai_agent_client._QITO_CLIENT.optimize

    async def optimize(request):
        seen["qito"] += 1
        seen["request"] = request
        return await original(request)

    async def completion(**kwargs):
        seen["kwargs"].append(kwargs)
        return reply('```json\n{"a": 1}\n```')

    monkeypatch.setattr(ai_agent_client._QITO_CLIENT, "optimize", optimize)
    monkeypatch.setattr(transport, "acompletion", completion)
    return seen


def run(tmp_path):
    client = StructuredAIClient(CONN, budget_root=str(tmp_path))
    return asyncio.run(client.structured_completion_result(system="s", user="u"))


def test_evolution_runs_with_only_its_own_directory_on_the_path():
    code = ("from ai.router import ModelRouter; import ai.providers as p; "
            "from ai_agent.providers import sync; "
            "print(ModelRouter.__module__, hasattr(p, 'build_evolution_provider'), "
            "'offline' in sync.KINDS, 'security_analyzer' in sync.KINDS)")
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    out = subprocess.run([sys.executable, "-c", code], cwd=SRC / "riftavyr_evolution" / "python", env=env,
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "integrations.sync_router" in out.stdout and "True False False" in out.stdout


def test_evolution_prompt_library_is_centrally_owned():
    code = (
        "from ai.prompts import PROMPTS, CONTEXT_MARK; "
        "from ai_agent.prompts.registry import PromptRegistry; "
        "r=PromptRegistry(); r.load_library(); "
        "assert CONTEXT_MARK == 'CONTEXT_JSON:'; "
        "assert set(PROMPTS) == "
        "{'codegen','root_cause','hypothesis','plan_review','summarize'}; "
        "assert {'riftavyr_evolution.codegen.system','riftavyr_evolution.root_cause.system',"
        "'riftavyr_evolution.hypothesis.system','riftavyr_evolution.plan_review.system',"
        "'riftavyr_evolution.summarize.system'} <= set(r.ids()); "
        "assert all(r.require(spec['prompt_id'], spec['version']).output_schema == spec['schema'] "
        "for spec in PROMPTS.values())"
    )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    result = subprocess.run([sys.executable, "-c", code], cwd=SRC / "riftavyr_evolution" / "python",
                            env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


def test_ai_agent_prompt_registry_loads_project_namespaces():
    from ai_agent.prompts.registry import PromptRegistry

    registry = PromptRegistry()
    registry.load_library()
    assert registry.require("riftavyr_evolution.root_cause.system", "rc-v1")
    assert registry.require("security_analyzer.threat_reasoner.system", "1")


def test_projects_hold_no_router_or_wire_provider():
    ai_dir = SRC / "riftavyr_evolution" / "python" / "ai"
    text = "".join((ai_dir / n).read_text(encoding="utf-8") for n in ("router.py", "providers.py"))
    assert "class ModelRouter" not in text and "class OpenAICompatProvider" not in text


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_architecture.py
# ============================================================================
def imports(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module


def test_projects_do_not_import_provider_sdk_or_transport():
    banned = (
        "litellm",
        "openai",
        "anthropic",
        "ai_agent.providers.transport",
        "ai_agent.providers.builtin",
    )
    roots = (
        SRC / "security_analyzer",
        SRC / "riftavyr_evolution" / "python",
    )
    violations = []
    for root in roots:
        for path in root.rglob("*.py"):
            if "tests" in path.parts or path.name.startswith("test_"):
                continue
            for module in imports(path):
                if any(
                    module == item or module.startswith(item + ".")
                    for item in banned
                ):
                    violations.append((str(path.relative_to(SRC)), module))
    assert violations == []


def test_evolution_prompts_are_centrally_owned():
    central = (SRC / "ai_agent" / "prompts" / "projects" / "riftavyr_evolution.py").read_text()
    compatibility = (SRC / "riftavyr_evolution" / "python" / "ai" / "prompts.py").read_text()
    engine_compatibility = (SRC / "ai_agent" / "engine" / "evolution" / "prompts.py").read_text()
    assert "PROMPTS" in central and "ROOT_CAUSE_SCHEMA" in central
    assert "ai_agent.prompts.projects.riftavyr_evolution" in compatibility
    assert "ai_agent.prompts.projects.riftavyr_evolution" in engine_compatibility
    assert "raise ImportError" not in engine_compatibility


def test_security_specific_prompts_are_centrally_owned():
    central = (SRC / "ai_agent" / "prompts" / "projects" / "security_analyzer.py").read_text()
    compatibility = (SRC / "security_analyzer" / "intelligence" / "prompts.py").read_text()
    assert "THREAT_REASONER_SYSTEM" in central
    assert "TRIAGE_RULES" in central
    assert "SECOND_OPINION_SYSTEM" in central
    assert "ai_agent.prompts.projects.security_analyzer" in compatibility
    assert "THREAT_REASONER_SYSTEM =" not in compatibility


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_capabilities.py
# ============================================================================
class Workspace:
    scan_id = "scan1"

    def __init__(self, root):
        self.scan_dir = Path(root)

    def resolve_path(self, relative):
        return self.scan_dir / relative

    def append_jsonl(self, relative, payload):
        path = self.resolve_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload) + "\n")


class Step3Tests(unittest.IsolatedAsyncioTestCase):
    def test_prompts(self):
        registry = PromptRegistry()
        registry.load_library()
        for prompt_id, text in TEXT_PROMPTS.items():
            self.assertTrue(text.strip())
            self.assertEqual(registry.require(prompt_id).render(), text)
        self.assertTrue(registry.require("system_prompt"))
        with self.assertRaises(RegistryError):
            registry.require("missing")
        self.assertTrue(registry.require("riftavyr_evolution.root_cause.system", "rc-v1"))
        self.assertTrue(registry.require("security_analyzer.triage.system", "1"))
        self.assertIsNotNone(registry.output_schema("riftavyr_evolution.root_cause.system", "rc-v1"))

    def test_every_specialist_skill_loads(self):
        missing = {s.agent_id: sorted(set(s.skills) - set(load_skills(list(s.skills))) -
                                      {n for n in s.skills if n.split("/")[-1] in load_skills(list(s.skills))})
                   for s in builtin_specialists()}
        self.assertEqual({k: v for k, v in missing.items() if v}, {})

    def test_skill_library(self):
        from ai_agent.engine.agent_engine import skills as skill_loader

        seen: set[str] = set()
        for root in skill_loader.skill_search_dirs():
            for path in sorted(root.glob("*/*.md")):
                if path.stem.lower() == "readme":
                    continue
                seen.add(f"{path.parent.name}/{path.stem}")
        expected = len(seen)
        registry = SkillRegistry()
        self.assertEqual(registry.load_library(), expected)
        self.assertGreater(expected, 0)
        self.assertEqual(registry.problems, {})

    def test_agent_runtime_uses_registered_prompt_and_skills(self):
        import asyncio

        from ai_agent.agents.catalog import PromptRuntime
        from ai_agent.contracts.agents import AgentServices, AgentSpec
        from ai_agent.contracts.common import AIRequest, AIResponse, ProjectIdentity, TaskType
        from ai_agent.memory.store import InMemoryMemoryStore
        from ai_agent.prompts.registry import PromptRegistry, PromptTemplate

        captured = {}

        async def generate(request):
            captured["request"] = request
            return AIResponse(
                request_id=request.request_id,
                correlation_id=request.effective_correlation_id,
                project=request.project,
                task_type=request.task_type,
                text="ok",
            )

        async def invoke_tool(name, args):
            return None

        prompts = PromptRegistry()
        prompts.register(PromptTemplate("test.specialist", "1", "Prompt for {agent_id}"))
        skills = SkillRegistry()
        skills.render = lambda skill_id: f"loaded:{skill_id}"
        spec = AgentSpec(agent_id="test-agent", role="specialist", prompt_id="test.specialist",
                         skills=("analysis/test",))
        request = AIRequest(project=ProjectIdentity("test_project"), task_type=TaskType.SPECIALIST,
                            agent_id="test-agent", prompt="analyze")
        services = AgentServices(generate=generate, invoke_tool=invoke_tool,
                                 memory=InMemoryMemoryStore(), prompts=prompts, skills=skills)
        asyncio.run(PromptRuntime(spec).run(request, spec, services))
        self.assertIn("Prompt for test-agent", captured["request"].system)
        self.assertIn("loaded:analysis/test", captured["request"].system)

    def test_engine_factory_and_runner_import(self):
        try:
            import agents  # noqa: F401 - optional Agents SDK
        except ImportError:
            self.skipTest("openai-agents is not installed")
        import security_analyzer.agent_engine  # noqa: F401 - binds the project host
        from ai_agent.engine.agent_engine.agents import factory
        from ai_agent.engine.agent_engine.core import runner
        from ai_agent.engine.agent_engine.tools.mcp import resolve_mcp_call

        self.assertTrue(factory and runner and resolve_mcp_call)

    def test_numeric_token_fields_are_not_redacted(self):
        telemetry = Telemetry()
        telemetry.emit("x", tokens=5, api_token="abc")
        event = telemetry.snapshot()["events"][0]
        self.assertEqual((event["tokens"], event["api_token"]), (5, "[redacted]"))

    async def test_persistent_scan_memory(self):
        with tempfile.TemporaryDirectory() as root:
            scope = MemoryScope("security_analyzer", run_id="scan1", agent_id="a")
            await ScanMemoryStore(Workspace(root)).put(scope, "k", "checked the login flow")
            record = await ScanMemoryStore(Workspace(root)).get(scope, "k")
            self.assertEqual(record.value, "checked the login flow")
            with self.assertRaises(InvalidRequestError):
                await ScanMemoryStore(Workspace(root)).get(MemoryScope("other"), "k")


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_evolution_schema.py
# ============================================================================
ROOT = (Path(__file__).resolve().parents[1] / "src")
EVOLUTION_PYTHON = ROOT / "riftavyr_evolution" / "python"
if str(EVOLUTION_PYTHON) not in sys.path:
    sys.path.insert(0, str(EVOLUTION_PYTHON))


def test_evolution_schema_is_passed_to_central_request():
    from integrations.sync_router import EvolutionModelRouter

    from ai_agent.contracts.common import AIRequest
    from ai_agent.contracts.model_io import ModelRequest

    schema = {
        "type": "object",
        "required": ["summary"],
        "properties": {"summary": {"type": "string"}},
    }
    request = ModelRequest(
        task="summarize",
        system="system",
        prompt="prompt",
        schema=schema,
        prompt_version="test-v1",
    )
    converted = EvolutionModelRouter._ai_request(request, "request-1")
    assert isinstance(converted, AIRequest)
    assert converted.output_schema == schema


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_lifecycle.py
# ============================================================================
def test_ai_agent_app_startup_loads_central_project_prompts_without_engine_compatibility_import():
    async def run():
        app = await AIAgentApp(AIAgentConfig()).start()
        try:
            assert app.ready
            assert app.prompts.require("riftavyr_evolution.root_cause.system", "rc-v1")
            assert app.prompts.require("security_analyzer.threat_reasoner.system", "1")
            assert "ai_agent.engine.evolution.prompts" not in __import__("sys").modules
        finally:
            await app.stop()

    asyncio.run(run())


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_memory.py
# ============================================================================
def test_sqlite_memory_persists_and_isolates_scope(tmp_path):
    path = tmp_path / "memory.sqlite3"
    first = SQLiteMemoryStore(path)
    scope = MemoryScope("security_analyzer", run_id="scan-a", agent_id="agent-a")

    asyncio.run(first.put(scope, "finding-context", {"state": "unverified"}))

    second = SQLiteMemoryStore(path)
    record = asyncio.run(second.get(scope, "finding-context"))
    assert record is not None
    assert record.value == {"state": "unverified"}

    other_scan = MemoryScope("security_analyzer", run_id="scan-b", agent_id="agent-a")
    assert asyncio.run(second.get(other_scan, "finding-context")) is None

    other_project = MemoryScope("riftavyr_evolution", run_id="scan-a", agent_id="agent-a")
    assert asyncio.run(second.get(other_project, "finding-context")) is None


def test_sqlite_memory_delete_and_clear_are_scope_local(tmp_path):
    store = SQLiteMemoryStore(tmp_path / "memory.sqlite3")
    a = MemoryScope("security_analyzer", run_id="a")
    b = MemoryScope("security_analyzer", run_id="b")

    asyncio.run(store.put(a, "one", "1"))
    asyncio.run(store.put(a, "two", "2"))
    asyncio.run(store.put(b, "one", "other"))

    assert asyncio.run(store.delete(a, "one")) is True
    assert asyncio.run(store.get(b, "one")).value == "other"
    assert asyncio.run(store.clear(a)) == 1
    assert asyncio.run(store.get(b, "one")).value == "other"


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_packaging.py
# ============================================================================
def test_installed_package_contains_prompt_and_skill_resources():
    package = files("ai_agent")
    assert (package / "prompts" / "templates" / "system_prompt.jinja").is_file()
    assert (package / "prompts" / "templates" / "scope.jinja").is_file()
    assert (package / "skills" / "resources").is_dir()
    assert any((package / "skills" / "resources").rglob("*.md"))


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_security_memory.py
# ============================================================================
class Workspace__step3_security_memory:
    scan_id = "scan-a"

    def __init__(self, root):
        from pathlib import Path
        self.scan_dir = Path(root)

    def resolve_path(self, relative):
        return self.scan_dir / relative

    def append_jsonl(self, relative, payload):
        import json
        path = self.resolve_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload) + "\n")


def test_scan_memory_is_persistent_and_scan_scoped(tmp_path):
    workspace = Workspace__step3_security_memory(tmp_path)
    scope = MemoryScope(
        "security_analyzer",
        run_id="scan-a",
        agent_id="agent-a",
    )
    first = ScanMemoryStore(workspace)
    asyncio.run(first.put(scope, "k", "observation"))
    second = ScanMemoryStore(workspace)
    assert asyncio.run(second.get(scope, "k")).value == "observation"

    wrong_scan = MemoryScope(
        "security_analyzer",
        run_id="scan-b",
        agent_id="agent-a",
    )
    try:
        asyncio.run(second.get(wrong_scan, "k"))
    except Exception:  # noqa: S110
        pass
    else:
        raise AssertionError("cross-scan memory access was allowed")


# ============================================================================
# Merged from legacy tests/ai_agent/test_step3_structured_output.py
# ============================================================================
def test_complete_text_passes_schema_to_central_verifier(monkeypatch):
    seen = []

    class FakeResponse:
        status_code = 200

        def iter_content(self, chunk_size=1):
            import json

            yield json.dumps({
                "choices": [{"message": {"content": '{"ok":true}'}}],
                "usage": {"prompt_tokens": 4, "completion_tokens": 2},
            }).encode()

        def close(self):
            return None

    def fake(url, **kwargs):
        seen.append(kwargs)
        return FakeResponse()

    monkeypatch.setattr(transport, "http_post", fake)
    schema = {
        "type": "object",
        "required": ["ok"],
        "properties": {"ok": {"type": "boolean"}},
    }

    from ai_agent.contracts.context import ModelOutcome
    from ai_agent.contracts.providers import ProviderRequest, ProviderSpec
    from ai_agent.providers.builtin import OpenAICompatProvider

    class Gateway:
        async def execute(self, request):
            assert request.json_schema == schema
            assert request.provider == "qito"
            provider = OpenAICompatProvider(ProviderSpec("fixture", "openai_compat"), {})
            reply = await provider.generate(ProviderRequest("m", request.messages, 32, json_schema=request.json_schema))
            return ModelOutcome(reply.text, "fixture", "m", reply.input_tokens, reply.output_tokens, None, False)

        async def aclose(self):
            pass

    monkeypatch.setattr(completion, "_POOL", {})
    conn = completion.ConnectionSpec(
        "openai", "openai/test", "https://api.openai.com/v1", "test-key"
    )

    result = asyncio.run(
        completion.complete_text(
            conn,
            project="security_analyzer",
            prompt="return json",
            gateway=Gateway(),
            max_tokens=32,
            timeout_sec=10,
            output_schema=schema,
        )
    )
    assert result.text == '{"ok":true}'
    assert seen[0]["json"]["response_format"] == {"type": "json_object"}


def test_central_verifier_rejects_invalid_structured_output():
    from ai_agent.core.errors import InvalidModelOutputError
    from ai_agent.verification.output import OutputVerifier

    schema = {
        "type": "object",
        "required": ["ok"],
        "properties": {"ok": {"type": "boolean"}},
    }
    try:
        OutputVerifier().verify('{"ok":"yes"}', schema)
    except InvalidModelOutputError:
        pass
    else:
        raise AssertionError("invalid structured output was accepted")


def test_parse_json_object_rejects_duplicate_keys_and_nonstandard_numbers():
    from ai_agent.core.errors import InvalidModelOutputError
    from ai_agent.verification.output import parse_json_object

    for bad in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}', '{"a":1e999}', '{"a":1}{"b":2}'):
        with pytest.raises(InvalidModelOutputError):
            parse_json_object(bad)
    with pytest.raises(InvalidModelOutputError):
        parse_json_object(None)  # type: ignore[arg-type]
    with pytest.raises(InvalidModelOutputError):
        parse_json_object(5)  # type: ignore[arg-type]


def test_parse_json_object_handles_surrounding_and_quoted_braces():
    from ai_agent.verification.output import parse_json_object

    assert parse_json_object('see {x} then {"a":1} and {y}') == {"a": 1}
    assert parse_json_object('note: {"a":"}{ \\" {"} done') == {"a": "}{ \" {"}
    assert parse_json_object('```json\n{"a":[{"b":[1,2]}]}\n```') == {"a": [{"b": [1, 2]}]}
    assert parse_json_object('{"a":1}') == {"a": 1}


def test_validate_schema_reports_unsupported_types_and_bad_schema():
    from ai_agent.verification.output import validate_schema

    assert validate_schema(1, {"type": "foo"}) == ["$: unsupported schema type 'foo'"]
    assert validate_schema(1, {"type": ["integer", 5]}) == ["$: unsupported schema type 5"]
    assert validate_schema(1, []) == ["$: schema must be an object"]  # type: ignore[arg-type]
    assert validate_schema(1, {"type": "integer"}) == []
    assert validate_schema({"a": "x"}, {"type": "object", "properties": {"a": {"type": "string"}}}) == []


def test_response_helpers_degrade_on_malformed_bodies():
    from ai_agent.verification.response import extract_chat_text, extract_json_object, finish_reason

    for body in (None, 5, "x", [], {}, {"choices": None}, {"choices": {"a": 1}}, {"choices": ["x"]},
                 {"choices": [{"message": [1]}]}, {"choices": [{"message": {"content": {"a": 1}}}]}):
        assert extract_chat_text(body) == ""
        assert finish_reason(body) == ""
    assert finish_reason({"choices": [{"finish_reason": None}]}) == ""
    assert finish_reason({"choices": [{"finish_reason": "stop"}]}) == "stop"
    assert extract_chat_text({"choices": [{"message": {"content": [{"text": "hi"}, "!"]}}]}) == "hi!"
    assert extract_json_object('x {y} {"a":1} {z}') == {"a": 1}
    assert extract_json_object('{"a":1,"a":2}') is None
    assert extract_json_object('{"a":NaN}') is None
    assert extract_json_object(None) is None

"""AI Agent step 5: integration contracts and evolution hand-off.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/ai_agent/test_step4.py
- tests/ai_agent/test_step4_integration.py
- tests/ai_agent/test_step5.py
- tests/ai_agent/test_step5_evolution.py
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
import importlib  # noqa: E402
import importlib as importlib__step5  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

from ai_agent import api  # noqa: E402
from ai_agent.contracts.common import TaskType  # noqa: E402
from ai_agent.contracts.context import ContextBundle  # noqa: E402
from ai_agent.core.errors import InvalidRequestError  # noqa: E402
from ai_agent.integrations import backends  # noqa: E402
from ai_agent.integrations.completion import ConnectionSpec, base_url_from_endpoint, close_pool, complete_text_sync  # noqa: E402
from ai_agent.integrations.qito.flags import preoptimized  # noqa: E402
from ai_agent.integrations.sync_bridge import run_sync  # noqa: E402
from ai_agent.prompts.registry import PromptRegistry  # noqa: E402
from ai_agent.providers import transport  # noqa: E402
from ai_agent.skills.registry import SkillRegistry  # noqa: E402

# ============================================================================
# Merged from legacy tests/ai_agent/test_step4.py
# ============================================================================
SRC = (Path(__file__).resolve().parents[1] / "src")
EVOLUTION = SRC / "riftavyr_evolution" / "python"
PROJECTS = ("security_analyzer", "riftavyr_evolution")
WIRE_MARKS = ("/chat/completions", "/v1/messages", ":generateContent", "/api/embeddings", "/api/generate")


def _files(package: str):
    return [p for p in (SRC / package).rglob("*.py")
            if "tests" not in p.parts and not p.name.startswith("test_")]


def _imports(path: Path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            yield node.module


@pytest.mark.parametrize("package,forbidden", [
    ("ai_agent", PROJECTS),
    ("qito", (*PROJECTS, "ai_agent")),
])
def test_dependency_direction(package, forbidden):
    bad = [(str(p.relative_to(SRC)), m) for p in _files(package) for m in _imports(p)
           if m.split(".")[0] in forbidden]
    assert bad == []


def test_projects_build_no_provider_endpoints():
    bad = []
    for package in PROJECTS:
        for path in _files(package):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            docs = {id(n.value) for n in ast.walk(tree)
                    if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
            bad += [(str(path.relative_to(SRC)), n.value) for n in ast.walk(tree)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs
                    and any(mark in n.value for mark in WIRE_MARKS)]
    assert bad == []


@pytest.mark.parametrize("package", ["riftavyr_evolution"])
def test_evolution_has_no_static_analyzer_import(package):
    bad = [(str(p.relative_to(SRC)), m) for p in _files(package) for m in _imports(p)
           if m.split(".")[0] == "security_analyzer"]
    assert bad == []


def test_agent_runs_start_only_in_ai_agent():
    bad = [str(p.relative_to(SRC)) for package in PROJECTS for p in _files(package)
           if "Runner.run" in p.read_text(encoding="utf-8")]
    assert bad == []


def test_unbound_host_fails_clearly(monkeypatch):
    from ai_agent.engine import host

    monkeypatch.setattr(host, "_resolver", None)
    with pytest.raises(host.HostNotBoundError):
        host.load("core", "exceptions")


def _engine_modules():
    base = SRC / "ai_agent" / "engine"
    return [".".join(p.relative_to(base).with_suffix("").parts)
            for p in base.rglob("*.py") if p.name not in {"__init__.py", "host.py"}]


def test_evolution_aliases(monkeypatch):
    monkeypatch.syspath_prepend(str(EVOLUTION))
    for old, new in (("ai.guard", "guard"), ("ingest.schema_validator", "schema")):
        assert importlib.import_module(old) is importlib.import_module(f"ai_agent.engine.evolution.{new}")
    prompts = importlib.import_module("ai.prompts")
    central = importlib.import_module("ai_agent.prompts.projects.riftavyr_evolution")
    assert prompts.__file__.endswith("riftavyr_evolution/python/ai/prompts.py")
    assert prompts.PROMPTS is central.PROMPTS
    assert prompts.build_request is central.build_request


@pytest.mark.parametrize("provider,header,path", [
    ("openai", "Authorization", "/chat/completions"),
    ("anthropic", "x-api-key", "/v1/messages"),
    ("gemini", "x-goog-api-key", ":generateContent"),
])
def test_wire_formats(provider, header, path):
    from ai_agent.providers import wire

    headers, payload = wire.build_request(provider, api_key="k", model="m", prompt="p", max_tokens=5)
    assert header in headers and payload
    assert wire.endpoint_for(provider, "https://h.example", "m").endswith(path)


def test_anthropic_endpoint_does_not_repeat_version():
    from ai_agent.providers import wire

    assert wire.endpoint_for("anthropic", "https://h.example/v1") == "https://h.example/v1/messages"


def test_wire_extract_text():
    from ai_agent.providers import wire

    assert wire.extract_text("openai", {"choices": [{"message": {"content": "a"}}]}) == "a"
    assert wire.extract_text("anthropic", {"content": [{"type": "text", "text": "b"}]}) == "b"
    assert wire.extract_text("gemini", {"candidates": [{"content": {"parts": [{"text": "c"}]}}]}) == "c"


def test_embedding_rejects_non_http():
    from ai_agent.providers.embeddings import ollama_embed

    with pytest.raises(ValueError):
        ollama_embed("file:///etc", "m", "t", timeout=1)


async def test_app_lifecycle():
    from ai_agent.main import create_app

    app = await create_app()
    assert app.ready
    await app.stop()
    assert not app.ready


# ============================================================================
# Merged from legacy tests/ai_agent/test_step4_integration.py
# ============================================================================
class Reply:
    status_code = 200

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


class CountingQito:
    def __init__(self):
        self.calls = self.executions = 0
        self.provider = "openai"
        self.base = "https://api.openai.com/v1"
        self.model = "m"

    async def execute(self, request):
        from ai_agent.contracts.context import ModelOutcome
        from ai_agent.contracts.providers import ProviderRequest, ProviderSpec
        from ai_agent.providers.builtin import AnthropicProvider, GeminiProvider, OpenAICompatProvider

        assert (request.provider, request.model) == ("qito", "qito-configured")
        self.executions += 1
        cls = {"anthropic": AnthropicProvider, "gemini": GeminiProvider}.get(self.provider, OpenAICompatProvider)
        local = self.provider == "local_llm"
        spec = ProviderSpec(self.provider, "fixture", base_url=self.base, local=local,
                            api_key_env="" if local else "FIXTURE_KEY")
        provider = cls(spec, {"FIXTURE_KEY": "k"})
        result = await provider.generate(ProviderRequest(self.model, request.messages, request.max_tokens))
        return ModelOutcome(result.text, self.provider, self.model, result.input_tokens, result.output_tokens,
                            None, False)

    async def optimize(self, request):
        self.calls += 1
        return ContextBundle(messages=tuple(request.messages), status="optimized", original_tokens=10, optimized_tokens=8)

    async def aclose(self):
        return None


OPENAI = {"choices": [{"message": {"content": "hello"}}], "usage": {"prompt_tokens": 7, "completion_tokens": 2}}
ANTHROPIC = {"content": [{"type": "text", "text": "hi"}], "usage": {"input_tokens": 3, "output_tokens": 1}}
GEMINI = {"candidates": [{"content": {"parts": [{"text": "yo"}]}}], "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 1}}


class BridgeTests(unittest.TestCase):
    def test_runs_from_thread_and_inside_running_loop(self):
        async def work():
            return threading.current_thread().name

        self.assertEqual(run_sync(work()), "ai-agent-sync-bridge")

        async def outer():
            return run_sync(work())  # blocking call from inside another loop must not deadlock

        self.assertEqual(asyncio.run(outer()), "ai-agent-sync-bridge")

    def test_bridge_loop_cannot_reenter(self):
        async def inner():
            return 1

        async def outer():
            return run_sync(inner())

        with self.assertRaises(RuntimeError):
            run_sync(outer())


class CompletionTests(unittest.TestCase):
    def tearDown(self):
        close_pool()

    def _run(self, provider, body, base, model="m", key="k", local=False, gateway=None):
        captured = {}

        def post(url, **kwargs):
            captured.update(url=url, kwargs=kwargs)
            return Reply(body)

        gateway = gateway or CountingQito()
        gateway.provider, gateway.base, gateway.model = provider, base, model
        with mock.patch.object(transport, "http_post", side_effect=post):
            result = complete_text_sync(
                ConnectionSpec(provider, model, base, key, local), project="security_analyzer", prompt="p", max_tokens=50,
                timeout_sec=5, task_type=TaskType.TRIAGE, stage="ai_triage", qito_task_type="triage", gateway=gateway)
        self.assertEqual(gateway.executions, 1)
        return result, captured, gateway

    def test_endpoint_base_roundtrip(self):
        self.assertEqual(base_url_from_endpoint("https://api.openai.com/v1/chat/completions"), "https://api.openai.com/v1")
        self.assertEqual(base_url_from_endpoint("https://api.anthropic.com/v1/messages"), "https://api.anthropic.com/v1")
        self.assertEqual(base_url_from_endpoint("https://g.example/v1beta/models/gem:generateContent"), "https://g.example/v1beta")

    def test_anthropic_and_gemini_wire_formats(self):
        a, seen, _ = self._run("anthropic", ANTHROPIC, "https://api.anthropic.com/v1", "claude")
        self.assertEqual((a.text, a.input_tokens), ("hi", 3))
        self.assertTrue(seen["url"].endswith("/messages"))
        self.assertEqual(seen["kwargs"]["headers"]["x-api-key"], "k")
        g, seen, _ = self._run("gemini", GEMINI, "https://generativelanguage.googleapis.com/v1beta", "gem")
        self.assertEqual((g.text, g.output_tokens), ("yo", 1))
        self.assertIn(":generateContent", seen["url"])

    def test_preoptimized_requests_are_not_optimized_again(self):
        qito = CountingQito()
        with preoptimized():
            self._run("openai", OPENAI, "https://api.openai.com/v1", gateway=qito)
        self.assertEqual(qito.calls, 0)

    def test_provider_failure_keeps_cause_and_is_not_swallowed(self):
        class Bad(Reply):
            status_code = 401

        with mock.patch.object(transport, "http_post", return_value=Bad({})):  # noqa: SIM117
            with self.assertRaises(Exception) as ctx:
                complete_text_sync(ConnectionSpec("openai", "m", "https://api.openai.com/v1", "k"), project="security_analyzer",
                                   prompt="p", max_tokens=5, timeout_sec=5, gateway=CountingQito())
        self.assertIn("401", str(ctx.exception))


class BackendTests(unittest.TestCase):
    def test_interactive_dispatch_and_unknown_backend(self):
        seen = {}

        async def fake(**kwargs):
            seen.update(kwargs)
            return "done"

        backends.register_backend("fake_test", fake, replace=True)
        self.assertEqual(run_sync(api.run_interactive("security_analyzer", backend="fake_test", scan_id="s")), "done")
        self.assertEqual(seen, {"scan_id": "s"})
        with self.assertRaises(InvalidRequestError):
            run_sync(api.run_interactive("security_analyzer", backend="missing"))
        self.assertIn(api.AGENTS_SDK, api.backend_names())


def _project_files(package: str):
    return [p for p in (SRC / package).rglob("*.py") if "tests" not in p.parts and not p.name.startswith("test_")]


class ArchitectureTests(unittest.TestCase):
    AI_MODULES = (
        "security_analyzer/ai/triage.py", "security_analyzer/ai/review.py",
        "security_analyzer/policy/orchestration.py",
        "riftavyr_evolution/python/ai/providers.py", "riftavyr_evolution/python/ai/router.py",
        "riftavyr_evolution/python/reasoning/ai_reasoner.py", "riftavyr_evolution/python/reasoning/planner.py",
        "riftavyr_evolution/python/evolution/generator.py", "riftavyr_evolution/python/evolution/pipeline.py")

    def test_ai_callers_import_no_transport_or_http_client(self):
        banned = {"requests", "httpx", "urllib.request", "litellm", "openai", "anthropic",
                  "ai_agent.providers.transport", "ai_agent.providers.direct", "ai_agent.models.router"}
        bad = [(m, i) for m in self.AI_MODULES for i in _imports(SRC / m) if i in banned]
        self.assertEqual(bad, [])

    def test_no_provider_wire_paths_in_applications(self):
        marks = ("/chat/completions\"", "/v1/messages\"", ":generateContent\"", "api.openai.com", "api.anthropic.com")
        bad = [(m, k) for m in self.AI_MODULES for k in marks if k in (SRC / m).read_text()
               and not m.endswith("riftavyr_evolution/python/ai/providers.py")]
        self.assertEqual(bad, [])

    def test_agent_runtime_only_reached_through_backend(self):
        allowed = {"ai_agent/integrations/backends.py"}
        bad = []
        for package in ("security_analyzer", "riftavyr_evolution"):
            for path in _project_files(package):
                if "run_riftavyr_agent_scan" in path.read_text(encoding="utf-8"):
                    bad.append(str(path.relative_to(SRC)))
        self.assertEqual([b for b in bad if b not in allowed], [])

    def test_triage_has_no_private_transport_methods(self):
        text = (SRC / "security_analyzer/ai/triage.py").read_text()
        for name in ("_post_json", "_fetch_json", "_qito_prompt", "qc.optimize_prompt", "post_json_bounded"):
            self.assertNotIn(name, text)

    def test_ai_agent_never_imports_projects(self):
        bad = [(str(p.relative_to(SRC)), i) for p in _project_files("ai_agent") for i in _imports(p)
               if i.split(".")[0] in ("security_analyzer", "riftavyr_evolution")]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/ai_agent/test_step5.py
# ============================================================================
APPS = ("security_analyzer", "riftavyr_evolution")
# Cost-table lookup and SDK types only; no model traffic.
CLASSIFIED = {("security_analyzer/agent_engine/report/state.py", "litellm")}
ENGINE = SRC / "ai_agent" / "engine" / "agent_engine"


def _sources(package: str):
    for path in (SRC / package).rglob("*.py"):
        if "tests" not in path.parts and not path.name.startswith("test_"):
            yield path


def _imports__step5(path: Path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            yield node.module


def _moved_modules():
    for path in ENGINE.rglob("*.py"):
        if path.name != "__init__.py":
            yield ".".join(path.relative_to(ENGINE).with_suffix("").parts)


@pytest.mark.parametrize("app", APPS)
def test_apps_never_import_provider_transport(app):
    banned = ("litellm", "openai", "anthropic", "ai_agent.providers.transport", "ai_agent.providers.builtin")
    bad = [(str(p.relative_to(SRC)), m) for p in _sources(app) for m in _imports__step5(p)
           if any(m == b or m.startswith(f"{b}.") for b in banned)]
    assert [item for item in bad if item not in CLASSIFIED] == []


def test_only_ai_agent_defines_routers_and_prompt_registries():
    owners = [str(p.relative_to(SRC)) for app in (*APPS, "qito") for p in _sources(app)
              for node in ast.walk(ast.parse(p.read_text(encoding="utf-8")))
              if isinstance(node, ast.ClassDef) and node.name in {"ModelRouter", "PromptRegistry", "SkillRegistry"}]
    assert owners == []


def test_unknown_old_path_still_fails():
    with pytest.raises(ModuleNotFoundError):
        importlib__step5.import_module("security_analyzer.agent_engine.does_not_exist")


def test_prompts_and_skills_load():
    prompts, skills = PromptRegistry(), SkillRegistry()
    assert prompts.load_library() > 0 and prompts.ids()
    assert skills.load_library() > 0


class _Gateway:
    def __init__(self):
        self.calls = 0

    async def optimize(self, request):
        self.calls += 1
        return ContextBundle(messages=tuple(dict(m) for m in request.messages), status="optimized")

    async def aclose(self):
        return None


# ============================================================================
# Merged from legacy tests/ai_agent/test_step5_evolution.py
# ============================================================================
EVOLUTION__step5_evolution = (Path(__file__).resolve().parents[1] / "src") / "riftavyr_evolution"


@pytest.fixture
def _ai_budget_settings(tmp_path, monkeypatch):
    config = tmp_path / "project" / "config"
    config.mkdir(parents=True)
    (config / "settings.yaml").write_text("assessment: {}\n")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(config.parent))
    yield


@pytest.fixture
def evolution(monkeypatch):
    monkeypatch.syspath_prepend(str(EVOLUTION__step5_evolution / "python"))
    from ai.contracts import ModelRequest
    from ai.providers import build_evolution_provider
    from integrations.ai_agent_client import ModelRouter

    return SimpleNamespace(Request=ModelRequest, build=build_evolution_provider, Router=ModelRouter)


def _request(evolution, task):
    return evolution.Request(task=task, system="system", prompt="prompt", schema={}, prompt_version="1")


@pytest.mark.usefixtures("_ai_budget_settings")
def test_local_model_goes_through_central_transport(evolution, monkeypatch, tmp_path):
    seen = []

    def fake(url, **kwargs):
        seen.append(url)
        body = {"choices": [{"message": {"content": '{"summary":"ok","evidence_refs":[]}'}}],
                "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
        raw = json.dumps(body).encode()
        return SimpleNamespace(status_code=200, headers={}, content=raw, json=lambda: body,
                               iter_content=lambda *a, **k: iter([raw]), close=lambda: None)

    monkeypatch.setattr(transport, "http_post", fake)
    monkeypatch.setattr(transport, "urlopen",
                        lambda request, timeout: io.BytesIO(b'{"data": [{"id": "qwen2.5-coder:14b"}]}'))
    spec = json.loads((EVOLUTION__step5_evolution / "config" / "ai.json").read_text(encoding="utf-8"))["providers"]["local_llm"]
    gateway = CountingQito()
    gateway.provider, gateway.base, gateway.model = "local_llm", spec["base_url"], spec["model"]
    monkeypatch.setattr("ai_agent.main.QitoContextClient", lambda: gateway)
    router = evolution.Router(EVOLUTION__step5_evolution, usage_db=tmp_path / "usage.db",
                              providers={"local_llm": evolution.build("local_llm", dict(spec))})
    try:
        response = router.call(_request(evolution, "summarize"))
    finally:
        router.close()
    assert response.ok, response.error
    assert (response.provider, response.tokens_in, response.tokens_out, response.attempts) == ("local_llm", 7, 3, 1)
    assert seen == ["http://127.0.0.1:11434/v1/chat/completions"]


@pytest.mark.usefixtures("_ai_budget_settings")
def test_default_config_stays_off_external_providers(evolution, tmp_path):
    router = evolution.Router(EVOLUTION__step5_evolution, usage_db=tmp_path / "usage.db")
    try:
        assert not {"external_anthropic", "external_openai_compat"} & set(router.providers)
        assert "offline" in [p.name for p in router.select("root_cause", "high")]
    finally:
        router.close()

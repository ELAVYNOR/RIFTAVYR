"""RIFTAVYR Evolution step 6: public API and end-to-end behaviour.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/migrated_step1/test_evolution_public_api.py
- tests/migrated_step3/test_step3_end_to_end.py
- tests/migrated_step3/test_step3_regressions.py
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


import asyncio  # noqa: E402
import gc  # noqa: E402
import sqlite3  # noqa: E402
import time  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import yaml  # noqa: E402

# ============================================================================
# Merged from legacy tests/migrated_step1/test_evolution_public_api.py
# ============================================================================
SRC = Path(__file__).resolve().parents[1] / "src"
EVO = SRC / "riftavyr_evolution"
for entry in (str(SRC), str(EVO / "python")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from ai.prompts import build_request  # noqa: E402
from ai.providers import OfflineProvider, Provider, ProviderError  # noqa: E402
from ai.router import ModelRouter  # noqa: E402
from integrations.ai_agent_client import EvolutionAIClient  # noqa: E402

from ai_agent import api  # noqa: E402
from ai_agent.integrations.sync_bridge import default_bridge  # noqa: E402

SCHEMA = {"type": "object", "required": ["summary"], "properties": {"summary": {"type": "string"}}}
CTX = {"evidence_ids": ["ev:1"], "items": [{"id": "ev:1", "text": "timeout"}],
       "rule_diagnosis": {"cause": "wrong_probe", "confidence": 0.74}, "repeat_count": 2}


class Fake(Provider):
    def __init__(self, name="fake", text='{"summary": "ok", "evidence_refs": ["ev:1"]}', delay=0.0, fail=False, **cfg):
        super().__init__(name, {"model": f"{name}-model", "local": True, **cfg})
        self.text, self.delay, self.fail, self.seen = text, delay, fail, []

    def complete(self, req, timeout):
        self.seen.append(req)
        time.sleep(self.delay)
        if self.fail:
            raise ProviderError("boom", False)
        return {"text": self.text, "tokens_in": 7, "tokens_out": 3}


@pytest.fixture
def offline_reply(monkeypatch, offline_qito, request):
    """Exercise the public API and real optimizer with a local model response."""
    from threading import Event

    import qito
    from qito.transport import TransportReply, validated_task_package

    class Reply:
        text = '{"summary":"ok","evidence_refs":["ev:1"]}'
        started = Event()
        hold = False
        calls = 0

        async def generate(self, request):
            validated_task_package(request)
            self.calls += 1
            self.started.set()
            if self.hold:
                await asyncio.Event().wait()
            return TransportReply(self.text, 7, 3, finish_reason="stop")

    reply = Reply()
    if getattr(request, "param", None) == "priced":
        controller = offline_qito(reply, provider="remote", model="remote-model", input_rate=0.001, output_rate=0.001)
    else:
        controller = offline_qito(reply, provider="fake", model="fake-model")
    monkeypatch.setattr(qito, "shared_controller", lambda: controller)
    yield reply
    assert reply.calls > 0, "Expected the in-memory transport to receive a request"


@pytest.fixture
def _clean(tmp_path, monkeypatch):
    config = tmp_path / "project" / "config"
    config.mkdir(parents=True)
    (config / "settings.yaml").write_text(
        "assessment:\n  mode: inactive\n")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(config.parent))
    yield
    gc.collect()


def make(tmp_path, *providers, cls=EvolutionAIClient, routes=None):
    router = cls(EVO, usage_db=tmp_path / "u.db", providers={p.name: p for p in providers})
    names = [p.name for p in providers]
    router.cfg["routes"] = routes or {t: names for t in ("root_cause", "hypothesis", "plan_review", "summarize", "codegen")}
    router.cfg["max_retries"] = 0
    return router


@pytest.mark.usefixtures("_clean")
def test_project_registered_on_leased_app(tmp_path):
    with make(tmp_path, Fake()) as client:
        assert client._central().projects.get("riftavyr_evolution").qito_adapter is not None


@pytest.mark.usefixtures("_clean")
def test_dispatch_uses_public_api(tmp_path, monkeypatch, offline_reply):
    seen = []
    original = api.execute_task

    async def spy(request, **kw):
        seen.append(request)
        return await original(request, **kw)

    monkeypatch.setattr(api, "execute_task", spy)
    with make(tmp_path, Fake()) as client:
        assert client.complete_text("hi").ok
        assert asyncio.run(client.acomplete_text("hi")).ok
    assert [r.project.project for r in seen] == ["riftavyr_evolution"] * 2


@pytest.mark.usefixtures("_clean")
def test_free_text(tmp_path, offline_reply):
    offline_reply.text = "plain words"
    with make(tmp_path, Fake(text="plain words")) as client:
        out = client.complete_text("say something")
    assert out.ok and out.text == "plain words" and out.parsed is None


@pytest.mark.usefixtures("_clean")
def test_operations_sync_and_async(tmp_path, offline_reply):
    fake = Fake()
    with make(tmp_path, fake) as client:
        for name in ("reason", "plan", "review_plan", "generate_code"):
            assert getattr(client, name)("x").ok
            assert asyncio.run(getattr(client, "a" + name)("x")).ok
        assert client.generate_structured("x", SCHEMA).parsed["summary"] == "ok"
    assert offline_reply.calls > 0


@pytest.mark.usefixtures("_clean")
def test_legacy_call_contract_with_offline_provider(tmp_path, offline_reply):
    offline = OfflineProvider("fake", {"kind": "offline", "model": "o", "local": True})
    offline_reply.text = offline.complete(build_request("root_cause", CTX, "diagnose"), 5)["text"]
    with make(tmp_path, offline, cls=ModelRouter) as router:
        out = router.call(build_request("root_cause", CTX, "diagnose"))
        assert out.ok and out.provider == "fake" and out.parsed["_grounding"]["supported"]
        assert router.ledger.compare_providers()
        assert [p.name for p in router.select("root_cause", "high")] == ["fake"]


@pytest.mark.usefixtures("_clean")
def test_schema_failure_is_reported(tmp_path, offline_reply):
    offline_reply.text = '{"other": 1}'
    with make(tmp_path, Fake(text='{"other": 1}')) as client:
        out = client.generate_structured("x", SCHEMA)
    assert not out.ok and out.schema_errors, out.error
    assert any("summary" in error for error in out.schema_errors)


@pytest.mark.usefixtures("_clean")
def test_provider_error_and_fallback(tmp_path, offline_reply, monkeypatch):
    async def boom(request):
        offline_reply.calls += 1
        raise RuntimeError("boom")

    monkeypatch.setattr(offline_reply, "generate", boom)
    with make(tmp_path, Fake("fake", fail=True)) as client:
        out = client.complete_text("x")
        assert not out.ok


@pytest.mark.usefixtures("_clean")
def test_provider_preference(tmp_path, offline_reply):
    with make(tmp_path, Fake("fake")) as client:
        assert client.complete_text("x", provider="fake", strict=True).provider == "fake"
        assert client.complete_text("x", model="fake-model", strict=True).provider == "fake"


@pytest.mark.usefixtures("_clean")
@pytest.mark.parametrize("offline_reply", ["priced"], indirect=True)
def test_external_provider_path(tmp_path, monkeypatch, offline_reply):
    remote = Fake("remote", local=False, cost_per_1k_in=0.001, cost_per_1k_out=0.001)
    with make(tmp_path, remote) as client:
        out = client.complete_text("x")
    assert out.ok and out.cost_usd > 0
    assert out.cost_usd == pytest.approx(0.00001)


@pytest.mark.usefixtures("_clean")
def test_qito_runs_exactly_once(tmp_path, offline_reply):
    with make(tmp_path, Fake()) as client:
        qito = client._central().qito._qito()
        calls, original = [], qito.optimize

        def spy(req):
            calls.append(req)
            return original(req)

        qito.optimize = spy
        assert client.complete_text("x").ok
    assert len(calls) == 1 and calls[0].application == "riftavyr_evolution"


@pytest.mark.usefixtures("_clean")
def test_usage_identity_and_request_tracking(tmp_path, monkeypatch, offline_reply):
    monkeypatch.setenv("RIFTAVYR_SCAN_ID", "scan-42")
    with make(tmp_path, Fake()) as client:
        assert client.complete_text("x", request_id="req-1").ok
        assert client.status("req-1").project == "riftavyr_evolution"
        assert client.usage_summary(run_id="scan-42")
        assert client.cancel("req-1") is False  # already finished


@pytest.mark.usefixtures("_clean")
def test_one_app_per_configuration(tmp_path):
    cfg_a = ModelRouter(EVO, usage_db=tmp_path / "a.db")
    cfg_b = ModelRouter(EVO, usage_db=tmp_path / "b.db")
    app = cfg_a._central()
    assert cfg_b._central() is app
    cfg_a.close()
    assert app.ready and cfg_b._central() is app
    cfg_b.close()
    cfg_b.close()
    assert not app.ready and not api._shared


@pytest.mark.usefixtures("_clean")
def test_unclosed_router_is_released(tmp_path):
    router = make(tmp_path, Fake())
    app = router._central()
    del router
    gc.collect()
    default_bridge().run(asyncio.sleep(0.2))
    assert not app.ready and not api._shared


@pytest.mark.usefixtures("_clean")
def test_concurrent_calls_keep_their_own_ledger(tmp_path, offline_reply):
    fake = Fake(delay=0.05)
    routers = []
    for i in range(2):
        r = EvolutionAIClient(EVO, usage_db=tmp_path / f"{i}.db", providers={"fake": fake})
        r.cfg["routes"] = {"summarize": ["fake"]}
        routers.append(r)
    assert routers[0]._central() is routers[1]._central()
    with ThreadPoolExecutor(8) as pool:
        assert all(o.ok for o in pool.map(lambda i: routers[i % 2].complete_text(f"p{i}"), range(8)))
    for r in routers:
        with sqlite3.connect(r.ledger.path) as db:
            assert db.execute("SELECT COUNT(*) FROM model_calls").fetchone()[0] == 4
        r.close()


@pytest.mark.usefixtures("_clean")
async def test_async_does_not_block_loop_and_cancels(tmp_path, offline_reply):
    offline_reply.hold = True
    with make(tmp_path, Fake(delay=0.5)) as client:
        task = asyncio.create_task(client.acomplete_text("x", request_id="slow"))
        assert await asyncio.to_thread(offline_reply.started.wait, 10), "Transport did not start"
        ticks = 0
        while ticks < 10:
            await asyncio.sleep(0.01)
            ticks += 1
        assert not task.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.usefixtures("_clean")
async def test_sync_call_inside_running_loop(tmp_path, offline_reply):
    with make(tmp_path, Fake()) as client:
        assert client.complete_text("x").ok


@pytest.mark.usefixtures("_clean")
def test_existing_callers_run(tmp_path, offline_reply):
    from evaluation.intel_bench import consistency, hallucination_rate
    from reasoning.planner import _review

    assert consistency(EVO)["consistent"]
    assert hallucination_rate(EVO)["unsupported_accepted"] == 0
    offline = OfflineProvider("fake", {"kind": "offline", "model": "o", "local": True})
    review_ctx = {"items": [{"id": "o1", "text": "k t: w"}], "evidence_ids": ["ev:1"]}
    offline_reply.text = offline.complete(build_request("plan_review", review_ctx, "x"), 5)["text"]
    with make(tmp_path, offline, cls=ModelRouter) as router:
        items = [{"opportunity_id": "o1", "kind": "k", "target": "t", "why": "w", "trace": {"evidence": ["ev:1"]}}]
        assert _review(router, items)["status"] == "reviewed"


@pytest.mark.usefixtures("_clean")
def test_concurrent_first_calls_take_one_lease(tmp_path):
    client = make(tmp_path, Fake())
    with ThreadPoolExecutor(8) as pool:
        apps = set(pool.map(lambda _: client._central(), range(8)))
    assert len(apps) == 1 and [e.refs for e in api._shared.values()] == [1]
    client.close()


# ============================================================================
# Merged from legacy tests/migrated_step3/test_step3_end_to_end.py
# ============================================================================
for entry__step3_end_to_end in (str(SRC), str(SRC / "riftavyr_evolution" / "python")):
    if entry__step3_end_to_end not in sys.path:
        sys.path.insert(0, entry__step3_end_to_end)

from ai.providers import Provider as Provider__step3_end_to_end  # noqa: E402
from integrations.ai_agent_client import EvolutionAIClient  # noqa: E402
from security_analyzer.ai.gateway import StructuredAIClient  # noqa: E402

from ai_agent.providers import transport  # noqa: E402
from security_analyzer.ai import gateway as ai_agent_client  # noqa: E402

CONN = {"litellm_id": "openai/test", "model": "test", "provider": "openai", "api_key": "k"}
SCHEMA__step3_end_to_end = {"type": "object", "required": ["a"], "properties": {"a": {"type": "integer"}}}


class Echo(Provider__step3_end_to_end):
    def __init__(self):
        super().__init__("echo", {"model": "echo-model", "local": True})
        self.prompts = []

    def complete(self, req, timeout):
        self.prompts.append(req.prompt)
        return {"text": '{"a": 1}', "tokens_in": 4, "tokens_out": 2}


@pytest.fixture
def sent(monkeypatch):
    monkeypatch.setenv("RIFTAVYR_LLM_API_KEY", "test-key")
    seen = {"provider": [], "qito": [], "original": []}

    async def completion(**kwargs):
        seen["provider"].append(kwargs["messages"])
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content='{"a": 1}'))],
                               usage=SimpleNamespace(prompt_tokens=5, completion_tokens=2),
                               _hidden_params={"response_cost": 0.01})

    from qito import configured_transport
    from qito.transport import TransportReply

    class _Transport:
        async def generate(self, request):
            seen["provider"].append(request.messages)
            return TransportReply('{"a": 1}', 5, 2, finish_reason="stop")

    monkeypatch.setattr(
        configured_transport, "OpenAICompatibleTransport",
        lambda config, credentials: _Transport(),
    )

    from qito.api import QITO

    original_optimize = QITO.optimize

    def optimize(self, request):
        seen["qito"].append(request.application)
        seen["original"].append(tuple(dict(message) for message in request.messages))
        return original_optimize(self, request)

    monkeypatch.setattr(transport, "acompletion", completion)
    monkeypatch.setattr(QITO, "optimize", optimize)
    return seen


def analyzer_call(tmp_path, user, output_schema=None):
    client = StructuredAIClient(CONN, budget_root=str(tmp_path))
    return asyncio.run(client.structured_completion_result(
        system="s", user=user, output_schema=output_schema))


def evolution_client(tmp_path, provider):
    client = EvolutionAIClient(EVO, usage_db=tmp_path / "u.db", providers={"meta": provider})
    client.cfg["routes"] = {"summarize": ["meta"]}
    return client


def test_security_analyzer_end_to_end(sent, tmp_path, monkeypatch):
    projects, schemas, original = [], [], ai_agent_client.complete_with_connection

    async def spy(conn, **kwargs):
        projects.append(kwargs["project"])
        schemas.append(kwargs.get("output_schema"))
        return await original(conn, **kwargs)

    monkeypatch.setattr(ai_agent_client, "complete_with_connection", spy)
    assert analyzer_call(tmp_path, "analyzer-evidence", SCHEMA__step3_end_to_end)["text"] == '{"a": 1}'
    assert projects == ["security_analyzer"] and schemas == [SCHEMA__step3_end_to_end]
    assert sent["qito"] == ["security_analyzer"]
    assert len(sent["provider"]) == 1
    assert sent["provider"]
    assert any("analyzer-evidence" in str(message) for message in sent["original"][0])


@pytest.mark.xfail(strict=False, reason='needs the tiktoken vocabulary download; the offline test sandbox cannot fetch it, so QITO cannot measure savings')
def test_evolution_end_to_end(sent, tmp_path):
    echo = Echo()
    with evolution_client(tmp_path, echo) as client:
        out = client.generate_structured("evolution-task", SCHEMA__step3_end_to_end)
        usage = client.usage_summary()
    assert out.ok and out.parsed["a"] == 1 and usage
    assert sent["qito"] == ["riftavyr_evolution"]
    assert echo.prompts and "qito://evidence/" in echo.prompts[0]


def test_concurrent_projects_stay_isolated(sent, tmp_path):
    echo = Echo()
    with evolution_client(tmp_path, echo) as client:
        with ThreadPoolExecutor(8) as pool:
            a = [pool.submit(analyzer_call, tmp_path, f"analyzer-{i}") for i in range(4)]
            e = [pool.submit(client.complete_text, f"evolution-{i}") for i in range(4)]
            assert all(f.result() for f in a) and all(f.result().ok for f in e)
        assert not any("analyzer-" in p for p in echo.prompts)
        assert sum("analyzer-" in str(m) for m in sent["provider"]) == 4
        assert sum("evolution-" in str(m) for m in sent["provider"]) == 4
        assert sent["qito"].count("security_analyzer") == 4
        assert sent["qito"].count("riftavyr_evolution") == 4
        assert client._central().projects.get("riftavyr_evolution") is not None
        # shutting down the global application leaves Evolution's leased application usable
        asyncio.run(api.shutdown())
        assert client.complete_text("after shutdown").ok


async def test_interactive_runs_on_its_own_backend():
    seen = {}

    async def backend(**kwargs):
        seen.update(kwargs)
        return "stream"

    api.register_backend("step3-interactive", backend, replace=True)
    out = await api.run_interactive("security_analyzer", backend="step3-interactive", session="s1", stream=True)
    assert out == "stream" and seen == {"session": "s1", "stream": True}


# ============================================================================
# Merged from legacy tests/migrated_step3/test_step3_regressions.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1]
SRC__step3_regressions = ROOT / "src"
for p in (str(SRC__step3_regressions), str(SRC__step3_regressions / "riftavyr_evolution" / "python")):
    if p not in sys.path:
        sys.path.insert(0, p)

from ai.providers import Provider  # noqa: E402
from integrations.ai_agent_client import EvolutionAIClient  # noqa: E402


class _Fake(Provider__step3_end_to_end):
    def __init__(self, name="fake", text="plain words"):
        super().__init__(name, {"model": f"{name}-model", "local": True})
        self.text = text

    def complete(self, req, timeout):
        return {"text": self.text, "tokens_in": 1, "tokens_out": 1}


def _make(tmp_path):
    router = EvolutionAIClient(SRC__step3_regressions / "riftavyr_evolution", usage_db=tmp_path / "u.db",
                                providers={"fake": _Fake()})
    router.cfg["routes"] = {t: ["fake"] for t in
                             ("root_cause", "hypothesis", "plan_review", "summarize", "codegen")}
    router.cfg["max_retries"] = 0
    return router


def test_free_text_with_empty_schema_is_not_forced_into_json(tmp_path, monkeypatch, offline_reply):
    """Regression for sync_router._ai_request: an empty ModelRequest.schema ({})
    must map to output_schema=None, not to a truthy empty-dict schema that makes
    the central verifier require a JSON object in free text."""
    offline_reply.text = "plain words"
    config = tmp_path / "project" / "config"
    config.mkdir(parents=True)
    (config / "settings.yaml").write_text("assessment:\n  mode: inactive\n")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(config.parent))
    with _make(tmp_path) as client:
        out = client.complete_text("say something")
    assert out.ok, out.error
    assert out.text == "plain words"
    assert out.parsed is None


def test_skill_registry_loads_every_packaged_skill_with_no_problems():
    """Regression for the 81-vs-71 skill-registry mismatch (MD Step 3.2): the
    central SkillRegistry must register every discoverable skill file across
    skill_search_dirs() (all categories, including internal ones), with zero
    unresolved problems."""
    from ai_agent.engine.agent_engine import skills as skill_loader
    from ai_agent.skills.registry import SkillRegistry

    seen = set()
    for root in skill_loader.skill_search_dirs():
        for path in sorted(root.glob("*/*.md")):
            if path.stem.lower() != "readme":
                seen.add(f"{path.parent.name}/{path.stem}")

    registry = SkillRegistry()
    loaded = registry.load_library()
    assert loaded == len(seen) > 0
    assert registry.problems == {}


def test_repo_root_settings_file_has_assessment_inactive():
    """The root settings file remains present and has the configured inactive assessment mode."""
    settings_path = ROOT / "config" / "settings.yaml"
    assert settings_path.is_file(), "config/settings.yaml must exist at the repo root"
    data = yaml.safe_load(settings_path.read_text(encoding="utf-8"))
    assert isinstance(data.get("assessment"), dict)
    assert data["assessment"].get("mode") == "inactive"


def test_openai_compat_provider_uses_transport_http_post(monkeypatch):
    """Verify a real QITO POST contract with an offline HTTP response."""
    import io
    import json
    import urllib.request

    import qito
    from ai_agent.integrations import completion
    from qito.runtime_config import AIExecutionSettings, APITransportSettings

    calls = []
    base = "https://unit.invalid/v1"

    def fake_open(request, *, timeout):
        assert request.get_method() == "POST"
        assert request.get_header("Authorization") == "Bearer offline-test"
        assert json.loads(request.data)["model"] == "openai/test"
        calls.append(request.full_url)
        return io.BytesIO(b'{"choices":[{"message":{"content":"hi"}}],"usage":{}}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_open)
    settings = AIExecutionSettings(
        enabled=True,
        transport="api",
        api=APITransportSettings(
            provider="openai", model="openai/test", base_url=base,
            api_key_env="RIFTAVYR_UNIT_TEST_KEY",
        ),
    )
    monkeypatch.setenv("RIFTAVYR_UNIT_TEST_KEY", "offline-test")
    controller = qito.QITO(ai_settings=settings)
    monkeypatch.setattr(qito, "shared_controller", lambda: controller)
    conn = completion.ConnectionSpec("openai", "openai/test", base, "offline-test")
    result = asyncio.run(completion.complete_text(
        conn, project="security_analyzer", prompt="hi", max_tokens=8, timeout_sec=5))
    assert result.text == "hi"
    assert calls == [base + "/chat/completions"]


@pytest.mark.usefixtures("_clean")
def test_legacy_hook_cost_is_not_counted_twice(tmp_path):
    from ai_agent.contracts.model_io import ModelRequest

    request = ModelRequest(task="summarize", system="s", prompt="x", schema={}, prompt_version="1")
    response = SimpleNamespace(
        usage=SimpleNamespace(input_tokens=7, output_tokens=3, cost_usd=0.025, cost_known=True),
        execution=SimpleNamespace(provider="fake", latency_ms=1.0, attempts=1),
        text="hello",
    )
    with make(tmp_path, Fake()) as client:
        client._central()
        policy = client._lease.resources[0]
        with client._bound(request, SimpleNamespace(request_id="ledger-test")) as recorded:
            policy.finish(
                client.providers["fake"],
                policy.request("ledger-test"),
                {
                    "cost": 0.025, "ok": True, "text": "hello", "tokens_in": 7,
                    "tokens_out": 3, "latency_ms": 1.0, "error": "", "schema_errors": [],
                },
            )
            assert recorded.is_set()
        client._success(request, response, recorded.is_set())
        assert client.ledger.spent() == pytest.approx(0.025)

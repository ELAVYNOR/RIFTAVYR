"""AI Agent step 3: lifecycle and provider routing.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/ai_agent/test_step2.py
- tests/ai_agent/test_step2_providers_routing.py
"""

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


import importlib  # noqa: E402
import re  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from ai_agent.config.loader import parse_config  # noqa: E402
from ai_agent.contracts.model_io import ModelRequest  # noqa: E402
from ai_agent.contracts.providers import ModelSpec, ProviderResult  # noqa: E402
from ai_agent.core.errors import ProviderError  # noqa: E402
from ai_agent.models.routing import rank  # noqa: E402
from ai_agent.providers import sync, transport  # noqa: E402

# ============================================================================
# Merged from legacy tests/ai_agent/test_step2.py
# ============================================================================
SRC = (Path(__file__).resolve().parents[1] / "src")
CFG = {"providers": [{"name": "p", "kind": "openai_compat", "base_url": "http://127.0.0.1:1/v1", "local": True}],
       "models": [{"model_id": "m", "provider": "p"}], "qito": {"enabled": False},
       "runtime": {"max_retries": 0}}

MOVED = [
    ("security_analyzer.core.ai_provider_registry", "ai_agent.models.provider_catalog"),
    ("security_analyzer.core.model_capabilities", "ai_agent.models.capabilities"),
    ("security_analyzer.core.model_price_overrides", "ai_agent.models.price_overrides"),
    ("security_analyzer.core.ai_response", "ai_agent.verification.response"),
    ("security_analyzer.core.ai_budget", "ai_agent.governance.ai_budget"),
    ("ai_agent.engine.agent_engine.report.pricing", "ai_agent.models.pricing"),
    ("security_analyzer.intelligence.specialist_profiles", "ai_agent.planning.specialist_profiles"),
    ("security_analyzer.intelligence.task_decomposer", "ai_agent.planning.task_decomposer"),
    ("security_analyzer.intelligence.task_planner", "ai_agent.planning.task_planner"),
]


@pytest.mark.parametrize("old,new", MOVED)
def test_old_path_aliases_new_module(old, new):
    assert importlib.import_module(old) is importlib.import_module(new)


def test_evolution_aliases():
    sys.path.insert(0, str(SRC / "riftavyr_evolution" / "python"))
    from ai import contracts, providers, router, usage  # noqa: F401

    assert contracts is importlib.import_module("ai_agent.contracts.model_io")
    assert usage is importlib.import_module("ai_agent.governance.ledger")


class Reply:
    status_code = 200

    def json(self):
        return {"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 1}}


def test_no_wire_calls_outside_ai_agent():
    pattern = re.compile(r"litellm\.acompletion\(|litellm\.completion\(|requests\.post\(endpoint")
    scoped = ["security_analyzer/intelligence", "security_analyzer/verification", "security_analyzer/core",
              "riftavyr_evolution/python/ai"]
    hits = [str(f) for d in scoped for f in (SRC / d).rglob("*.py") if pattern.search(f.read_text(encoding="utf-8"))]
    assert hits == []


def test_ai_agent_imports_no_project():
    pattern = re.compile(r"^\s*(from|import) (security_analyzer|riftavyr_evolution)\b", re.M)
    hits = [str(f) for f in (SRC / "ai_agent").rglob("*.py")
            if "tests" not in f.parts and pattern.search(f.read_text(encoding="utf-8"))]
    assert hits == []


# ============================================================================
# Merged from legacy tests/ai_agent/test_step2_providers_routing.py
# ============================================================================
class Response:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


class Flaky:
    calls = 0

    def __init__(self, spec, env):
        pass

    async def generate(self, request):
        Flaky.calls += 1
        if Flaky.calls == 1:
            raise ProviderError("http 503", retryable=True)
        return ProviderResult("ok", 2, 3, 0.0)

    async def health(self):
        return True

    async def aclose(self):
        pass


def request():
    return ModelRequest(task="summarize", system="s", prompt="p", schema={}, prompt_version="1",
                        context_ids=[], max_tokens=10, temperature=0.0, complexity="low")


def provider():
    return sync.OpenAICompatProvider("x", {"model": "m", "base_url": "https://api.example.com/v1"})


class Step2Tests(unittest.IsolatedAsyncioTestCase):
    def test_pinned_routes_are_parsed_and_validated(self):
        cfg = parse_config({
            "providers": [{"name": "a", "kind": "fake"}, {"name": "b", "kind": "fake"}],
            "models": [{"model_id": "a1", "provider": "a"}, {"model_id": "b1", "provider": "b"}],
            "routing": {"default": ["b", "a"], "pinned": ["a"]},
        })
        self.assertEqual(cfg.routing.pinned, ("a",))
        for pinned in (["missing"], ["a", "a"]):
            with self.assertRaises(Exception):  # noqa: B017
                parse_config({"providers": [{"name": "a", "kind": "fake"}],
                              "routing": {"pinned": pinned}})

    def test_low_complexity_quality_breaks_equal_cost_locality_ties(self):
        items = [("low", 1), ("high", 9)]
        ordered = rank(items, complexity="low", quality=lambda item: item[1],
                       cost=lambda item: 1.0, local=lambda item: False)
        self.assertEqual([name for name, _ in ordered], ["high", "low"])

    def test_model_spec_rejects_nonfinite_price(self):
        import math

        from ai_agent.core.errors import ContractValidationError

        with self.assertRaises(ContractValidationError):
            ModelSpec("m", "p", input_cost_per_1k=math.nan).validate()

    def test_sync_uses_canonical_transport(self):
        body = {"choices": [{"message": {"content": "{}"}}], "usage": {"prompt_tokens": 4, "completion_tokens": 1}}
        with mock.patch.object(transport, "http_post", return_value=Response(200, body)) as post:
            out = provider().complete(request(), 5)
        self.assertEqual((out["text"], out["tokens_in"], post.call_count), ("{}", 4, 1))

    def test_sync_error_classification(self):
        for status, retryable in ((503, True), (401, False)):
            with mock.patch.object(transport, "http_post", return_value=Response(status, {})):  # noqa: SIM117
                with self.assertRaises(sync.ProviderError) as ctx:
                    provider().complete(request(), 5)
            self.assertEqual((ctx.exception.retryable, ctx.exception.request_started), (retryable, True))

    def test_rank(self):
        items = [("a", 1, 3.0), ("b", 9, 9.0)]
        def order(c):
            return [i[0] for i in rank(items, complexity=c, quality=lambda i: i[1], cost=lambda i: i[2],
                                                      local=lambda i: False)]
        self.assertEqual((order("low"), order("high")), (["a", "b"], ["b", "a"]))


if __name__ == "__main__":
    unittest.main()

"""RIFTAVYR Evolution step 7: AI Agent integration and provider registration.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/riftavyr_evolution/test_step1_ai_agent_integration.py
- tests/riftavyr_evolution/test_step2_provider_registration.py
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


import importlib  # noqa: E402
import json  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

from ai.contracts import ModelRequest  # noqa: E402
from integrations.sync_router import EvolutionModelRouter  # noqa: E402

import riftavyr_evolution  # noqa: E402, F401
from ai_agent.providers.sync import Provider  # noqa: E402


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step1_ai_agent_integration.py
# ============================================================================
class FlakyJson(Provider):
    def __init__(self, name, text, cfg=None):
        super().__init__(
            name,
            {
                "model": f"{name}-m",
                "quality": 5,
                "context_tokens": 8000,
                **(cfg or {}),
            },
        )
        self.text = text
        self.calls = 0

    def complete(self, request, timeout):
        self.calls += 1
        return {
            "text": self.text,
            "tokens_in": 5,
            "tokens_out": 5,
        }


class EvolutionPublicAPITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "ai.json").write_text(
            json.dumps(
                {
                    "timeout_seconds": 5,
                    "max_retries": 1,
                    "backoff_seconds": 0.0,
                    "providers": {
                        name: {"kind": "offline", "model": name}
                        for name in ("bad", "good")
                    },
                    "routes": {
                        "summarize": ["bad", "good"],
                        "codegen": ["good"],
                    },
                }
            ),
            encoding="utf-8",
        )
        (self.root / "config" / "settings.yaml").write_text(
            "assessment:\n  mode: inactive\n",
            encoding="utf-8",
        )
        (self.root / "riftavyr.yaml").write_text("{}\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, task="summarize"):
        schema = {
            "type": "object",
            "required": ["summary"],
            "properties": {"summary": {"type": "string"}},
        }
        return ModelRequest(
            task=task,
            system="system",
            prompt='question\nCONTEXT_JSON:{"evidence_ids":["ev:1"]}',
            schema=schema,
            prompt_version="test-v1",
            context_ids=["ev:1"],
            max_tokens=50,
            complexity="high",
        )

    @pytest.fixture
    def configured_provider(self, monkeypatch, offline_qito):
        import qito

        class OfflineTransport:
            def __init__(self):
                self.requests = []
                self.replies = []

            async def generate(self, request):
                self.requests.append(request)
                reply = self.replies.pop(0)
                if isinstance(reply, Exception):
                    raise reply
                return qito.TransportReply(reply, 5, 5, model=request.model)

        self.transport = OfflineTransport()
        controller = offline_qito(self.transport, provider="good", model="good-m")
        monkeypatch.setattr(qito, "shared_controller", lambda: controller)

    @pytest.mark.usefixtures("configured_provider")
    def test_evolution_router_uses_public_api(self):
        bad = FlakyJson("bad", "not json")
        good = FlakyJson("good", "unused", {"quality": 1})
        router = EvolutionModelRouter(
            self.root,
            usage_db=self.root / "usage.db",
            providers={"bad": bad, "good": good},
        )
        self.addCleanup(router.close)
        self.transport.replies.extend([
            "not json",
            json.dumps({"summary": "ok", "evidence_refs": ["ev:1"]}),
        ])

        invalid = router.call(self.request())
        self.assertFalse(invalid.ok)
        self.assertTrue(invalid.error)
        self.assertEqual(len(self.transport.requests), 1)

        response = router.call(self.request())

        self.assertTrue(response.ok, response.error)
        self.assertEqual([r.provider for r in self.transport.requests], ["good", "good"])
        self.assertEqual((response.provider, bad.calls, good.calls), ("good", 0, 0))
        self.assertEqual(response.parsed["summary"], "ok")
        self.assertIn("_grounding", response.parsed)

    @pytest.mark.usefixtures("configured_provider")
    def test_retry_is_owned_by_central_ai_agent(self):
        from qito import TransportError

        provider = FlakyJson("good", "unused")
        self.transport.replies.extend([
            TransportError("503", retryable=True),
            json.dumps({"summary": "ok"}),
        ])
        router = EvolutionModelRouter(
            self.root,
            usage_db=self.root / "usage.db",
            providers={"good": provider},
        )
        self.addCleanup(router.close)

        response = router.call(self.request("codegen"))

        self.assertTrue(response.ok, response.error)
        self.assertEqual((len(self.transport.requests), response.attempts), (2, 2))
        self.assertEqual(provider.calls, 0)
        self.assertEqual(len({r.request_id for r in self.transport.requests}), 1)

    def test_unavailable_provider_returns_a_failure_response(self):
        class Down(FlakyJson):
            def available(self):
                return False

        router = EvolutionModelRouter(
            self.root,
            usage_db=self.root / "usage.db",
            providers={"good": Down("good", "{}")},
        )
        self.addCleanup(router.close)

        response = router.call(self.request("codegen"))

        self.assertFalse(response.ok)
        self.assertTrue(response.error)

    def test_selection_uses_central_routing_and_availability(self):
        class Down(FlakyJson):
            def available(self):
                return False

        router = EvolutionModelRouter(
            self.root,
            usage_db=self.root / "usage.db",
            providers={
                "bad": Down("bad", "{}"),
                "good": FlakyJson("good", "{}"),
            },
        )
        self.addCleanup(router.close)

        self.assertEqual([provider.name for provider in router.select("summarize", "high")], ["good"])

    def test_close_releases_shared_application_lease(self):
        provider = FlakyJson("good", json.dumps({"summary": "ok"}))
        router = EvolutionModelRouter(
            self.root,
            usage_db=self.root / "usage.db",
            providers={"good": provider},
        )
        router.call(self.request("codegen"))
        lease = router._lease
        self.assertIsNotNone(lease)

        router.close()

        self.assertIsNone(router._lease)
        with self.assertRaises(RuntimeError):
            router._central()

    def test_identical_router_keys_share_one_application(self):
        provider = FlakyJson("good", json.dumps({"summary": "ok"}))
        first = EvolutionModelRouter(self.root, usage_db=self.root / "first.db", providers={"good": provider})
        second = EvolutionModelRouter(self.root, usage_db=self.root / "second.db", providers={"good": provider})
        self.addCleanup(first.close)
        self.addCleanup(second.close)

        app = first._central()
        self.assertIs(second._central(), app)
        self.assertIs(first._lease._entry, second._lease._entry)

    def test_different_router_keys_do_not_share_app_and_close_independently(self):
        first_provider = FlakyJson("first", json.dumps({"summary": "first"}))
        second_provider = FlakyJson("second", json.dumps({"summary": "second"}))
        first = EvolutionModelRouter(self.root, providers={"first": first_provider})
        second = EvolutionModelRouter(self.root, providers={"second": second_provider})
        self.addCleanup(first.close)
        self.addCleanup(second.close)

        first_app, second_app = first._central(), second._central()
        self.assertIsNot(first_app, second_app)
        first.close()
        self.assertTrue(second_app.ready)
        second.close()
        self.assertFalse(second_app.ready)

    def test_evolution_callers_do_not_construct_central_apps(self):
        source = (Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution" / "python")
        offenders = [str(path) for path in source.rglob("*.py")
                     if "AIAgentApp(" in path.read_text(encoding="utf-8")]
        self.assertEqual(offenders, [])

    def test_central_sync_router_has_no_evolution_ownership(self):
        import ai_agent.models.sync_router as central_sync

        self.assertFalse(hasattr(central_sync, "ModelRouter"))
        self.assertFalse(hasattr(central_sync, "PROJECT"))
        self.assertFalse(hasattr(central_sync, "EvolutionPolicy"))


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step2_provider_registration.py
# ============================================================================
ROOT = (Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution" / "python")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class EvolutionProviderRegistrationTests(unittest.TestCase):
    def test_project_provider_kinds_do_not_mutate_ai_agent_registry(self):
        from ai_agent.providers import sync

        before = set(sync.KINDS)
        providers = importlib.import_module("ai.providers")
        self.assertEqual(set(sync.KINDS), before)
        self.assertNotIn("offline", sync.KINDS)
        self.assertNotIn("security_analyzer", sync.KINDS)
        self.assertTrue(callable(providers.build_evolution_provider))

    def test_evolution_owned_provider_kinds_resolve_explicitly(self):
        from ai.providers import (
            EvolutionOfflineProvider,
            SecurityAnalyzerProvider,
            build_evolution_provider,
        )

        offline = build_evolution_provider(
            "offline", {"kind": "offline", "model": "riftavyr-offline", "local": True}
        )
        shared = build_evolution_provider(
            "security_analyzer",
            {"kind": "security_analyzer", "model": "configured", "local": False,
             "project_root": str(ROOT.parents[1])},
        )
        self.assertIsInstance(offline, EvolutionOfflineProvider)
        self.assertIsInstance(shared, SecurityAnalyzerProvider)

    def test_configured_provider_kinds_construct_without_global_registration(self):
        from ai.providers import build_evolution_provider
        from integrations.sync_router import load_ai_config

        from ai_agent.providers.sync import KINDS

        before = set(KINDS)
        config = load_ai_config(ROOT.parent)
        built = {
            name: build_evolution_provider(
                name,
                {**spec, "project_root": str(ROOT.parents[1])},
            )
            for name, spec in config["providers"].items()
        }
        self.assertEqual(set(built), set(config["providers"]))
        self.assertEqual(set(KINDS), before)


if __name__ == "__main__":
    unittest.main()

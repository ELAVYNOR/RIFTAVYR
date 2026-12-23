"""RIFTAVYR Evolution step 5: Go orchestrator contract and Python-side lifecycle.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/evolution_legacy/test_phase1.py
- tests/riftavyr_evolution/test_step5.py
- tests/riftavyr_evolution/test_step6.py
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
import hashlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

# ============================================================================
# Merged from legacy tests/evolution_legacy/test_phase1.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src" / "riftavyr_evolution"


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step5.py
# ============================================================================
ROOT__step5 = (Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution")
sys.path.insert(0, str(ROOT__step5.parent))
sys.path.insert(0, str(ROOT__step5 / "python"))

from ai import providers  # noqa: E402
from ai.contracts import ModelRequest  # noqa: E402
from ai.router import ModelRouter  # noqa: E402
from bridge import analyzer_bridge as bridge  # noqa: E402
from continuous import evaluate  # noqa: E402
from memory.store import MemoryStore, cosine, hash_embed  # noqa: E402

from security_analyzer.core import easy_config  # noqa: E402
from security_analyzer.integrations import riftavyr_evolution as integration  # noqa: E402


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def local_runner(workspace, script, timeout):
    started = time.time()
    proc = subprocess.run(
        ["sh", "-c", script.replace("python3", sys.executable, 1)],
        cwd=workspace,
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "PYTHONPATH": str(ROOT__step5.parent) + os.pathsep + os.environ.get("PYTHONPATH", "")},
    )
    return {
        "exit_code": proc.returncode,
        "timed_out": False,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "duration_ms": int((time.time() - started) * 1000),
    }


@pytest.fixture
def local_pricing(request, monkeypatch, offline_qito):
    """Return usage from the test provider through the configured transport."""
    import qito
    from qito.transport import TransportReply, validated_task_package

    def connect(provider):
        class LocalPricing:
            async def generate(self, message):
                validated_task_package(message)
                data = provider.complete(message, message.timeout_sec)
                return TransportReply(
                    text=data["text"],
                    input_tokens=data["tokens_in"],
                    output_tokens=data["tokens_out"],
                    cost_usd=data.get("cost_usd"),
                    finish_reason="stop",
                )

        controller = offline_qito(LocalPricing(), provider=provider.name, model=provider.model)
        monkeypatch.setattr(qito, "shared_controller", lambda: controller)

    monkeypatch.setattr(request.instance, "connect_pricing", connect, raising=False)


class Step5Test(unittest.TestCase):
    def test_probe_transport_reads_result_file(self):
        tree = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        for name in ("python", "knowledge", "contracts"):
            if (ROOT__step5 / name).is_dir():
                shutil.copytree(ROOT__step5 / name, tree / name, ignore=shutil.ignore_patterns("__pycache__"))
        inputs = {"cases": [], "diagnoses": [], "expected": [], "cutoffs": {}}
        out = evaluate.probe(tree, inputs, local_runner, 1)
        self.assertEqual(out["errors"], 0)
        self.assertIn("duration_ms", out)

    def test_probe_failure_is_reported(self):
        def runner(workspace, script, timeout):
            return {"exit_code": 0, "timed_out": False, "stdout": "", "stderr": "", "duration_ms": 1}

        with self.assertRaises(RuntimeError):
            evaluate.probe(Path(tempfile.mkdtemp()), {"cases": [], "diagnoses": [], "expected": []}, runner, 1)

    def test_local_provider_unavailable_without_runtime(self):
        cfg = {
            "kind": "openai_compat",
            "base_url": "http://127.0.0.1:9/v1",
            "model": "m",
            "local": True,
            "health_timeout_seconds": 0.2,
        }
        self.assertFalse(providers.build_evolution_provider("l", cfg).available())

    def test_local_provider_checks_model_name(self):
        cfg = {"kind": "openai_compat", "base_url": "http://127.0.0.1:11434/v1", "model": "want", "local": True}
        provider = providers.build_evolution_provider("l", cfg)

        class Response:
            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self.body

        body = json.dumps({"data": [{"id": "other"}]}).encode()
        with mock.patch("urllib.request.urlopen", return_value=Response(body)):
            self.assertFalse(provider.available())
        provider = providers.build_evolution_provider("l", cfg)
        body = json.dumps({"data": [{"id": "want"}]}).encode()
        with mock.patch("urllib.request.urlopen", return_value=Response(body)):
            self.assertTrue(provider.available())

    def test_offline_provider_refuses_codegen(self):
        provider = providers.build_evolution_provider("o", {"kind": "offline", "model": "x", "local": True})
        request = ModelRequest(task="codegen", system="s", prompt="p", schema={}, prompt_version="1")
        with self.assertRaises(providers.ProviderError):
            provider.complete(request, 1)

    def test_worker_environment_forwards_only_selected_ai_credential(self):
        source = {
            "PATH": "/usr/bin",
            "HOME": "/home/test",
            "META_API_KEY": "selected",
            "OPENAI_API_KEY": "unselected",
            "HTTP_PROXY": "http://proxy.invalid",
        }
        connection = {"provider": "meta", "key": "selected"}
        with (
            mock.patch.object(easy_config, "load", return_value={"ai": {}}),
            mock.patch.object(easy_config, "resolve_ai", return_value=(connection, "model=test")),
        ):
            env = integration.worker_environment(
                Path("/project"),
                source,
                scan_id="scan-1",
                budget_db_path=Path("/project/output/scan-1/ai_budget.sqlite3"),
            )
        self.assertEqual(
            env,
            {
                "PATH": "/usr/bin",
                "HOME": "/home/test",
                "RIFTAVYR_PROJECT_ROOT": "/project",
                "RIFTAVYR_SCAN_ID": "scan-1",
                "RIFTAVYR_AI_BUDGET_DB": "/project/output/scan-1/ai_budget.sqlite3",
                "META_API_KEY": "selected",
            },
        )

    def test_shared_provider_reuses_configured_ai_and_qito_task(self):
        connection = {
            "provider": "openrouter",
            "model": "test-model",
            "litellm_id": "openrouter/test-model",
            "key": "selected",
            "base_url": "https://openrouter.ai/api/v1",
        }
        calls = []

        class FakeClient:
            def __init__(self, _connection, *, timeout, max_tokens, budget_root=None):
                self.timeout = timeout
                self.max_tokens = max_tokens
                self.budget_root = budget_root

            async def structured_completion_result(self, **kwargs):
                calls.append(kwargs)
                return {"text": '{"hypotheses":[]}', "tokens_in": 12, "tokens_out": 4, "cost_usd": 0.001}

        provider = providers.SecurityAnalyzerProvider(
            "security_analyzer",
            {"model": "configured", "project_root": "/project", "local": False},
        )
        request = ModelRequest(
            task="hypothesis", system="system", prompt="prompt", schema={}, prompt_version="1"
        )
        with (
            mock.patch.object(easy_config, "load", return_value={"ai": {"max_budget_usd": 3.0}}),
            mock.patch.object(easy_config, "resolve_ai", return_value=(connection, "model=test")),
            mock.patch(
                "security_analyzer.ai.gateway.StructuredAIClient",
                FakeClient,
            ),
        ):
            result = provider.complete(request, 2.0)
        self.assertEqual(result["tokens_in"], 12)
        self.assertEqual(result["cost_usd"], 0.001)
        self.assertEqual(calls[0]["task_type"], "business_logic")
        self.assertFalse(hasattr(provider, "max_budget_usd"))
        async def call_inside_running_loop():
            with self.assertRaises(providers.ProviderError):
                provider.complete(request, 2.0)

        with (
            mock.patch.object(easy_config, "load", return_value={"ai": {"max_budget_usd": 3.0}}),
            mock.patch.object(easy_config, "resolve_ai", return_value=(connection, "model=test")),
        ):
            asyncio.run(call_inside_running_loop())

    def test_shared_provider_is_selected_first_when_external_ai_is_disabled(self):
        with tempfile.TemporaryDirectory() as temporary:
            router = ModelRouter(ROOT__step5, usage_db=Path(temporary) / "usage.db")
            shared = router.providers["security_analyzer"]
            with (
                mock.patch.object(shared, "available", return_value=True),
                mock.patch.object(router.providers["local_llm"], "available", return_value=False),
                mock.patch.object(router.providers["offline"], "available", return_value=True),
            ):
                selected = router.select("summarize", "low")
        self.assertIs(selected[0], shared)

    @pytest.mark.usefixtures("local_pricing")
    def test_unpriced_shared_provider_executes_and_is_reported_without_cost(self):
        class UnpricedProvider(providers.Provider):
            def complete(self, request, timeout):
                return {"text": '{"summary":"ok","evidence_refs":[]}', "tokens_in": 10, "tokens_out": 4}

        with tempfile.TemporaryDirectory() as temporary:
            provider = UnpricedProvider(
                "security_analyzer",
                {"kind": "security_analyzer", "model": "unpriced", "local": False},
            )
            router = ModelRouter(
                ROOT__step5,
                usage_db=Path(temporary) / "usage.db",
                providers={"security_analyzer": provider},
            )
            request = ModelRequest(
                task="summarize",
                system="system",
                prompt="prompt",
                schema={},
                prompt_version="1",
            )
            self.addCleanup(router.close)
            self.connect_pricing(router.providers["security_analyzer"])
            response = router.call(request)
            self.assertTrue(response.ok, response.error)
            self.assertEqual(response.cost_usd, 0.0)
            self.assertFalse(provider.cost_unavailable)
            self.assertEqual(router.select("summarize", "low"), [provider])

    @pytest.mark.usefixtures("local_pricing")
    def test_shared_provider_reported_cost_is_used_by_router(self):
        class PricedProvider(providers.Provider):
            def complete(self, request, timeout):
                return {
                    "text": '{"summary":"ok","evidence_refs":[]}',
                    "tokens_in": 10,
                    "tokens_out": 4,
                    "cost_usd": 0.025,
                }

        with tempfile.TemporaryDirectory() as temporary:
            router = ModelRouter(
                ROOT__step5,
                usage_db=Path(temporary) / "usage.db",
                providers={
                    "security_analyzer": PricedProvider(
                        "security_analyzer",
                        {"kind": "security_analyzer", "model": "priced", "local": False},
                    )
                },
            )
            request = ModelRequest(
                task="summarize",
                system="system",
                prompt="prompt",
                schema={},
                prompt_version="1",
            )
            self.addCleanup(router.close)
            self.connect_pricing(router.providers["security_analyzer"])
            response = router.call(request)
            self.assertTrue(response.ok)
            self.assertEqual(response.cost_usd, 0.025)
            self.assertEqual(router.ledger.spent(router.started), 0.025)

    def test_apply_requires_persisted_matching_approval(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        analyzer = tmp / "an"
        analyzer.mkdir()
        cfg = {"analyzer_path": analyzer, "artifact_dir": "arts"}
        approvals = tmp / "approvals"
        approvals.mkdir()
        artifacts = {"thresholds": {"*": 0.7}}
        approval = {
            "approval_id": "a1",
            "approved_by": "op",
            "artifact_hashes": {"thresholds": sha(artifacts["thresholds"])},
        }
        with self.assertRaises(ValueError):
            bridge.apply_artifacts(artifacts, cfg, approval, approvals)
        (approvals / "a1.json").write_text(json.dumps(approval))
        written = bridge.apply_artifacts(artifacts, cfg, approval, approvals)
        self.assertEqual(len(written), 1)
        with self.assertRaises(ValueError):
            bridge.apply_artifacts({"thresholds": {"*": 0.1}}, cfg, approval, approvals)
        with self.assertRaises(ValueError):
            bridge.apply_artifacts(
                {"stage_order": {}},
                cfg,
                {**approval, "artifact_hashes": {"stage_order": sha({})}},
                approvals,
            )

    def test_apply_rejects_missing_or_unsafe_approval(self):
        with self.assertRaises(ValueError):
            bridge.apply_artifacts({"rules": {}}, {"analyzer_path": Path(tempfile.mkdtemp())}, None)
        approval = {"approval_id": "../outside", "approved_by": "op", "artifact_hashes": {}}
        with self.assertRaises(ValueError):
            bridge.verify_approval({}, approval, Path(tempfile.mkdtemp()))

    def test_apply_rejects_symlinked_approval(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        approvals = tmp / "approvals"
        approvals.mkdir()
        outside = tmp / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        (approvals / "a1.json").symlink_to(outside)
        approval = {"approval_id": "a1", "approved_by": "op", "artifact_hashes": {}}
        with self.assertRaises(ValueError):
            bridge.verify_approval({}, approval, approvals)

    def test_memory_reports_similarity_kind_and_dimension_safety(self):
        self.assertEqual(cosine([1.0, 0.0], [1.0]), 0.0)
        store = MemoryStore(Path(tempfile.mkdtemp()) / "m.db")
        store.remember("failure_pattern", "blind injection stage timeout too short", cause="timing_too_short", confidence=0.8)
        hit = store.search("stage timeout blind injection", limit=1)
        self.assertEqual(hit[0]["similarity_kind"], "lexical")
        self.assertEqual(hash_embed.kind, "lexical")


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step6.py
# ============================================================================
sys.path.insert(0, str(ROOT__step5 / "python"))
sys.path.insert(0, str(ROOT__step5.parent))

from continuous import dataset  # noqa: E402
from evolution import validator  # noqa: E402


class Step6Test(unittest.TestCase):
    def tempdir(self):
        path = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, path, ignore_errors=True)
        return path

    def ground_truth(self, target_id="app.test"):
        return {
            "schema_version": "ground-truth-v1",
            "target_id": target_id,
            "entries": [],
            "traps": [],
            "clean_locations": [],
        }

    def test_exact_allowlist_does_not_expand_to_scope_domains(self):
        tmp = self.tempdir()
        scope_dir = tmp / "config"
        scope_dir.mkdir()
        (scope_dir / "scope.yaml").write_text(
            "allowed_domains: [example.com]\ninclude_subdomains: true\n"
            "allowed_schemes: [https]\nallowed_ports: [443]\n",
            encoding="utf-8",
        )
        cfg = {"analyzer_path": tmp, "allowed_targets": []}
        self.assertFalse(bridge.target_allowed("https://app.example.com/", cfg))
        self.assertEqual(
            bridge.status({**cfg, "scan_command": ["true"]})["target_policy"],
            "exact_allowlist",
        )
        cfg["allowed_targets"] = ["https://example.com/"]
        self.assertTrue(bridge.target_allowed("https://example.com/", cfg))
        self.assertFalse(bridge.target_allowed("https://app.example.com/", cfg))

    def test_generated_configs_preserve_exact_targets_and_disable_scheduled_scans(self):
        source = ROOT__step5
        root = self.tempdir()
        cfg = {"max_cycles_per_day": 17}
        generated = integration.generated_configs(source, root, cfg)
        bridge_cfg = json.loads(generated["config/bridge.json"])
        continuous_cfg = json.loads(generated["config/continuous.json"])
        source_bridge = json.loads((source / "config/bridge.json").read_text(encoding="utf-8"))
        self.assertEqual(bridge_cfg["allowed_targets"], source_bridge["allowed_targets"])
        self.assertEqual(bridge_cfg["analyzer_dir"], str(root))
        self.assertFalse(continuous_cfg["scan_targets"])
        self.assertEqual(continuous_cfg["max_cycles_per_day"], 17)

    def test_duplicate_settings_keys_fail_closed(self):
        root = self.tempdir()
        (root / "config").mkdir()
        (root / "config/settings.yaml").write_text(
            "riftavyr_evolution:\n  enabled: true\n  enabled: false\n",
            encoding="utf-8",
        )
        with self.assertRaises(integration.Disabled):
            integration.load_config(root)

    def test_zero_discovered_tests_are_not_accepted(self):
        workspace = self.tempdir()
        (workspace / "tests").mkdir()

        def runner(_workspace, script, _timeout):
            output = "Ran 0 tests in 0.000s\n\nOK\n" if "unittest discover" in script else ""
            return {"exit_code": 0, "timed_out": False, "stdout": output, "stderr": "", "duration_ms": 1}

        result = validator.run_checks(workspace, runner)
        self.assertFalse(result["python_unit_and_integration"]["passed"])
        self.assertIn("zero tests discovered", result["python_unit_and_integration"]["output"])

    def test_nonzero_discovered_tests_can_pass(self):
        workspace = self.tempdir()
        (workspace / "tests").mkdir()

        def runner(_workspace, script, _timeout):
            output = "Ran 2 tests in 0.001s\n\nOK\n" if "unittest discover" in script else ""
            return {"exit_code": 0, "timed_out": False, "stdout": output, "stderr": "", "duration_ms": 1}

        result = validator.run_checks(workspace, runner)
        self.assertTrue(result["python_unit_and_integration"]["passed"])

    def test_submit_truth_writes_validated_ground_truth_atomically(self):
        inbox = self.tempdir() / "inbox"
        truth = self.ground_truth()
        written = dataset.submit_truth(inbox, truth)
        self.assertEqual(written, inbox / "truth" / "app.test.json")
        self.assertEqual(json.loads(written.read_text(encoding="utf-8")), truth)
        with self.assertRaises(ValueError):
            dataset.submit_truth(inbox, self.ground_truth("../outside"))

    def test_submit_truth_rejects_symlinked_destination_directory(self):
        root = self.tempdir()
        inbox = root / "inbox"
        inbox.mkdir()
        outside = root / "outside"
        outside.mkdir()
        (inbox / "truth").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            dataset.submit_truth(inbox, self.ground_truth())


if __name__ == "__main__":
    unittest.main()

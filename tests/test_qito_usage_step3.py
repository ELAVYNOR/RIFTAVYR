from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from qito.api import QITO
from qito.config import QitoSettings
from qito.configured_transport import OpenAICompatibleTransport
from qito.contracts import QitoMode, QitoRequest
from qito.credentials import CredentialResolver
from qito.engine import QitoEngine
from qito.executor import ExecutionRequest, ExecutionResult, NativeCall, NativeUsage
from qito.governance import record_usage, usage_breakdown, usage_totals
from qito.policies import QitoConfig
from qito.runtime_config import AIExecutionSettings, APITransportSettings, load_ai_execution_settings
from qito.task_package.serializer import build_task_package, serialize_json
from qito.transport import TransportChunk, TransportError, TransportReply, TransportRequest
from qito.usage import normalized_usage, parse_compatible_usage, price_usage


def settings(**kwargs):
    return AIExecutionSettings(enabled=True, transport="api", api=APITransportSettings(
        provider="openai", model="test-model", base_url="https://api.example.test/v1",
        api_key_env="TEST_KEY", **kwargs))


def request_package():
    package = build_task_package(request_id="one", conversation_id="conversation",
                                 instruction="Say hello", messages=({"role": "user", "content": "Say hello"},),
                                 transport="api", provider="openai", model="test-model")
    return TransportRequest("openai", "test-model", package.messages, request_id="one",
                            task_package=package, serialized_package=serialize_json(package))


class UsageParsingTests(unittest.TestCase):
    def test_cache_counts_are_part_of_provider_input(self):
        usage = parse_compatible_usage({"prompt_tokens": 100, "completion_tokens": 20,
                                        "prompt_tokens_details": {"cached_tokens": 80}})
        self.assertEqual(usage.input_tokens, 100)
        self.assertEqual(usage.cached_input_tokens, 80)
        self.assertEqual(usage.uncached_input_tokens, 20)
        self.assertEqual(price_usage(usage, 2.0, 3.0, 0.5), (0.14, "estimated_cached_rates"))

    def test_absence_zero_and_malformed_metadata(self):
        self.assertIsNone(parse_compatible_usage({}).cached_input_tokens)
        self.assertEqual(parse_compatible_usage({"prompt_tokens": 10,
                                                "prompt_cache_hit_tokens": 0}).cached_input_tokens, 0)
        self.assertIsNone(normalized_usage(10, 1, 11).cached_input_tokens)
        self.assertIsNone(normalized_usage(True, 1.5, -1, float("nan")).input_tokens)
        self.assertIsNone(normalized_usage(10, 1, 0, float("inf")).cost_usd)
        self.assertEqual(price_usage(normalized_usage(10, 2), None, None), (None, "unknown"))

    def test_reported_cost_wins_over_estimate(self):
        usage = parse_compatible_usage({"prompt_tokens": 20, "completion_tokens": 1, "cost": 0.02}, "openrouter")
        self.assertEqual(price_usage(usage, 2, 3, 1), (0.02, "provider_reported"))
        self.assertIsNone(parse_compatible_usage({"cost": 0.02}, "custom").cost_usd)
        self.assertEqual(price_usage(normalized_usage(100, 20, 80), 2, 3), (0.26, "estimated_standard_rates"))

    def test_sse_snapshots_are_not_added_together(self):
        first = normalized_usage(100, 2, 40)
        final = first.merge(normalized_usage(None, 5, None, 0.03))
        self.assertEqual((final.input_tokens, final.output_tokens, final.cached_input_tokens, final.cost_usd),
                         (100, 5, 40, 0.03))


class TransportUsageTests(unittest.IsolatedAsyncioTestCase):
    async def test_sync_transport_preserves_provider_model_and_cached_usage(self):
        cfg = settings()
        driver = OpenAICompatibleTransport(cfg, CredentialResolver(cfg, {"TEST_KEY": "fake-key"}))
        payload = {"model": "served-model", "choices": [{"message": {"content": "Hello"},
                   "finish_reason": "stop"}], "usage": {"prompt_tokens": 40, "completion_tokens": 3,
                    "prompt_tokens_details": {"cached_tokens": 30}, "cost_usd": 0.001}}

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps(payload).encode()

        with patch("qito.configured_transport.urllib.request.urlopen", return_value=Response()) as call:
            reply = await driver.generate(request_package())
        self.assertEqual((reply.text, reply.model, reply.input_tokens, reply.output_tokens,
                          reply.cached_input_tokens, reply.cost_usd), ("Hello", "served-model", 40, 3, 30, 0.001))
        body = json.loads(call.call_args.args[0].data)
        self.assertEqual(body["messages"], [{"role": "user", "content": "Say hello"}])

    async def test_stream_transport_exposes_final_usage(self):
        cfg = settings()
        events = [
            {"model": "served-model", "choices": [{"delta": {"content": "Hello"}}]},
            {"choices": [], "usage": {"prompt_tokens": 70, "completion_tokens": 2,
                                      "prompt_tokens_details": {"cached_tokens": 60}, "cost_usd": 0.002}},
        ]
        data = "".join("data: " + json.dumps(e) + "\n\n" for e in events) + "data: [DONE]\n\n"

        def handler(req):
            body = json.loads(req.content)
            self.assertEqual(body["stream_options"], {"include_usage": True})
            return httpx.Response(200, content=data.encode(), headers={"content-type": "text/event-stream"})

        driver = OpenAICompatibleTransport(cfg, CredentialResolver(cfg, {"TEST_KEY": "fake-key"}),
                                           http_transport=httpx.MockTransport(handler))
        chunks = [chunk async for chunk in driver.stream(request_package())]
        self.assertEqual("".join(c.text for c in chunks), "Hello")
        self.assertEqual(chunks[0].model, "served-model")
        self.assertEqual((chunks[-1].input_tokens, chunks[-1].output_tokens,
                          chunks[-1].cached_input_tokens, chunks[-1].cost_usd), (70, 2, 60, 0.002))


class LedgerTests(unittest.TestCase):
    def test_legacy_migration_and_idempotent_costs(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "usage.db"
            with sqlite3.connect(path) as conn:
                conn.execute("CREATE TABLE ai_usage_events(scan_id TEXT, request_id TEXT, cost_usd REAL,"
                             "PRIMARY KEY(scan_id, request_id))")
                conn.execute("INSERT INTO ai_usage_events VALUES ('a','legacy',0.01)")
            kw = dict(root=root, db_path=path, scan_id="a")
            self.assertTrue(record_usage(0.02, request_id="one", input_tokens=100, output_tokens=10,
                                         cached_input_tokens=60, cost_source="provider_reported", **kw))
            self.assertFalse(record_usage(0.02, request_id="one", **kw))
            record_usage(0.03, request_id="two", input_tokens=70, output_tokens=5,
                         cached_input_tokens=0, cost_source="estimated_standard_rates",
                         attempt_number=2, task_type="summarize", **kw)
            record_usage(0, request_id="three", cost_known=False, attempt_number=3, **kw)
            row = usage_breakdown(**kw)
            self.assertEqual(row["calls"], 4)
            self.assertAlmostEqual(row["reported_cost_usd"], 0.02)
            self.assertAlmostEqual(row["estimated_cost_usd"], 0.03)
            self.assertAlmostEqual(row["legacy_cost_usd"], 0.01)
            self.assertAlmostEqual(row["recorded_cost_usd"], 0.06)
            self.assertEqual((row["cached_input_tokens"], row["uncached_input_tokens"]), (60, 110))
            self.assertEqual(row["unknown_cache_calls"], 2)
            self.assertEqual(row["retry_calls"], 2)
            self.assertEqual(row["retry_unknown_cost_calls"], 1)
            self.assertEqual(row["summarization_calls"], 1)
            self.assertAlmostEqual(row["summarization_recorded_cost_usd"], 0.03)
            self.assertEqual(usage_totals(**kw)["calls"], 4)
            self.assertEqual(usage_breakdown(root=root, db_path=path, scan_id="b")["calls"], 0)

    def test_pricing_fields_are_optional_and_loaded_from_authoritative_settings(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "settings.yaml"
            path.write_text("ai:\n  api:\n    input_cost_per_1k: 2\n"
                            "    output_cost_per_1k: 3\n    cached_input_cost_per_1k: 0.5\n")
            cfg = load_ai_execution_settings(path, environ={})
            self.assertEqual(cfg.api.cached_input_cost_per_1k, 0.5)
            self.assertIsNone(APITransportSettings().input_cost_per_1k)


class ExecutionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "usage.db"

    def controller(self, transport):
        qito = QITO(ai_settings=settings(input_cost_per_1k=2, output_cost_per_1k=3,
                                         cached_input_cost_per_1k=0.5))
        qito._transports.register("openai", transport, models=("test-model",))
        qito._configured_transport_ready = True
        self.addAsyncCleanup(qito.aclose)
        return qito

    def request(self, scan="a", content="hello", conversation="conversation", **kw):
        return ExecutionRequest(QitoRequest(application="sample", messages=[{"role": "user", "content": content}],
                                            model="test-model", provider="openai", request_id="same-id",
                                            conversation_id=conversation),
                                project="sample", scan_id=scan, project_root=self.root, db_path=self.db, **kw)

    async def test_retry_and_response_accounting(self):
        class Transport:
            def __init__(self):
                self.calls = []

            async def generate(self, request):
                self.calls.append(request)
                if len(self.calls) == 1:
                    raise TransportError("temporary", retryable=True)
                return TransportReply("Hello", 100, 20, cached_input_tokens=80)

        driver = Transport()
        qito = self.controller(driver)
        result = await qito.execute(self.request(max_retries=1))
        self.assertEqual(result.response_original, "Hello")
        self.assertEqual(result.conversation_id, "conversation")
        self.assertEqual(result.usage_details["cost_source"], "estimated_cached_rates")
        self.assertEqual(result.usage_details["uncached_input_tokens"], 20)
        self.assertEqual(result.cost_usd, 0.14)
        self.assertEqual(result.usage_details["original_input_estimate"], result.optimization.original_tokens)
        self.assertIn("dispatched_input_estimate", result.usage_details)
        self.assertEqual(driver.calls[0].serialized_package, driver.calls[1].serialized_package)
        ledger = usage_breakdown(root=self.root, scan_id="a", db_path=self.db)
        self.assertEqual(ledger["calls"], 2)
        self.assertEqual(ledger["retry_calls"], 1)
        self.assertEqual(ledger["unknown_cost_calls"], 1)
        self.assertAlmostEqual(ledger["estimated_cost_usd"], 0.14)
        self.assertEqual(qito.engine_for("sample").telemetry.to_record()["execution_usage"]["openai"]["calls"], 2)

    async def test_stream_merges_metadata_and_keeps_response_text(self):
        class Transport:
            async def stream(self, request):
                yield TransportChunk(text="Hello ", input_tokens=100, output_tokens=1, cached_input_tokens=40)
                yield TransportChunk(text="world", output_tokens=3)
                yield TransportChunk(cost_usd=0.002, finish_reason="stop")

        qito = self.controller(Transport())
        stream = qito.stream(self.request())
        items = [item async for item in stream]
        self.assertEqual("".join(item.text for item in items), "Hello world")
        result = stream.result
        self.assertIsInstance(result, ExecutionResult)
        self.assertEqual(result.response_original, "Hello world")
        self.assertEqual((result.input_tokens, result.output_tokens, result.cost_usd), (100, 3, 0.002))
        self.assertEqual(result.usage_details["cached_input_tokens"], 40)
        self.assertEqual(result.usage_details["cost_source"], "provider_reported")
        self.assertEqual(usage_breakdown(root=self.root, scan_id="a", db_path=self.db)["calls"], 1)

    async def test_failed_execution_does_not_reuse_other_conversation_package(self):
        class Transport:
            def __init__(self):
                self.calls = []

            async def generate(self, request):
                self.calls.append(request)
                if len(self.calls) == 1:
                    raise TransportError("temporary")
                return TransportReply("Hello")

        driver = Transport()
        qito = self.controller(driver)
        with self.assertRaises(Exception):  # noqa: B017
            await qito.execute(self.request(scan="a", content="first request", conversation="first"))
        reply = await qito.execute(self.request(scan="b", content="second request", conversation="second"))
        self.assertEqual(driver.calls[0].task_package.conversation_id, "first")
        self.assertEqual(driver.calls[1].task_package.conversation_id, "second")
        self.assertEqual(reply.conversation_id, "second")
        self.assertIn("second request", str(driver.calls[1].messages))
        self.assertNotIn("first request", str(driver.calls[1].messages))
        self.assertIsNone(reply.cost_usd)

    async def test_compactor_usage_is_attributed_without_changing_callback(self):
        engine = QitoEngine()
        kw = dict(root=self.root, scan_id="a", db_path=self.db)

        async def compactor(session, **kwargs):
            self.assertEqual(session, "existing session")
            self.assertEqual(kwargs["instructions"], "Keep instructions")
            record_usage(0.02, input_tokens=20, output_tokens=2, request_id="summary", **kw)
            return True

        self.assertTrue(await engine.compact_session("existing session", model="test-model",
                                                     instructions="Keep instructions", compactor=compactor))
        record_usage(0.01, request_id="ordinary", **kw)
        row = usage_breakdown(**kw)
        self.assertEqual(row["summarization_calls"], 1)
        self.assertEqual(row["summarization_recorded_cost_usd"], 0.02)
        self.assertAlmostEqual(row["recorded_cost_usd"], 0.03)

    async def test_partial_stream_failure_retains_usage_without_retrying_text(self):
        class Transport:
            async def stream(self, request):
                yield TransportChunk(text="partial", input_tokens=30, output_tokens=2,
                                     cached_input_tokens=10, cost_usd=0.001)
                raise TransportError("disconnected", retryable=True)

        qito = self.controller(Transport())
        stream = qito.stream(self.request(max_retries=1))
        got = []
        with self.assertRaises(Exception):  # noqa: B017
            async for chunk in stream:
                got.append(chunk.text)
        self.assertEqual(got, ["partial"])
        self.assertIsNone(stream.result)
        row = usage_breakdown(root=self.root, scan_id="a", db_path=self.db)
        self.assertEqual(row["calls"], 1)
        self.assertEqual(row["cached_input_tokens"], 10)
        self.assertEqual(row["reported_cost_usd"], 0.001)

    async def test_native_stream_merges_partial_usage(self):
        qito = QITO(ai_settings=AIExecutionSettings())
        self.addAsyncCleanup(qito.aclose)
        meta = NativeCall("sample", provider="openai", model="test-model", task_type="summarize",
                          request_id="native", project_root=self.root, scan_id="a", db_path=self.db)

        async def events():
            yield NativeUsage(70, None, None, cached_input_tokens=50)
            yield NativeUsage(None, 4, 0.001)

        got = [x async for x in qito._executor.stream_native(meta, events, lambda x: x)]
        self.assertEqual(len(got), 2)
        row = usage_breakdown(root=self.root, scan_id="a", db_path=self.db)
        self.assertEqual((row["recorded_input_tokens"], row["recorded_output_tokens"],
                          row["cached_input_tokens"]), (70, 4, 50))
        self.assertEqual(row["summarization_calls"], 1)

    async def test_native_incomplete_stream_preserves_known_usage(self):
        qito = QITO(ai_settings=AIExecutionSettings())
        self.addAsyncCleanup(qito.aclose)
        meta = NativeCall("sample", provider="openai", model="test-model", request_id="partial-native",
                          project_root=self.root, scan_id="a", db_path=self.db)

        async def events():
            yield NativeUsage(17, 2, 0.002, cached_input_tokens=3)
            raise RuntimeError("disconnected")

        with self.assertRaisesRegex(RuntimeError, "disconnected"):
            async for _ in qito._executor.stream_native(meta, events, lambda event: event):
                pass
        row = usage_breakdown(root=self.root, scan_id="a", db_path=self.db)
        self.assertEqual(row["recorded_input_tokens"], 17)
        self.assertEqual(row["cached_input_tokens"], 3)
        self.assertEqual(row["adapter_supplied_cost_usd"], 0.002)


class ContinuityTests(unittest.TestCase):
    def test_named_policy_preserves_existing_application_isolation(self):
        cfg = QitoSettings(policies={"named": {"evidence_dir": "/tmp/evidence"}})
        self.assertNotEqual(cfg.for_app("one", "named").evidence_dir, cfg.for_app("two", "named").evidence_dir)
        self.assertTrue(cfg.for_app("one", "named").evidence_dir.endswith("/one"))

    def test_overflow_retry_preserves_messages_and_metadata(self):
        engine = QitoEngine(QitoConfig(mode=QitoMode.PRECISION))
        long = "Repeated example line\n" * 250
        messages = [{"role": "developer", "content": long},
                    {"role": "assistant", "content": long, "tool_calls": [{"id": "1"}]},
                    {"role": "user", "content": "Earlier question"},
                    {"role": "user", "content": "Newest question"},
                    {"role": "assistant", "content": long}]
        optimized = engine.optimize(messages=messages, model="test-model", instructions="fixed")
        calls = []

        def send(req):
            calls.append(req)
            if len(calls) == 1:
                raise RuntimeError("context_length_exceeded")
            return req

        recovered = engine.execute_with_recovery(optimized, send, max_retries=1)
        self.assertEqual(recovered.messages[:2], optimized.messages[:2])
        self.assertEqual(recovered.messages[-2:], optimized.messages[-2:])
        self.assertEqual(recovered.input_tokens, optimized.input_tokens)
        self.assertEqual(engine.telemetry.to_record()["compactions_applied"], 0)
        self.assertEqual(len(calls), 2)

    def test_recovery_reconciles_estimates_when_history_changes(self):
        engine = QitoEngine(QitoConfig(mode=QitoMode.PRECISION))
        old = json.dumps([{"index": i, "label": "entry"} for i in range(150)], indent=4)
        optimized = engine.optimize(messages=[{"role": "user", "content": old},
                                               {"role": "user", "content": "Latest question"}],
                                    model="test-model", instructions="Fixed instructions")
        calls = []

        def send(req):
            calls.append(req)
            if len(calls) == 1:
                raise RuntimeError("context_length_exceeded")
            return req

        recovered = engine.execute_with_recovery(optimized, send, max_retries=1)
        self.assertEqual(recovered.messages[-1], optimized.messages[-1])
        self.assertLess(recovered.input_tokens, optimized.input_tokens)
        self.assertEqual(recovered.original_tokens, optimized.original_tokens)
        self.assertEqual(recovered.saved_tokens, recovered.original_tokens - recovered.input_tokens)
        self.assertEqual(engine.telemetry.to_record()["compactions_applied"], 1)


if __name__ == "__main__":
    unittest.main()

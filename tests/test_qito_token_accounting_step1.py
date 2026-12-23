import json
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from qito import QITO, AIExecutionSettings, QitoConfig, QitoEngine, QitoRequest
from qito.compression.structured import expand_tables
from qito.context.budgeting import allocate, build_budget
from qito.context.tokens import ContextBudget, estimate_tokens
from qito.contracts import OptimizeRequest, QitoMode, TaskType
from qito.engine import use_engine
from qito.gateway import capture, optimize_messages, optimize_prompt
from qito.provider_adapter import ProviderAdapter
from qito.receipt import STORE


class TokenAccountingTests(unittest.TestCase):
    def setUp(self):
        STORE.clear()
        self.engine = QitoEngine(QitoConfig())
        self.adapter = ProviderAdapter("custom-model")

    def tearDown(self):
        STORE.clear()

    def gateway_result(self, messages, **kwargs):
        with use_engine(self.engine), capture() as events:
            result = optimize_messages(messages, model="custom-model", **kwargs)
        out = next(event["out"] for event in events if event["event"] == "optimized")
        return result, out

    def test_empty_request(self):
        self.assertEqual(self.adapter.count_request_tokens([]), 0)
        out = self.engine.optimize(messages=[], model="custom-model")
        self.assertEqual((out.original_tokens, out.input_tokens, out.saved_tokens), (0, 0, 0))
        self.assertEqual(out.compression_ratio, 1.0)

    def test_full_message_fields_are_measured(self):
        messages = [
            {"role": "system", "content": "Meeting notes. " * 300},
            {"role": "developer", "content": "Preserve exact dates."},
            {"role": "assistant", "tool_calls": [{"id": "call-1", "function": {
                "name": "lookup_book", "arguments": json.dumps({"title": "Notebook " * 30})}}]},
            {"role": "tool", "tool_call_id": "call-1", "content": "Book records " * 300},
            {"type": "function_call_output", "call_id": "call-2", "output": "Library records."},
            {"role": "user", "content": [{"type": "text", "text": "Summarize the records."},
                                         {"type": "image_url", "image_url": {"url": "https://example.test/image"}}]},
        ]
        result, out = self.gateway_result(messages, instructions="Instructions.", tools_text="Tool schemas.")
        self.assertEqual(out.original_tokens, self.adapter.count_request_tokens(
            messages, instructions="Instructions.", tools_text="Tool schemas."))
        self.assertEqual(out.input_tokens, self.adapter.count_request_tokens(
            result, instructions="Instructions.", tools_text="Tool schemas."))
        self.assertGreater(out.input_tokens, 1000)
        self.assertEqual(out.token_count_source, "local_request_estimate")
        self.assertEqual(result[0], messages[0])
        self.assertEqual(result[2]["tool_calls"], messages[2]["tool_calls"])
        self.assertEqual(result[-1]["content"][1], messages[-1]["content"][1])
        self.assertEqual(self.engine.telemetry.to_record()["input_tokens"], out.input_tokens)

    def test_private_marker_does_not_count(self):
        message = {"role": "user", "content": "Hi"}
        self.assertEqual(self.adapter.count_request_tokens([message]),
                         self.adapter.count_request_tokens([{**message, "_qito_optimized": True}]))

    def test_keyless_text_estimate_and_unicode(self):
        with patch.dict(sys.modules, {"litellm": None}):
            self.assertEqual(self.adapter.count_tokens("こんにちは"), estimate_tokens("こんにちは"))
            self.assertGreater(self.adapter.count_request_tokens([{"content": "नमस्ते"}]), 0)
            self.assertEqual(self.adapter.count_tokens_with_source("hello")["source"], "conservative_estimate")

    def test_tokenizer_source_is_not_provider_usage(self):
        fake = SimpleNamespace(token_counter=lambda **kwargs: 2)
        with patch.dict(sys.modules, {"litellm": fake}):
            count = self.adapter.count_tokens_with_source("x" * 300)
        self.assertEqual(count["provider_tokens"], 2)
        self.assertEqual(count["tokens"], 100)
        self.assertEqual(count["source"], "litellm_tokenizer_with_safety_floor")

    def test_invalid_tokenizer_result_falls_back(self):
        for value in (True, -1, 1.5, "5"):
            fake = SimpleNamespace(token_counter=lambda **kwargs: value)  # noqa: B023
            with patch.dict(sys.modules, {"litellm": fake}):
                self.assertEqual(self.adapter.count_tokens_with_source("hello")["source"],
                                 "conservative_estimate")

    def test_required_sections_at_exact_boundary(self):
        budget = ContextBudget(11, 1, 0)
        with self.assertRaises(ValueError):
            budget.fit_sections({"first": "x" * 30, "second": "required"},
                                required=("first", "second"))
        result = budget.fit_sections({"first": "x" * 30, "second": ""},
                                     required=("first", "second"))
        self.assertEqual(result, {"first": "x" * 30, "second": ""})

    def test_required_section_missing(self):
        with self.assertRaises(ValueError):
            ContextBudget().fit_sections({}, required=("missing",))

    def test_budget_validation_and_output_limit(self):
        class SmallAdapter:
            def context_window(self):
                return 20

            def output_limit(self):
                return 1

        b = build_budget(SmallAdapter(), TaskType.GENERAL)
        self.assertEqual(b.reserved_output_tokens, 1)
        self.assertGreater(b.input_limit_tokens, 0)
        for cls in QitoMode:
            result = allocate(self.adapter, TaskType.GENERAL, cls, system_tokens=100,
                              history_tokens=100, evidence_tokens=100)
            self.assertGreaterEqual(result.context_tokens, 0)
        with self.assertRaises(ValueError):
            allocate(self.adapter, TaskType.GENERAL, QitoMode.BALANCED, system_tokens=-1)

    def test_cost_target_is_reported_without_dropping_required_content(self):
        engine = QitoEngine(QitoConfig(cost_target_tokens=100))
        text = "Meeting agenda. " * 200
        messages = [{"role": "user", "content": text}]
        out = engine.optimize(messages=messages, model="custom-model")
        self.assertTrue(out.cost_target_exceeded)
        self.assertIn("advisory cost target", " ".join(out.notes))
        self.assertEqual(out.messages, messages)

    def test_disabled_cost_target(self):
        engine = QitoEngine(QitoConfig(cost_target_tokens=0))
        out = engine.optimize(messages=[{"role": "user", "content": "notes " * 200}],
                              model="custom-model")
        self.assertFalse(out.cost_target_exceeded)

    def test_final_recount_for_structured_compression(self):
        text = json.dumps([{"product": f"Notebook {i}", "warehouse": "Central", "stock": i}
                           for i in range(90)], indent=2)
        messages = [{"role": "assistant", "content": text}, {"role": "user", "content": "Count the entries."}]
        result, out = self.gateway_result(messages)
        self.assertEqual(out.input_tokens, self.adapter.count_request_tokens(result))
        self.assertEqual(out.saved_tokens, max(0, out.original_tokens - out.input_tokens))
        self.assertGreater(out.saved_tokens, 0)
        self.assertEqual(json.loads(expand_tables(result[0]["content"])), json.loads(text))
        self.assertAlmostEqual(out.compression_ratio, out.input_tokens / out.original_tokens)
        self.assertEqual(result[-1], messages[-1])
        self.assertEqual(self.engine.telemetry.to_record()["requests"], 1)

    def test_only_system_message_and_instructions_are_counted(self):
        messages = [{"role": "system", "content": "Office policy." * 100}]
        result, out = self.gateway_result(messages, instructions="Additional message")
        self.assertEqual(result, messages)
        self.assertEqual(out.input_tokens, self.adapter.count_request_tokens(
            messages, instructions="Additional message"))

    def test_api_receipt_path_uses_same_estimate(self):
        controller = QITO(ai_settings=AIExecutionSettings())
        messages = [{"role": "user", "content": "Hello"}]
        metadata = {"instructions": "Office rules.", "tools_text": "Book lookup."}
        first = controller.optimize(QitoRequest("accounting-test", messages, "custom-model", metadata=metadata))
        second = controller.optimize(QitoRequest("accounting-test", first.messages, "custom-model",
                                                  metadata=metadata, receipt=first.receipt_token))
        self.assertEqual(first.optimized_tokens, second.original_tokens)
        self.assertEqual(second.original_tokens, second.optimized_tokens)
        self.assertEqual(second.token_count_source, "local_request_estimate")
        self.assertGreater(second.input_limit, 0)

    def test_prompt_metrics_match_returned_text(self):
        with use_engine(self.engine):
            prompt = "Meeting notes: ticket 40."
            optimized, stats = optimize_prompt(prompt, model="custom-model")
        self.assertEqual(stats["input_tokens"], self.adapter.count_tokens(optimized))
        self.assertEqual(stats["original_tokens"], self.adapter.count_tokens(prompt))
        self.assertEqual(self.engine.telemetry.to_record()["input_tokens"], stats["input_tokens"])

    def test_negative_accounting_overhead(self):
        with self.assertRaises(ValueError):
            OptimizeRequest(messages=[], model="custom-model", accounting_overhead=-1)

    def test_compaction_flag_includes_noncompressible_context(self):
        messages = [{"role": "system", "content": "Office notes " * 12000},
                    {"role": "user", "content": "Summarize."}]
        result, out = self.gateway_result(messages)
        self.assertTrue(out.needs_compaction)
        self.assertEqual(result, messages)

    def test_token_savings_cannot_be_negative(self):
        out = self.engine.optimize(messages=[], model="custom-model")
        out.reconcile_counts(10, 15, trigger_ratio=0.85)
        self.assertEqual(out.saved_tokens, 0)
        self.assertEqual(out.compression_ratio, 1.5)


if __name__ == "__main__":
    unittest.main()

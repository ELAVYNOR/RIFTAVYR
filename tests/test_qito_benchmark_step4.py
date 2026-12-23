from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qito.benchmark import (
    BenchmarkCase,
    _visible_exact,
    benchmark,
    benchmark_cases,
    compare_benchmark_reports,
    dashboard,
    reference_cases,
)
from qito.compression.deduplication import deduplicate_with_stats
from qito.compression.evidence import EvidenceVault
from qito.compression.semantic import compress_history
from qito.context.budgeting import fit_context
from qito.contracts import QitoMode
from qito.engine import QitoEngine, use_engine
from qito.governance import record_usage
from qito.policies import QitoConfig


class BenchmarkTests(unittest.TestCase):
    def test_reference_suite_reports_no_failed_or_lost_sections(self):
        engine = QitoEngine(QitoConfig())
        before = engine.telemetry.to_record()
        with use_engine(engine):
            report = benchmark_cases(reference_cases(), model="custom-model", input_price_per_1m=2)
        self.assertEqual(report["requests"], 11)
        self.assertEqual(report["completed"], 11)
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["integrity_failures"], 0)
        self.assertEqual(report["continuity_failures"], 0)
        self.assertLess(report["input_tokens_after"], report["input_tokens_before"])
        self.assertEqual(report["saved_tokens"], report["input_tokens_before"] - report["input_tokens_after"])
        self.assertEqual(report["provider_calls"], 0)
        self.assertIsNone(report["actual_cost_usd"])
        self.assertIsNone(report["generated_answer_quality"])
        self.assertEqual(report["est_cost_saved_usd"], report["saved_tokens"] * 2 / 1_000_000)
        for row in report["rows"]:
            quality = row["quality"]
            self.assertEqual(quality["exact_recoverable_sections"], quality["section_count"], row["name"])
            self.assertEqual(quality["exact_recoverable_messages"], quality["message_count"], row["name"])
            self.assertEqual(quality["recoverable_literals"], quality["required_literals"], row["name"])
        self.assertEqual(engine.telemetry.to_record(), before)
        self.assertEqual(len(engine.vault), 0)
        self.assertGreater(next(row for row in report["rows"] if row["name"] == "extended_history")["before"], 16000)

    def test_identical_case_comparison_and_mismatch_detection(self):
        case = BenchmarkCase("sample", context={"data": json.dumps([{"index": i, "text": "entry"}
                                                                  for i in range(100)], indent=4)})
        baseline = benchmark_cases([case], model="custom-model")
        updated = benchmark_cases([case], model="custom-model")
        comparison = compare_benchmark_reports(baseline, updated)
        self.assertEqual(comparison["matched_cases"], 1)
        self.assertEqual(comparison["additional_tokens_saved"], 0)
        self.assertEqual(comparison["unoptimized_tokens"], baseline["input_tokens_before"])
        self.assertEqual(comparison["updated_tokens"], updated["input_tokens_after"])
        changed = benchmark_cases([BenchmarkCase("sample", context={"data": "different"})],
                                  model="custom-model")
        with self.assertRaises(ValueError):
            compare_benchmark_reports(baseline, changed)

    def test_failed_case_does_not_enter_savings_total(self):
        case = BenchmarkCase("failure", context={"data": "example"})
        with patch.object(QitoEngine, "optimize", side_effect=RuntimeError("test failure")):
            result = benchmark_cases([case], model="custom-model")
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["completed"], 0)
        self.assertEqual(result["saved_tokens"], 0)
        self.assertIsNone(result["rows"][0]["after"])
        self.assertEqual(result["rows"][0]["error"], "RuntimeError")

    def test_exact_json_check_detects_boolean_and_duplicate_key_changes(self):
        self.assertFalse(_visible_exact('{"entry": true}', '{"entry": 1}', json_section=True, jsonl=False))
        self.assertFalse(_visible_exact('{"a":1,"a":2}', '{"a":2}', json_section=True, jsonl=False))
        self.assertTrue(_visible_exact('{"entry": true}', '{"entry":true}', json_section=True, jsonl=False))
        self.assertFalse(_visible_exact('{"n":0.123456789012345678901}',
                                        '{"n":0.12345678901234568}', json_section=True, jsonl=False))

    def test_legacy_benchmark_keeps_contract_and_no_live_telemetry(self):
        engine = QitoEngine(QitoConfig())
        with use_engine(engine):
            out = benchmark(["hello", "example " * 100], model="custom-model", input_price_per_1m=1)
        self.assertEqual(out["requests"], 2)
        self.assertEqual(out["cached_tokens"], 0)
        self.assertIsNone(out["provider_cached_tokens"])
        self.assertEqual(out["pricing_source"], "caller_supplied_input_rate")
        self.assertEqual(engine.telemetry.to_record()["requests"], 0)

    def test_cached_and_unknown_usage_do_not_count_as_offline_savings(self):
        engine = QitoEngine(QitoConfig())
        telemetry = engine.telemetry
        telemetry.record_request("general", 80, False)
        telemetry.record_optimization({}, 100, 80)
        telemetry.record_request("general", 60, False)
        telemetry.record_optimization({}, 50, 60)
        telemetry.record_execution_usage("sample", tin=100, tout=15, cached=70, cost=0.12,
                                         cost_source="provider_reported", attempt=1)
        telemetry.record_execution_usage("sample", tin=None, tout=None, cached=None, cost=None,
                                         cost_source="unknown", attempt=2)
        with use_engine(engine):
            report = dashboard(input_price_per_1m=1)
        self.assertEqual(report["optimized_tokens"], 140)
        self.assertEqual(report["token_growth"], 10)
        self.assertEqual(report["saved_tokens"], 20)
        self.assertEqual(report["net_saved_tokens"], 10)
        self.assertEqual(report["cached_tokens"], 70)
        self.assertEqual(report["output_tokens"], 15)
        self.assertAlmostEqual(report["compression_ratio"], 140 / 150)
        self.assertEqual(report["est_cost_saved_usd"], 10 / 1_000_000)
        self.assertEqual(report["usage_breakdown"]["unknown_cost_calls"], 1)
        self.assertEqual(report["usage_breakdown"]["retry_calls"], 1)

    def test_dashboard_ledger_is_authoritative_not_added_to_telemetry(self):
        engine = QitoEngine()
        engine.telemetry.record_execution_usage("sample", tin=100, tout=15, cached=70,
                                                cost=0.12, cost_source="provider_reported", attempt=1)
        with tempfile.TemporaryDirectory() as folder, use_engine(engine):
            kw = {"root": folder, "db_path": Path(folder) / "usage.db", "scan_id": "sample"}
            record_usage(0.12, request_id="one", input_tokens=100, output_tokens=15,
                         cached_input_tokens=70, cost_source="provider_reported",
                         token_source="provider_reported", **kw)
            record_usage(0.0, request_id="two", cost_known=False, attempt_number=2, **kw)
            row = dashboard(**kw)
            self.assertEqual(row["usage_scope"], "selected_ledger")
            self.assertEqual(row["cached_tokens"], 70)
            self.assertEqual(row["output_tokens"], 15)
            self.assertEqual(row["usage_breakdown"]["calls"], 2)
            self.assertEqual(row["usage_breakdown"]["recorded_cost_usd"], 0.12)
            self.assertEqual(row["usage_breakdown"]["unknown_cost_calls"], 1)


class RemainingFidelityTests(unittest.TestCase):
    def test_latest_user_kept_even_if_assistant_is_last(self):
        prompt = "Example requirements must stay available. " * 20
        messages = [{"role": "user", "content": prompt},
                    {"role": "assistant", "content": "first answer"},
                    {"role": "user", "content": prompt},
                    {"role": "assistant", "content": "latest answer"}]
        result, _ = deduplicate_with_stats(messages)
        self.assertEqual(result[2], messages[2])
        self.assertEqual(result[-1], messages[-1])

    def test_history_preserves_latest_user_and_call_associated_text(self):
        content = json.dumps([{"index": i, "description": "sample"} for i in range(180)], indent=4)
        messages = [{"role": "assistant", "content": content, "tool_calls": [{"id": "call-1"}]},
                    {"role": "user", "content": content}]
        messages += [{"role": "assistant", "content": f"Example response {i}"} for i in range(15)]
        result, changed, _, failures = compress_history(messages, QitoMode.AGGRESSIVE, EvidenceVault())
        self.assertEqual(result, messages)
        self.assertEqual(changed, 0)
        self.assertEqual(failures, 0)

    def test_context_fit_does_not_replace_text_with_expensive_retrieval_stub(self):
        context = {"data": "short example"}
        result, notes, _, _ = fit_context(context, 0, len, QitoMode.AGGRESSIVE, EvidenceVault())
        self.assertEqual(result, context)
        self.assertFalse(any("vaulted section" in note for note in notes))


if __name__ == "__main__":
    unittest.main()

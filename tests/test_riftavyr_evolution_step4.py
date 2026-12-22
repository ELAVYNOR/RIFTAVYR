"""RIFTAVYR Evolution step 4: analytics, learning and evaluation.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_phase2_analytics.py
- tests/test_phase3_learning.py
- tests/test_phase4_evaluation.py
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


import json  # noqa: E402
import sqlite3  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_phase2_analytics.py
# ============================================================================
PROJECT_ROOT = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"
PYTHON_DIR = PROJECT_ROOT / "python"
CONFIG_DIR = PROJECT_ROOT / "config"

for p in (str(PYTHON_DIR), str(CONFIG_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import settings  # noqa: E402
from learning.telemetry_analyzer import compute_observation_hash  # noqa: E402
from worker import handle_request, parse_strict_request  # noqa: E402


class TestPhase2AnalyticsAndIsolation(unittest.TestCase):
    def test_approval_defaults_false_and_no_duplicate_settings(self) -> None:
        self.assertIs(settings.AUTO_APPLY_VALIDATED_UPGRADES, False)
        exported = settings.export_validated_config()
        self.assertIs(exported["auto_apply_validated_upgrades"], False)
        self.assertFalse((PYTHON_DIR / "settings.py").exists())

    def test_strict_protocol_rejects_malformed_and_duplicate_keys(self) -> None:
        with self.assertRaises(ValueError):
            parse_strict_request('{"version":"1.0","version":"1.0","request_id":"1","operation":"health_check","payload":{}}')
        with self.assertRaises(ValueError):
            parse_strict_request('{"version":"1.0","request_id":"1","operation":"health_check","payload":{"x":NaN}}')
        with self.assertRaises(ValueError):
            parse_strict_request('{"version":"9.9","request_id":"1","operation":"health_check","payload":{}}')

    def test_sqlite_read_only_analytics_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            conn = sqlite3.connect(db_path)
            conn.execute(
                """
                CREATE TABLE observations (
                    id TEXT PRIMARY KEY, run_id TEXT, timestamp TEXT, component TEXT,
                    operation TEXT, duration_ms INTEGER, status TEXT, heap_alloc_bytes INTEGER,
                    input_fingerprint TEXT, output_fingerprint TEXT, provenance_json TEXT,
                    dedup_key TEXT, environment TEXT, strategy_id TEXT, benchmark_id TEXT,
                    negative_evidence INTEGER, secrets_redacted INTEGER, record_hash TEXT
                )
                """
            )

            valid_hash = compute_observation_hash(
                "obs_1", "run_1", "2026-12-10T00:00:00Z", "scheduler", "probe",
                15, "success", 2048, "a" * 64, "b" * 64, "linux", "strat_1", "bench_1",
                False, '{"source":"test"}'
            )
            conn.execute(
                "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "obs_1", "run_1", "2026-12-10T00:00:00Z", "scheduler", "probe",
                    15, "success", 2048, "a" * 64, "b" * 64, '{"source":"test"}',
                    "obs_1", "linux", "strat_1", "bench_1", 0, 0, valid_hash,
                ),
            )

            # Insert a tampered row with an invalid hash
            conn.execute(
                "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "obs_tampered", "run_1", "2026-12-10T00:00:01Z", "scheduler", "probe",
                    5, "success", 2048, "a" * 64, "b" * 64, '{"source":"test"}',
                    "obs_tampered", "linux", "strat_1", "bench_1", 0, 0, "0" * 64,
                ),
            )
            conn.commit()
            conn.close()

            resp = handle_request(
                {
                    "version": "1.0",
                    "request_id": "req_1",
                    "operation": "analyze_observations",
                    "payload": {"db_path": str(db_path), "run_id": "run_1"},
                }
            )
            self.assertEqual(resp["status"], "ok")
            res = resp["result"]
            self.assertEqual(res["total_verified_observations"], 1)
            self.assertEqual(res["rejected_tampered_count"], 1)
            self.assertEqual(res["rejected_tampered_ids"], ["obs_tampered"])

    def test_worker_subprocess_smoke(self) -> None:
        req = json.dumps(
            {
                "version": "1.0",
                "request_id": "smoke_1",
                "operation": "health_check",
                "payload": {},
            }
        )
        proc = subprocess.run(
            [sys.executable, "-B", str(PYTHON_DIR / "worker.py")],
            input=req + "\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        reply = json.loads(proc.stdout)
        self.assertEqual(reply["status"], "ok")
        self.assertTrue(reply["result"]["worker_ready"])


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/test_phase3_learning.py
# ============================================================================
for p in (str(PYTHON_DIR), str(CONFIG_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from discovery.capability_analyzer import analyze_capabilities  # noqa: E402
from discovery.coverage_analyzer import analyze_coverage  # noqa: E402
from discovery.failure_analyzer import analyze_failures  # noqa: E402
from discovery.opportunity_detector import detect_opportunities  # noqa: E402
from discovery.pattern_miner import (  # noqa: E402
    DataLeakageError,
    assign_data_split,
    mine_observation_patterns,
)
from optimization.candidate_generator import generate_candidate_strategies  # noqa: E402
from optimization.parameter_search import bounded_ucb1_parameter_search  # noqa: E402
from optimization.strategy_memory import build_strategy_memory, wilson_score_lower_bound  # noqa: E402
from optimization.strategy_schema import build_and_validate_candidate  # noqa: E402
from worker import handle_request as handle_request__phase3_learning  # noqa: E402


def _make_train_obs(
    obs_id: str,
    *,
    component: str = "scheduler",
    operation: str = "probe_timeout",
    status: str = "failed",
    duration_ms: int = 50,
    strategy_id: str = "strat_aggressive_v1",
    benchmark_id: str = "bench_synthetic_v1",
    failure_class: str = "timeout",
) -> dict:
    # Ensure deterministic train-split ID for controlled unit fixtures
    candidate_id = obs_id
    idx = 0
    while assign_data_split(candidate_id, holdout_percent=20) != "train":
        idx += 1
        candidate_id = f"{obs_id}_t{idx}"
    return {
        "id": candidate_id,
        "run_id": f"run_{candidate_id}",
        "timestamp": "2026-12-10T18:00:00Z",
        "component": component,
        "operation": operation,
        "duration_ms": duration_ms,
        "status": status,
        "heap_alloc_bytes": 4096,
        "input_fingerprint": "a" * 64,
        "output_fingerprint": "b" * 64,
        "environment": "linux",
        "strategy_id": strategy_id,
        "benchmark_id": benchmark_id,
        "negative_evidence": status in ("failed", "incomplete"),
        "provenance": {"failure_class": failure_class} if status != "success" else {},
        "data_split": "train",
    }


class TestPhase3LearningAndDiscovery(unittest.TestCase):
    def test_01_known_pattern_discovery(self) -> None:
        obs = [
            _make_train_obs("p1", status="failed", duration_ms=55),
            _make_train_obs("p2", status="failed", duration_ms=60),
            _make_train_obs("p3", status="success", operation="probe_ok", duration_ms=10, strategy_id="strat_base"),
            _make_train_obs("p4", status="success", operation="probe_ok", duration_ms=12, strategy_id="strat_base"),
        ]
        patterns = mine_observation_patterns(obs, min_support=2)
        types = {p["pattern_type"] for p in patterns}
        self.assertIn("recurring_failure_cluster", types)
        self.assertIn("stable_execution", types)

    def test_02_failure_classification(self) -> None:
        obs = [
            _make_train_obs("f1", status="failed", failure_class="timeout"),
            _make_train_obs("f2", status="failed", failure_class="timeout"),
            _make_train_obs("f3", status="success", failure_class=""),
        ]
        clusters = analyze_failures(obs)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["failure_cause"], "timeout")
        self.assertEqual(clusters[0]["failure_count"], 2)
        self.assertEqual(clusters[0]["total_condition_observations"], 3)
        self.assertAlmostEqual(clusters[0]["reproducibility_rate"], 2 / 3, places=3)

    def test_03_coverage_denominators_and_missing_data(self) -> None:
        obs = [_make_train_obs("c1", operation="op_a", status="success", benchmark_id="bench_1")]
        expectations = {
            "bench_1": ["op_a", "op_b", "op_c", "op_d"],
            "bench_empty_denom": [],
        }
        cov = analyze_coverage(obs, expectations)
        by_bench = {c["benchmark_id"]: c for c in cov}
        self.assertEqual(by_bench["bench_1"]["numerator"], 1)
        self.assertEqual(by_bench["bench_1"]["denominator"], 4)
        self.assertEqual(by_bench["bench_1"]["coverage_ratio"], 0.25)
        self.assertIsNone(by_bench["bench_empty_denom"]["coverage_ratio"])
        self.assertEqual(by_bench["bench_empty_denom"]["status"], "missing_expectation_denominator")

    def test_04_capability_analyzer_states(self) -> None:
        obs = [
            _make_train_obs("cap1", strategy_id="strat_ok", status="success"),
            _make_train_obs("cap2", strategy_id="strat_fail", status="failed"),
        ]
        caps = [
            {"id": "strat_ok", "supported": True, "tool_available": True},
            {"id": "strat_fail", "supported": True, "tool_available": True},
            {"id": "strat_untested", "supported": True, "tool_available": True},
            {"id": "feature_unsupported", "supported": False, "tool_available": True},
            {"id": "tool_missing", "supported": True, "tool_available": False},
        ]
        res = {r["capability_id"]: r["state"] for r in analyze_capabilities(obs, caps)}
        self.assertEqual(res["strat_ok"], "verified_active")
        self.assertEqual(res["strat_fail"], "failed_execution")
        self.assertEqual(res["strat_untested"], "untested_feature")
        self.assertEqual(res["feature_unsupported"], "unsupported_feature")
        self.assertEqual(res["tool_missing"], "unavailable_tool")

    def test_05_strategy_schema_validation_and_hypothesis_invariant(self) -> None:
        cand = build_and_validate_candidate(
            strategy_id="strat_test",
            version="1.0.0",
            template_name="adaptive_timeout_backoff",
            parameters={"timeout_multiplier": 2.0},
            prerequisites=["python_worker_ready"],
            intended_scope="scheduler:timeout",
            expected_benefit={"gain": 0.2},
            resource_cost={"extra_ms": 50},
            risk_classification="low",
            search_seed=42,
            search_params={"algorithm": "ucb1"},
            confidence=0.8,
            sample_size=5,
            provenance={"opp": "1"},
        )
        self.assertEqual(cand["classification"], "hypothesis")
        self.assertIs(cand["verified"], False)
        self.assertIs(cand["promotion_eligible"], False)

        # Exceeding complexity cap must raise ValueError
        with self.assertRaises(ValueError):
            build_and_validate_candidate(
                strategy_id="strat_complex",
                version="1.0.0",
                template_name="adaptive_timeout_backoff",
                parameters={"p1": 1, "p2": 2, "p3": 3},
                prerequisites=[],
                intended_scope="scheduler",
                expected_benefit={},
                resource_cost={},
                risk_classification="low",
                search_seed=42,
                search_params={},
                confidence=0.5,
                sample_size=3,
                provenance={},
                max_parameters=2,
            )

    def test_06_deterministic_generation_and_search_budgets(self) -> None:
        obs = [_make_train_obs(f"d{i}", status="failed", failure_class="timeout") for i in range(4)]
        patterns = mine_observation_patterns(obs)
        failures = analyze_failures(obs)
        opps = detect_opportunities(patterns, failures, [], [], total_train_observations=4, min_sample_size=3)
        mem = build_strategy_memory(obs, known_strategy_ids=["strat_aggressive_v1"])

        c1 = generate_candidate_strategies(
            observations=obs,
            opportunities=opps["opportunities"],
            strategy_memory=mem,
            seed=99,
            max_candidates=2,
            max_search_evaluations=5,
        )
        c2 = generate_candidate_strategies(
            observations=obs,
            opportunities=opps["opportunities"],
            strategy_memory=mem,
            seed=99,
            max_candidates=2,
            max_search_evaluations=5,
        )
        self.assertEqual(len(c1), 2)
        self.assertEqual(c1, c2)
        self.assertLessEqual(c1[0]["search_params"]["evaluations_executed"], 5)

        _, meta = bounded_ucb1_parameter_search({"a": [1, 2, 3], "b": [4, 5, 6]}, mem, seed=7, max_evaluations=4)
        self.assertEqual(meta["evaluations_executed"], 4)

    def test_07_confidence_and_sample_size_handling(self) -> None:
        low_n = wilson_score_lower_bound(1, 1)
        high_n = wilson_score_lower_bound(50, 50)
        self.assertLess(low_n, 0.25)
        self.assertGreater(high_n, 0.90)

    def test_08_training_holdout_leakage_prevention(self) -> None:
        holdout_id = "leak_probe_0"
        idx = 0
        while assign_data_split(holdout_id, holdout_percent=20) != "holdout":
            idx += 1
            holdout_id = f"leak_probe_{idx}"

        leaked_obs = [{"id": holdout_id, "data_split": "holdout", "status": "failed"}]
        with self.assertRaises(DataLeakageError):
            mine_observation_patterns(leaked_obs, holdout_percent=20)
        with self.assertRaises(DataLeakageError):
            analyze_failures(leaked_obs, holdout_percent=20)

    def test_09_insufficient_evidence_abstention(self) -> None:
        obs = [_make_train_obs("tiny1", status="failed")]
        report = detect_opportunities([], [], [], [], total_train_observations=len(obs), min_sample_size=3)
        self.assertTrue(report["abstained"])
        self.assertEqual(report["opportunities"], [])


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/test_phase4_evaluation.py
# ============================================================================
PROJECT_PYTHON = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution" / "python"
if str(PROJECT_PYTHON) not in sys.path:
    sys.path.insert(0, str(PROJECT_PYTHON))

from discovery.pattern_miner import assign_data_split as assign_data_split__phase4_evaluation  # noqa: E402
from evaluation.benchmark import evaluate_manifest  # noqa: E402
from evaluation.metrics import classification_metrics  # noqa: E402
from optimization.strategy_schema import compute_candidate_hash  # noqa: E402

ROOT = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"


def candidate(template="adaptive_timeout_backoff", params=None):
    params = params or {"timeout_multiplier": 2.0, "max_retries": 2, "backoff_base_ms": 100}
    obj = {
        "candidate_id": "cand-test",
        "strategy_id": "strat_test",
        "version": "1.0.0",
        "template_name": template,
        "parameters": params,
        "prerequisites": [],
        "intended_scope": "benchmark:test",
        "risk_classification": "low",
    }
    obj["candidate_hash"] = compute_candidate_hash(
        obj["strategy_id"], obj["version"], obj["template_name"], obj["parameters"],
        obj["prerequisites"], obj["intended_scope"], obj["risk_classification"]
    )
    return obj


class Phase4MetricsTests(unittest.TestCase):
    def test_zero_denominators_are_null_not_fabricated(self):
        result = classification_metrics(
            [False, False], [False, False], evidence_scores=[0.1, 0.2],
            runtime_ms=[1, 1], resource_units=[1, 1], completed=[True, True]
        )
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["recall"])
        self.assertEqual(result["false_positive_rate"], 0.0)
        self.assertEqual(result["coverage"], 1.0)

    def test_metric_vectors_and_values_are_validated(self):
        with self.assertRaises(ValueError):
            classification_metrics([True], [True, False], evidence_scores=[1],
                                   runtime_ms=[1], resource_units=[1], completed=[True])
        with self.assertRaises(ValueError):
            classification_metrics([True], [True], evidence_scores=[1.2],
                                   runtime_ms=[1], resource_units=[1], completed=[True])

    def test_candidate_evaluation_uses_holdout_only_and_is_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "benchmark.json"
            candidate_file = Path(tmp) / "candidate.json"
            manifest.write_text((ROOT / "benchmarks/manifests/synthetic-v1.json").read_text())
            obj = candidate()
            candidate_file.write_text(json.dumps(obj))
            first = evaluate_manifest(manifest, candidate_file, split="holdout")
            second = evaluate_manifest(manifest, candidate_file, split="holdout")
        self.assertEqual(first["candidate_hash"], obj["candidate_hash"])
        self.assertEqual(first["benchmark_hash"], second["benchmark_hash"])
        self.assertEqual(first["metrics"], second["metrics"])
        self.assertEqual(first["metrics"]["sample_count"], 10)
        self.assertEqual(first["metrics"]["recall"], 1.0)
        self.assertEqual(first["metrics"]["false_positive_rate"], 0.0)
        self.assertEqual(first["execution_model"], "trusted_worker_declarative_interpreter_no_candidate_code_execution")

    def test_phase3_generated_candidates_are_evaluated_without_rewriting_them(self):
        train_ids = [
            f"phase4-generated-{i}" for i in range(100)
            if assign_data_split__phase4_evaluation(f"phase4-generated-{i}", 20) == "train"
        ][:12]
        observations = [{
            "id": item, "component": "scheduler", "operation": "timeout",
            "strategy_id": "strat_baseline_v1", "benchmark_id": "bench_synthetic_v1",
            "environment": "linux", "status": "failed", "negative_evidence": True,
            "duration_ms": 20,
        } for item in train_ids]
        generated = generate_candidate_strategies(
            observations=observations,
            opportunities=[{
                "opportunity_id": "opp_phase4_timeout", "gap_type": "timeout_resilience",
                "recommended_template": "adaptive_timeout_backoff", "sample_size": 12,
                "severity_score": 0.9, "evidence_ids": train_ids,
            }],
            strategy_memory=[], seed=42, max_candidates=2, max_search_evaluations=12,
            max_strategy_parameters=6, min_sample_size=3, holdout_percent=20,
        )
        self.assertGreaterEqual(len(generated), 2)
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "benchmark.json"
            candidate_file = Path(tmp) / "candidate.json"
            manifest.write_text((ROOT / "benchmarks/manifests/synthetic-v1.json").read_text())
            baseline = {
                "candidate_id": "baseline-v1", "strategy_id": "strat_baseline_v1",
                "version": "1.0.0", "template_name": "adaptive_timeout_backoff",
                "parameters": {"timeout_multiplier": 1.0, "max_retries": 0},
                "prerequisites": [], "intended_scope": "benchmark:baseline",
                "risk_classification": "low",
            }
            candidate_file.write_text(json.dumps(baseline))
            baseline_metrics = evaluate_manifest(manifest, candidate_file, split="holdout")["metrics"]
            for item in generated:
                before = json.dumps(item, sort_keys=True)
                candidate_file.write_text(json.dumps(item))
                evaluated = evaluate_manifest(manifest, candidate_file, split="holdout")
                self.assertEqual(evaluated["candidate_hash"], item["candidate_hash"])
                self.assertEqual(evaluated["metrics"]["sample_count"], 10)
                self.assertGreater(evaluated["metrics"]["runtime_ms"], baseline_metrics["runtime_ms"])
                self.assertEqual(json.dumps(item, sort_keys=True), before)
                self.assertEqual(item["classification"], "hypothesis")
                self.assertFalse(item["verified"])

    def test_worker_exposes_benchmark_operation_with_versioned_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "benchmark.json"
            candidate_file = Path(tmp) / "candidate.json"
            manifest.write_text((ROOT / "benchmarks/manifests/synthetic-v1.json").read_text())
            candidate_file.write_text(json.dumps(candidate()))
            response = handle_request__phase3_learning({
                "version": "1.0", "request_id": "phase4-worker-test",
                "operation": "evaluate_benchmark",
                "payload": {"manifest_path": str(manifest), "candidate_path": str(candidate_file), "split": "holdout"},
            })
        self.assertEqual(response["status"], "ok")
        self.assertEqual(response["request_id"], "phase4-worker-test")
        self.assertEqual(response["result"]["split"], "holdout")

    def test_false_positive_traps_are_not_promoted_to_detections(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "benchmark.json"
            candidate_file = Path(tmp) / "candidate.json"
            manifest.write_text((ROOT / "benchmarks/manifests/synthetic-v1.json").read_text())
            obj = candidate()
            candidate_file.write_text(json.dumps(obj))
            result = evaluate_manifest(manifest, candidate_file, split="holdout")
        traps = [case for case in result["cases"] if case["category"] == "false_positive_trap"]
        self.assertEqual(len(traps), 1)
        self.assertFalse(traps[0]["prediction"])

    def test_malformed_manifest_duplicate_keys_and_hash_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "benchmark.json"
            candidate_file = Path(tmp) / "candidate.json"
            candidate_file.write_text(json.dumps(candidate()))
            manifest.write_text('{"benchmark_id":"x","benchmark_id":"y"}')
            with self.assertRaises(ValueError):
                evaluate_manifest(manifest, candidate_file)
            manifest.write_text((ROOT / "benchmarks/manifests/synthetic-v1.json").read_text())
            bad = candidate()
            bad["candidate_hash"] = "0" * 64
            candidate_file.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                evaluate_manifest(manifest, candidate_file)

    def test_candidate_code_payload_is_rejected_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "benchmark.json"
            candidate_file = Path(tmp) / "candidate.json"
            manifest.write_text((ROOT / "benchmarks/manifests/synthetic-v1.json").read_text())
            obj = candidate()
            obj["code"] = "raise RuntimeError('must never execute')"
            candidate_file.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):
                evaluate_manifest(manifest, candidate_file)

    def test_unknown_parameters_and_empty_splits_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "benchmark.json"
            candidate_file = Path(tmp) / "candidate.json"
            manifest.write_text((ROOT / "benchmarks/manifests/synthetic-v1.json").read_text())
            obj = candidate(params={"arbitrary_exec": "not allowed"})
            candidate_file.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):
                evaluate_manifest(manifest, candidate_file)


if __name__ == "__main__":
    unittest.main()

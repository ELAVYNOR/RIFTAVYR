"""RIFTAVYR Evolution step 1: foundation, ingestion and knowledge contracts.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_step1_foundation.py
- tests/riftavyr_evolution/test_step1.py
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
import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_step1_foundation.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"
PROJECT_PYTHON = ROOT / "python"
if str(PROJECT_PYTHON) not in sys.path:
    sys.path.insert(0, str(PROJECT_PYTHON))

from evaluation import corpus_loader, metrics_v2, run_baseline  # noqa: E402
from ingest.ground_truth_matcher import match_case  # noqa: E402
from ingest.result_ingestor import IngestError, load_strict_json, normalize_ground_truth, normalize_scan_result  # noqa: E402
from ingest.schema_validator import validate  # noqa: E402
from ingest.taxonomy import CLASSES, CRITICAL_CLASSES, canonical_class, normalize_endpoint  # noqa: E402


def scan_doc(findings=None, stages=None):
    return {
        "schema_version": "scan-result-v1", "run_id": "run-1", "timestamp": "2026-12-11T00:00:00Z",
        "target_id": "t1", "analyzer_version": "x1",
        "stages": stages if stages is not None else [{"stage_id": "stage_07", "status": "ok", "duration_ms": 10}],
        "findings": findings or [],
    }


def finding(fid="f1", cls="SQL Injection", endpoint="GET /rest/products/search", param="q", conf=0.9, stage="stage_07"):
    loc = {"endpoint": endpoint}
    if param:
        loc["parameter"] = param
    return {"finding_id": fid, "vuln_class": cls, "cwe": "CWE-89", "owasp": "A03:2021", "severity": "critical",
            "confidence": conf, "location": loc, "evidence": "e", "stage_id": stage, "duration_ms": 100}


def truth_doc(entries=None, traps=None, clean=None):
    return {"schema_version": "ground-truth-v1", "target_id": "t1", "entries": entries or [], "traps": traps or [],
            "clean_locations": clean or []}


def entry(eid="e1", cls="sqli", endpoint="GET /rest/products/search", param="q", must=True, stage="stage_07"):
    return {"entry_id": eid, "vuln_class": cls, "cwe": "CWE-89", "severity": "critical",
            "location": {"endpoint": endpoint, "parameter": param}, "must_find": must, "expected_stage": stage, "proof": "p"}


def run_match(scan, truth):
    return match_case(normalize_scan_result(scan), normalize_ground_truth(truth))


def kinds(result):
    return sorted((o["kind"], o["reason"]) for o in result["outcomes"])


class ValidatorTests(unittest.TestCase):
    def test_bool_is_not_a_number(self):
        self.assertTrue(validate(True, {"type": "number"}))

    def test_rejects_unknown_and_missing_fields(self):
        schema = {"type": "object", "additionalProperties": False, "required": ["a"], "properties": {"a": {"type": "string"}}}
        self.assertTrue(validate({"b": 1}, schema))
        self.assertEqual(validate({"a": "x"}, schema), [])

    def test_range_and_pattern(self):
        self.assertTrue(validate(1.5, {"type": "number", "maximum": 1}))
        self.assertTrue(validate("bad id", {"type": "string", "pattern": "^[a-z]+$"}))


class IngestTests(unittest.TestCase):
    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(IngestError):
            load_strict_json('{"a":1,"a":2}')

    def test_nan_rejected(self):
        with self.assertRaises(IngestError):
            load_strict_json('{"a": NaN}')

    def test_oversized_rejected(self):
        with self.assertRaises(IngestError):
            load_strict_json(b" " * (9 * 1024 * 1024))

    def test_malformed_json_rejected(self):
        with self.assertRaises(IngestError):
            load_strict_json("{not json")

    def test_schema_violations_rejected(self):
        bad = scan_doc([finding(conf=1.5)])
        with self.assertRaises(IngestError):
            normalize_scan_result(bad)
        extra = scan_doc()
        extra["surprise"] = 1
        with self.assertRaises(IngestError):
            normalize_scan_result(extra)
        wrong_ver = scan_doc()
        wrong_ver["schema_version"] = "v2"
        with self.assertRaises(IngestError):
            normalize_scan_result(wrong_ver)

    def test_alias_normalization(self):
        for raw in ("sqli", "SQL Injection", "sql_injection", "Blind SQL Injection"):
            self.assertEqual(canonical_class(raw), "sqli")
        self.assertEqual(canonical_class("IDOR"), "broken_access_control")
        self.assertEqual(canonical_class("totally new thing"), "other")

    def test_endpoint_normalization(self):
        self.assertEqual(normalize_endpoint("get /Rest/Products/42/?q=1#x"), "GET /rest/products/{id}")
        self.assertEqual(normalize_endpoint("/a//b"), "ANY /a/b")
        self.assertEqual(normalize_endpoint("GET /u/123e4567-e89b-12d3-a456-426614174000"), "GET /u/{id}")

    def test_duplicates_collapse_to_highest_confidence(self):
        scan = normalize_scan_result(scan_doc([finding("f1", conf=0.4), finding("f2", cls="sqli", conf=0.9)]))
        self.assertEqual(len(scan["findings"]), 1)
        self.assertEqual(scan["findings"][0]["finding_id"], "f2")
        self.assertEqual(scan["duplicates_removed"], 1)

    def test_duplicate_finding_ids_rejected(self):
        with self.assertRaises(IngestError):
            normalize_scan_result(scan_doc([finding("f1"), finding("f1", endpoint="GET /other")]))

    def test_duplicate_stage_ids_rejected(self):
        stages = [{"stage_id": "s", "status": "ok", "duration_ms": 1}] * 2
        with self.assertRaises(IngestError):
            normalize_scan_result(scan_doc(stages=stages))


class MatcherTests(unittest.TestCase):
    def test_true_positive(self):
        r = run_match(scan_doc([finding()]), truth_doc([entry()]))
        self.assertEqual(kinds(r), [("tp", "matched")])

    def test_plain_miss(self):
        r = run_match(scan_doc(), truth_doc([entry()]))
        self.assertEqual(kinds(r), [("fn", "not_detected")])

    def test_wrong_class_right_location(self):
        r = run_match(scan_doc([finding(cls="xss")]), truth_doc([entry()]))
        self.assertEqual(kinds(r), [("fn", "wrong_class_same_location"), ("fp", "spurious")])

    def test_right_class_wrong_parameter(self):
        r = run_match(scan_doc([finding(param="other")]), truth_doc([entry()]))
        self.assertEqual(kinds(r), [("fn", "right_class_wrong_parameter"), ("fp", "spurious")])

    def test_right_class_wrong_endpoint(self):
        r = run_match(scan_doc([finding(endpoint="GET /elsewhere")]), truth_doc([entry()]))
        self.assertEqual(kinds(r), [("fn", "right_class_wrong_endpoint"), ("fp", "spurious")])

    def test_stage_failure_beats_other_reasons(self):
        stages = [{"stage_id": "stage_07", "status": "timeout", "duration_ms": 5}]
        r = run_match(scan_doc(stages=stages), truth_doc([entry()]))
        self.assertEqual(kinds(r), [("fn", "stage_timeout")])
        self.assertEqual(r["failed_stages"], ["stage_07"])

    def test_stage_not_run(self):
        r = run_match(scan_doc(stages=[]), truth_doc([entry()]))
        self.assertEqual(kinds(r), [("fn", "stage_not_run")])

    def test_empty_ground_truth_parameter_matches_any(self):
        r = run_match(scan_doc([finding(param="whatever")]), truth_doc([entry(param="")]))
        self.assertEqual(kinds(r), [("tp", "matched")])

    def test_optional_entries_do_not_count_as_fn_or_fp(self):
        hit = run_match(scan_doc([finding()]), truth_doc([entry(must=False)]))
        self.assertEqual(kinds(hit), [("tp_optional", "matched")])
        miss = run_match(scan_doc(), truth_doc([entry(must=False)]))
        self.assertEqual(miss["counts"]["fn"], 0)

    def test_trap_triggered_and_avoided(self):
        trap = {"trap_id": "t1", "vuln_class": "sqli", "location": {"endpoint": "GET /safe", "parameter": "q"},
                "expected_stage": "stage_07", "reason": "r"}
        fp = run_match(scan_doc([finding(endpoint="GET /safe")]), truth_doc(traps=[trap]))
        self.assertEqual(kinds(fp), [("fp", "trap_triggered")])
        tn = run_match(scan_doc(), truth_doc(traps=[trap]))
        self.assertEqual(kinds(tn), [("tn", "trap_avoided")])

    def test_clean_location(self):
        clean = {"check_id": "c1", "vuln_class": "sqli", "endpoint": "GET /clean", "expected_stage": "stage_07"}
        self.assertEqual(kinds(run_match(scan_doc(), truth_doc(clean=[clean]))), [("tn", "clean_location_ok")])
        flagged = run_match(scan_doc([finding(endpoint="GET /clean", param="")]), truth_doc(clean=[clean]))
        self.assertEqual(kinds(flagged), [("fp", "clean_location_flagged")])

    def test_spurious_finding(self):
        r = run_match(scan_doc([finding()]), truth_doc())
        self.assertEqual(kinds(r), [("fp", "spurious")])

    def test_finding_consumed_once(self):
        two = truth_doc([entry("e1"), entry("e2")])
        r = run_match(scan_doc([finding()]), two)
        self.assertEqual(sorted(o["kind"] for o in r["outcomes"]), ["fn", "tp"])

    def test_duplicate_findings_count_once(self):
        r = run_match(scan_doc([finding("f1", conf=0.5), finding("f2", cls="sqli", conf=0.8)]), truth_doc([entry()]))
        self.assertEqual(r["counts"]["tp"], 1)
        self.assertEqual(r["counts"]["fp"], 0)


def outcomes(tp=0, fp=0, fn=0, tn=0, cls="sqli", stage="stage_07", severity="critical"):
    base = {"vuln_class": cls, "stage_id": stage, "severity": severity, "duration_ms": 100.0}
    result = []
    for kind, n in (("tp", tp), ("fp", fp), ("fn", fn), ("tn", tn)):
        result.extend({**base, "kind": kind} for _ in range(n))
    return result


class MetricsTests(unittest.TestCase):
    def test_hand_computed_values(self):
        s = metrics_v2.summarize(outcomes(tp=8, fp=2, fn=2, tn=8))
        self.assertEqual(s["precision"]["value"], 0.8)
        self.assertEqual(s["recall"]["value"], 0.8)
        self.assertEqual(s["f1"]["value"], 0.8)
        self.assertEqual(s["false_positive_rate"]["value"], 0.2)
        self.assertEqual(s["false_negative_rate"]["value"], 0.2)

    def test_wilson_interval(self):
        low, high = metrics_v2.wilson_interval(8, 10)
        self.assertAlmostEqual(low, 0.4902, places=3)
        self.assertAlmostEqual(high, 0.9433, places=3)
        self.assertIsNone(metrics_v2.wilson_interval(0, 0))

    def test_too_few_samples_is_inconclusive_not_zero(self):
        s = metrics_v2.summarize(outcomes(tp=1, fn=1))
        self.assertEqual(s["recall"]["status"], "inconclusive")
        self.assertIsNone(s["recall"]["value"])
        self.assertIsNone(s["f1"]["value"])

    def test_zero_denominator_is_inconclusive(self):
        s = metrics_v2.summarize([])
        self.assertIsNone(s["precision"]["value"])
        self.assertEqual(s["time_to_find"]["status"], "unavailable")

    def test_all_misses_gives_real_zero_recall(self):
        s = metrics_v2.summarize(outcomes(fn=5))
        self.assertEqual(s["recall"]["value"], 0.0)
        self.assertEqual(s["recall"]["status"], "ok")

    def test_breakdowns(self):
        data = outcomes(tp=3, cls="sqli", stage="stage_07") + outcomes(fn=3, cls="xss_reflected", stage="stage_08", severity="medium")
        agg = metrics_v2.aggregate(data)
        self.assertEqual(sorted(agg["by_class"]), ["sqli", "xss_reflected"])
        self.assertEqual(agg["by_stage"]["stage_08"]["recall"]["value"], 0.0)
        self.assertEqual(agg["by_severity"]["critical"]["tp"], 3)

    def test_optional_outcomes_ignored(self):
        data = outcomes(tp=3) + [{"kind": "tp_optional", "vuln_class": "sqli", "stage_id": "s", "severity": "low"}]
        self.assertEqual(metrics_v2.aggregate(data)["overall"]["tp"], 3)

    def test_critical_regression_detection(self):
        base = metrics_v2.aggregate(outcomes(tp=8, fn=2))
        worse = metrics_v2.aggregate(outcomes(tp=5, fn=5))
        better = metrics_v2.aggregate(outcomes(tp=9, fn=1))
        self.assertEqual(metrics_v2.critical_regressions(base, worse, ["sqli"])[0]["status"], "regression")
        self.assertEqual(metrics_v2.critical_regressions(base, better, ["sqli"]), [])
        self.assertEqual(metrics_v2.critical_regressions(base, better, ["ssrf"])[0]["status"], "inconclusive")
        tiny = metrics_v2.aggregate(outcomes(tp=1, fn=1))
        self.assertEqual(metrics_v2.critical_regressions(base, tiny, ["sqli"])[0]["status"], "inconclusive")

    def test_deterministic_output(self):
        data = outcomes(tp=4, fp=1, fn=2, tn=3)
        self.assertEqual(json.dumps(metrics_v2.aggregate(data), sort_keys=True), json.dumps(metrics_v2.aggregate(list(data)), sort_keys=True))


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = corpus_loader.load_manifest(ROOT)
        cls.summary = corpus_loader.corpus_summary(cls.manifest)

    def test_size_and_coverage(self):
        self.assertGreaterEqual(self.summary["total_cases"], 300)
        self.assertEqual(self.summary["classes"], len(CLASSES))
        self.assertGreaterEqual(self.summary["holdout_fraction"], 0.25)
        for cls, counts in self.summary["per_class"].items():
            self.assertGreaterEqual(counts["holdout"], 4, cls)

    def test_all_categories_present_per_class(self):
        seen = {}
        for c in self.manifest["cases"]:
            seen.setdefault(c["vuln_class"], set()).add(c["category"])
        for cls, cats in seen.items():
            self.assertEqual(cats, {"positive", "edge", "negative", "malformed", "false_positive_trap"}, cls)

    def test_every_case_loads_and_is_marked_not_real(self):
        count = 0
        for case in corpus_loader.iter_cases(ROOT, self.manifest):
            count += 1
            self.assertFalse(case["provenance"]["is_real_recording"])
        self.assertEqual(count, self.summary["total_cases"])

    def test_critical_classes_known(self):
        self.assertTrue(set(CRITICAL_CLASSES) <= set(CLASSES))

    def test_tampering_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp) / "q"
            shutil.copytree(ROOT / "benchmarks", tmp_root / "benchmarks")
            shutil.copytree(ROOT / "contracts", tmp_root / "contracts")
            manifest = corpus_loader.load_manifest(tmp_root)
            victim = tmp_root / "benchmarks" / "corpus" / manifest["cases"][0]["path"]
            victim.write_text(victim.read_text() + " ", encoding="utf-8")
            with self.assertRaises(corpus_loader.CorpusError):
                list(corpus_loader.iter_cases(tmp_root, manifest))

    def test_manifest_edit_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp) / "q"
            shutil.copytree(ROOT / "benchmarks", tmp_root / "benchmarks")
            path = tmp_root / "benchmarks" / "manifests" / "real-v1.json"
            data = json.loads(path.read_text())
            data["cases"][0]["split"] = "train" if data["cases"][0]["split"] == "holdout" else "holdout"
            path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
            with self.assertRaises(corpus_loader.CorpusError):
                corpus_loader.load_manifest(tmp_root)


class BaselineRunTests(unittest.TestCase):
    def test_baseline_is_reproducible_and_complete(self):
        a = run_baseline.run(ROOT)
        b = run_baseline.run(ROOT)
        self.assertEqual(a["metrics_hash"], b["metrics_hash"])
        for key in ("corpus_has_minimum_cases", "corpus_has_minimum_classes", "holdout_fraction_ok", "holdout_per_class_ok"):
            self.assertTrue(a["corpus_checks"][key], key)
        overall = a["metrics"]["holdout"]["overall"]
        self.assertEqual(overall["recall"]["status"], "ok")
        self.assertIsNotNone(a["targets_for_later_steps"]["holdout_recall_target"])
        self.assertIn("provenance_warning", a)

    def test_no_train_holdout_overlap(self):
        manifest = corpus_loader.load_manifest(ROOT)
        ids = [c["case_id"] for c in manifest["cases"]]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step1.py
# ============================================================================
ROOT__step1 = (Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution")
sys.path.insert(0, str(ROOT__step1 / "python"))

from bridge import analyzer_bridge  # noqa: E402
from config_contract import load_contract  # noqa: E402
from ingest.evidence_pipeline import build_bundle  # noqa: E402


def scan(run_id="scan-1"):
    return {"schema_version": "scan-result-v1", "run_id": run_id, "timestamp": "2026-01-01T00:00:00Z",
            "target_id": "app.test", "analyzer_version": "1.0",
            "stages": [{"stage_id": "http_probing", "status": "ok", "duration_ms": 5}],
            "findings": [{"finding_id": "f1", "vuln_class": "sql_injection", "cwe": "CWE-89", "owasp": "A03:2021",
                          "severity": "high", "confidence": 0.9, "location": {"endpoint": "GET /a"},
                          "evidence": "verdict=CONFIRMED evidence_ids=e1", "stage_id": "http_probing",
                          "duration_ms": 0}]}


class Step1Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.inbox = Path(self.tmp.name) / "state" / "inbox"
        self.inbox.mkdir(parents=True)

    def write(self, path, doc):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")

    def test_contract_is_stable(self):
        self.assertEqual(load_contract(ROOT__step1)["fingerprint"], load_contract(ROOT__step1)["fingerprint"])

    def test_provenance_controls_verification(self):
        self.write(self.inbox / "scan-1.json", scan())
        first = build_bundle(ROOT__step1, self.inbox)["executions"][0]
        self.assertEqual(first["records"][0]["status"], "unverified")
        self.write(Path(self.tmp.name) / "provenance" / "scan-1.json", {"verified": True, "target_id": "app.test"})
        second = build_bundle(ROOT__step1, self.inbox)["executions"][0]
        self.assertEqual(second["records"][0]["status"], "verified")
        self.assertEqual(first["execution_id"], second["execution_id"])

    def test_ground_truth_and_malformed_input(self):
        self.write(self.inbox / "scan-1.json", scan())
        (self.inbox / "bad.json").write_text("{", encoding="utf-8")
        self.write(self.inbox / "truth" / "app.test.json", {
            "schema_version": "ground-truth-v1", "target_id": "app.test", "entries": [], "traps": [],
            "clean_locations": []})
        bundle = build_bundle(ROOT__step1, self.inbox)
        self.assertEqual(len(bundle["rejected"]), 1)

    def test_bridge_rejects_unlisted_target(self):
        with self.assertRaises(ValueError):
            analyzer_bridge.pull("https://not-allowed.test")

    def test_bridge_returns_new_evidence(self):
        base = Path(self.tmp.name)

        def fake_run(*_args, **_kwargs):
            self.write(base / "QR upgradation" / "provenance" / "s.json", {"scan_id": "s"})
            return mock.Mock(returncode=0, stderr="")

        cfg = {"analyzer_path": base, "scan_command": ["x"], "allowed_targets": ["https://a.test"]}
        with mock.patch.object(analyzer_bridge.subprocess, "run", fake_run):
            result = analyzer_bridge.pull("https://a.test", cfg)
        self.assertEqual(result["executions"][0]["scan_id"], "s")


if __name__ == "__main__":
    unittest.main()

"""RIFTAVYR Evolution step 2: reasoning, taxonomy and root-cause engine.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_step2_reasoning.py
- tests/riftavyr_evolution/test_step2.py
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


import copy  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_step2_reasoning.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"
sys.path.insert(0, str(ROOT / "python"))

from ingest.taxonomy import CLASSES  # noqa: E402
from knowledge.knowledge_store import KnowledgeError, KnowledgeStore, entry_hash  # noqa: E402
from learning.pattern_miner_v2 import mine  # noqa: E402
from reasoning import failure_taxonomy as tax  # noqa: E402
from reasoning.confidence_calibrator import apply_correction, build_correction_map, ece_after, reliability  # noqa: E402
from reasoning.hypothesis_builder import build_hypotheses  # noqa: E402
from reasoning.root_cause_engine import coverage, diagnose, diagnose_all  # noqa: E402
from worker import handle_request  # noqa: E402

STORE = KnowledgeStore(ROOT)


def clone_root() -> Path:
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree(ROOT / "knowledge", tmp / "knowledge")
    (tmp / "contracts" / "schemas").mkdir(parents=True)
    shutil.copy(ROOT / "contracts" / "schemas" / "vuln-knowledge-v1.schema.json", tmp / "contracts" / "schemas")
    return tmp


def rewrite(tmp: Path, mutate) -> None:
    import hashlib
    kfile = tmp / "knowledge" / "vuln_knowledge.json"
    doc = json.loads(kfile.read_text())
    mutate(doc)
    data = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()
    kfile.write_bytes(data)
    mf = tmp / "knowledge" / "manifest.json"
    m = json.loads(mf.read_text())
    m["files"]["vuln_knowledge.json"] = hashlib.sha256(data).hexdigest()
    mf.write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")


def fn(reason, cls="sqli", endpoint="GET /rest/products/search", stage="stage_07"):
    return {"kind": "fn", "reason": reason, "vuln_class": cls, "endpoint": endpoint, "parameter": "q", "stage_id": stage,
            "severity": "high", "ref_id": "e1", "finding_id": None, "confidence": None, "duration_ms": None}


def fp(reason="spurious", cls="xss_reflected", conf=0.6, fid="f1"):
    return {"kind": "fp", "reason": reason, "vuln_class": cls, "endpoint": "GET /search", "parameter": "q", "stage_id": "stage_08",
            "severity": "medium", "ref_id": None, "finding_id": fid, "confidence": conf, "duration_ms": 10.0}


def scan_with(evidence, fid="f1", dups=0):
    return {"findings": [{"finding_id": fid, "evidence": evidence}], "duplicates_removed": dups}


class KnowledgeTests(unittest.TestCase):
    def test_minimum_entries_and_mappings(self):
        self.assertGreaterEqual(len(STORE.entries), 150)
        self.assertEqual({e["class"] for e in STORE.entries}, set(CLASSES))
        for e in STORE.entries:
            self.assertTrue(e["cwe"].startswith("CWE-"))
            self.assertRegex(e["owasp_top10"], r"^A\d\d:2021$")
            self.assertTrue(e["owasp_api_top10"])
            self.assertEqual(entry_hash(e), e["hash"])

    def test_queries(self):
        self.assertEqual(len(STORE.for_class("sqli")), 8)
        self.assertEqual(STORE.for_class("nope"), [])
        self.assertGreaterEqual(len(STORE.for_cwe("CWE-79")), 24)
        self.assertTrue(STORE.confirming_signals("sqli"))
        self.assertTrue(STORE.false_positive_causes("xss_reflected"))
        self.assertEqual(STORE.get("VK-SQLI-01")["class"], "sqli")
        self.assertIsNone(STORE.get("missing"))
        self.assertEqual(STORE.miss_cause_shares("nope"), {})

    def test_all_causes_exist_in_taxonomy(self):
        for e in STORE.entries:
            for c in e["miss_causes"] + e["false_positive_causes"]:
                self.assertTrue(tax.is_known(c), c)

    def test_tampered_entry_rejected(self):
        tmp = clone_root()
        try:
            rewrite(tmp, lambda d: d["entries"][0].__setitem__("title", "changed"))
            with self.assertRaises(KnowledgeError):
                KnowledgeStore(tmp)
        finally:
            shutil.rmtree(tmp)

    def test_file_hash_mismatch(self):
        tmp = clone_root()
        try:
            with open(tmp / "knowledge" / "rule_library.json", "a") as fh:
                fh.write(" ")
            with self.assertRaises(KnowledgeError):
                KnowledgeStore(tmp)
        finally:
            shutil.rmtree(tmp)

    def test_duplicate_id_rejected(self):
        tmp = clone_root()
        try:
            def m(d):
                d["entries"][1] = copy.deepcopy(d["entries"][0])
            rewrite(tmp, m)
            with self.assertRaises(KnowledgeError):
                KnowledgeStore(tmp)
        finally:
            shutil.rmtree(tmp)

    def test_bad_cwe_and_empty_field_rejected(self):
        for field, value in (("cwe", "CWE-X"), ("symptoms", [""]), ("owasp_top10", "")):
            tmp = clone_root()
            try:
                def m(d, field=field, value=value):
                    e = d["entries"][0]
                    e[field] = value
                    e["hash"] = entry_hash(e)
                rewrite(tmp, m)
                with self.assertRaises(KnowledgeError):
                    KnowledgeStore(tmp)
            finally:
                shutil.rmtree(tmp)

    def test_corrupt_and_missing_files(self):
        tmp = clone_root()
        try:
            (tmp / "knowledge" / "vuln_knowledge.json").write_text("{not json")
            with self.assertRaises(KnowledgeError):
                KnowledgeStore(tmp, verify=False)
            (tmp / "knowledge" / "manifest.json").unlink()
            with self.assertRaises(KnowledgeError):
                KnowledgeStore(tmp)
        finally:
            shutil.rmtree(tmp)

    def test_version_mismatch(self):
        tmp = clone_root()
        try:
            rewrite(tmp, lambda d: d.__setitem__("version", "9.9.9"))
            with self.assertRaises(KnowledgeError):
                KnowledgeStore(tmp)
        finally:
            shutil.rmtree(tmp)

    def test_unknown_class_rejected(self):
        tmp = clone_root()
        try:
            def m(d):
                e = d["entries"][0]
                e["class"] = "made_up"
                e["hash"] = entry_hash(e)
            rewrite(tmp, m)
            with self.assertRaises(KnowledgeError):
                KnowledgeStore(tmp)
        finally:
            shutil.rmtree(tmp)


class RootCauseScenarios(unittest.TestCase):
    def check(self, outcome, cause, scan=None, min_conf=0.5):
        d = diagnose(outcome, STORE, scan)
        self.assertEqual(d["cause"], cause, d)
        self.assertTrue(d["evidence"])
        if cause != tax.UNKNOWN:
            self.assertGreaterEqual(d["confidence"], min_conf)

    def test_stage_level_misses(self):
        for cls in ("sqli", "ssrf", "xxe", "csrf"):
            self.check(fn("stage_not_run", cls), "stage_skipped_or_crashed")
            self.check(fn("stage_timeout", cls), "timing_too_short")
        for reason in ("stage_error", "stage_skipped"):
            for cls in ("sqli", "jwt_flaws"):
                self.check(fn(reason, cls), "stage_skipped_or_crashed")

    def test_location_misses(self):
        for cls in ("sqli", "xss_reflected", "api_bola", "mass_assignment"):
            self.check(fn("wrong_class_same_location", cls), "response_not_recognized")
            self.check(fn("right_class_wrong_parameter", cls), "wrong_probe")

    def test_not_detected_uses_knowledge_for_every_class(self):
        for cls in CLASSES:
            d = diagnose(fn("not_detected", cls, endpoint="GET /plain/path"), STORE)
            self.assertIn(d["cause"], STORE.miss_cause_shares(cls), cls)
            self.assertIn(d["rule"], ("R6",))

    def test_hint_driven_misses(self):
        self.check(fn("not_detected", "broken_access_control", "GET /rest/basket/{id}"), "state_auth_missing", min_conf=0.8)
        self.check(fn("not_detected", "api_bola", "GET /api/users/{id}"), "state_auth_missing", min_conf=0.8)
        self.check(fn("not_detected", "ssrf", "POST /fetch"), "blind_no_visible_output", min_conf=0.8)
        self.check(fn("not_detected", "xxe", "POST /import"), "blind_no_visible_output", min_conf=0.8)
        self.check(fn("not_detected", "insecure_deserialization", "POST /restore"), "blind_no_visible_output", min_conf=0.8)
        self.check(fn("not_detected", "broken_access_control", "GET /plain/path"), "duplicate_suppression_too_aggressive", scan={"findings": [], "duplicates_removed": 2}, min_conf=0.8)
        self.check(fn("right_class_wrong_endpoint", "open_redirect", "GET /plain/path"), "no_probe_sent", min_conf=0.6)
        self.check(fn("not_detected", "xss_stored", "POST /comments"), "second_order_trigger_missing", min_conf=0.8)

    def test_unknown_when_no_knowledge(self):
        self.check(fn("not_detected", "other"), tax.UNKNOWN)

    def test_tie_lowers_confidence(self):
        d = diagnose(fn("not_detected", "sqli", "GET /plain/path"), STORE)
        self.assertLess(d["confidence"], 0.7)

    def test_false_positive_text_cues(self):
        cases = [
            ("input was reflected in the page body", "reflection_mistaken_for_execution"),
            ("marker echoed back inside a text node", "reflection_mistaken_for_execution"),
            ("the page is encoded and escaped", "reflection_mistaken_for_execution"),
            ("generic error page returned", "generic_error_page"),
            ("server returned an exception text", "generic_error_page"),
            ("stack trace style output", "generic_error_page"),
            ("shared template footer matched", "shared_template_noise"),
            ("banner present on every page", "shared_template_noise"),
            ("static header content matched", "shared_template_noise"),
            ("slow response timing seen", "weak_signal_trusted"),
            ("response length differ slightly", "weak_signal_trusted"),
            ("size jitter only", "weak_signal_trusted"),
        ]
        for cls in ("xss_reflected", "sqli", "ssrf"):
            for text, cause in cases:
                self.check(fp("trap_triggered", cls), cause, scan_with(text))

    def test_false_positive_reason_defaults(self):
        self.check(fp("trap_triggered", conf=0.6), "weak_signal_trusted", scan_with("plain"))
        self.check(fp("clean_location_flagged", conf=0.6), "shared_template_noise", scan_with("plain"))
        self.check(fp("spurious", conf=0.6), "weak_signal_trusted", scan_with("plain"))
        self.check(fp("spurious", conf=0.95), "confidence_too_high_for_evidence", scan_with("plain"))
        self.check(fp("trap_triggered", conf=0.95), "confidence_too_high_for_evidence", scan_with("plain"))

    def test_false_positive_without_scan_context(self):
        self.check(fp("spurious", conf=0.5), "weak_signal_trusted")
        self.check(fp("made_up_reason", conf=0.5), tax.UNKNOWN)

    def test_non_errors_are_ignored(self):
        for kind in ("tp", "tn", "tp_optional", "fn_optional"):
            self.assertIsNone(diagnose({**fn("x"), "kind": kind}, STORE))

    def test_scenario_count_and_cause_coverage(self):
        seen = set()
        for cls in CLASSES:
            for endpoint in ("GET /plain/path", "GET /x/{id}"):
                seen.add(diagnose(fn("not_detected", cls, endpoint), STORE)["cause"])
        for reason in ("stage_not_run", "stage_timeout", "wrong_class_same_location", "right_class_wrong_parameter"):
            seen.add(diagnose(fn(reason), STORE)["cause"])
        seen.add(diagnose(fn("not_detected", "broken_access_control"), STORE, {"findings": [], "duplicates_removed": 1})["cause"])
        for text in ("reflected", "generic error", "shared template", "timing"):
            seen.add(diagnose(fp("trap_triggered"), STORE, scan_with(text))["cause"])
        seen.add(diagnose(fp("spurious", conf=0.95), STORE, scan_with("plain"))["cause"])
        seen.add(diagnose(fn("not_detected", "xss_stored", "POST /comments"), STORE)["cause"])
        missing = set(tax.CAUSES) - {tax.UNKNOWN} - seen
        self.assertEqual(missing, set(), f"causes without a scenario: {missing}")

    def test_coverage_helper(self):
        ds = diagnose_all([fn("stage_not_run"), fn("not_detected", "other")], STORE)
        self.assertEqual(coverage(ds), {"total": 2, "known": 1, "unknown": 1, "known_fraction": 0.5})
        self.assertIsNone(coverage([])["known_fraction"])


class HypothesisTests(unittest.TestCase):
    def diag(self, n, cause="response_not_recognized", cls="sqli", conf=0.8):
        return [{"cause": cause, "confidence": conf, "vuln_class": cls, "stage_id": "stage_07", "ref_id": f"e{i}", "finding_id": None} for i in range(n)]

    def test_grouping_dedup_and_link(self):
        hs = build_hypotheses(self.diag(3) + self.diag(2))
        self.assertEqual(len(hs), 1)
        self.assertEqual(hs[0]["expected_improvement"]["affected_outcomes"], 5)
        self.assertEqual(hs[0]["motivating_outcomes"], ["e0", "e1", "e2"])
        self.assertTrue(hs[0]["falsification_test"])
        self.assertEqual(hs[0]["artifact_type"], "rule")

    def test_ranking_prefers_more_evidence_and_lower_risk(self):
        hs = build_hypotheses(self.diag(10, "response_not_recognized") + self.diag(1, "timing_too_short", "xxe"))
        self.assertEqual(hs[0]["cause"], "response_not_recognized")
        self.assertEqual([h["rank"] for h in hs], [1, 2])

    def test_failed_hypotheses_excluded(self):
        first = build_hypotheses(self.diag(4))
        again = build_hypotheses(self.diag(4), failed_ids={first[0]["hypothesis_id"]})
        self.assertEqual(again, [])

    def test_unknown_and_low_confidence_skipped(self):
        self.assertEqual(build_hypotheses(self.diag(3, tax.UNKNOWN)), [])
        self.assertEqual(build_hypotheses(self.diag(3, conf=0.2)), [])

    def test_false_positive_direction(self):
        h = build_hypotheses(self.diag(3, "weak_signal_trusted"))[0]
        self.assertEqual(h["expected_improvement"]["metric"], "false_positive_rate")
        self.assertEqual(h["mutation"], "tighten")

    def test_deterministic(self):
        self.assertEqual(build_hypotheses(self.diag(4)), build_hypotheses(self.diag(4)))


class WorkerReasoningOperations(unittest.TestCase):
    def request(self, operation, payload):
        return handle_request({
            "version": "1.0",
            "request_id": "reasoning_test",
            "operation": operation,
            "payload": payload,
        })

    def test_knowledge_summary(self):
        response = self.request("knowledge_summary", {})
        self.assertEqual(response["status"], "ok")
        self.assertEqual(response["result"]["version"], STORE.version)
        self.assertEqual(response["result"]["entries"], len(STORE.entries))

    def test_reason_outcomes(self):
        response = self.request("reason_outcomes", {"outcomes": [fn("stage_not_run")]})
        self.assertEqual(response["status"], "ok")
        result = response["result"]
        self.assertEqual(result["coverage"], {"total": 1, "known": 1, "unknown": 0, "known_fraction": 1.0})
        self.assertEqual(result["diagnoses"][0]["cause"], "stage_skipped_or_crashed")
        self.assertEqual(len(result["hypotheses"]), 1)

    def test_reason_outcomes_rejects_invalid_payload(self):
        for payload in ({"outcomes": "invalid"}, {"outcomes": [], "failed_hypothesis_ids": "invalid"}):
            with self.subTest(payload=payload):
                response = self.request("reason_outcomes", payload)
                self.assertEqual(response["status"], "error")
                self.assertEqual(response["error"]["code"], "INVALID_PAYLOAD")


def tp_fp(conf, correct, n=1, cls="sqli", stage="stage_07"):
    return [{"kind": "tp" if correct else "fp", "confidence": conf, "vuln_class": cls, "stage_id": stage} for _ in range(n)]


class CalibrationTests(unittest.TestCase):
    def test_perfect_calibration_has_zero_ece(self):
        data = tp_fp(0.95, True, 19) + tp_fp(0.95, False, 1)
        self.assertAlmostEqual(reliability(data)["ece"], 0.0, places=6)

    def test_overconfidence_detected_and_corrected(self):
        data = tp_fp(0.95, True, 10) + tp_fp(0.95, False, 10)
        before = reliability(data)["ece"]
        corr = build_correction_map(data, min_bin_samples=5)
        self.assertGreater(before, 0.4)
        self.assertAlmostEqual(apply_correction(0.95, corr), 0.5, places=6)
        self.assertLess(ece_after(data, corr), 0.01)

    def test_sparse_bins_keep_identity(self):
        data = tp_fp(0.95, False, 2)
        corr = build_correction_map(data, min_bin_samples=5)
        self.assertEqual(apply_correction(0.95, corr), 0.95)

    def test_empty_input(self):
        self.assertIsNone(reliability([])["ece"])

    def test_monotone_repair(self):
        data = tp_fp(0.15, True, 10) + tp_fp(0.55, False, 10) + tp_fp(0.95, False, 10)
        corr = build_correction_map(data, min_bin_samples=5)
        vals = [v for v in corr["groups"]["all"]["bins"].values() if v is not None]
        self.assertEqual(vals, sorted(vals))

    def test_per_class_key(self):
        data = tp_fp(0.95, True, 10, "sqli") + tp_fp(0.95, False, 10, "xss_dom")
        corr = build_correction_map(data, key="vuln_class")
        self.assertEqual(apply_correction(0.95, corr, "sqli"), 1.0)
        self.assertEqual(apply_correction(0.95, corr, "xss_dom"), 0.0)


def err_outcomes(stage, cls, errors, total, kind_err="fn", kind_ok="tp"):
    return [{"kind": kind_err, "stage_id": stage, "vuln_class": cls, "reason": "not_detected"} for _ in range(errors)] + \
           [{"kind": kind_ok, "stage_id": stage, "vuln_class": cls, "reason": "matched"} for _ in range(total - errors)]


class PatternTests(unittest.TestCase):
    def test_pattern_in_train_and_holdout_accepted(self):
        r = mine(err_outcomes("s1", "sqli", 8, 10), err_outcomes("s1", "sqli", 3, 4))
        self.assertEqual(len(r["accepted"]), 1)

    def test_train_only_pattern_rejected(self):
        r = mine(err_outcomes("s1", "sqli", 9, 10), err_outcomes("s1", "sqli", 0, 5))
        self.assertEqual(r["accepted"], [])
        self.assertEqual(len(r["rejected"]), 1)

    def test_no_holdout_samples_rejected(self):
        r = mine(err_outcomes("s1", "sqli", 9, 10), [])
        self.assertEqual(r["accepted"], [])

    def test_holdout_rate_inconsistent_rejected(self):
        r = mine(err_outcomes("s1", "sqli", 9, 10), err_outcomes("s1", "sqli", 1, 8))
        self.assertEqual(r["accepted"], [])

    def test_small_train_sample_ignored(self):
        r = mine(err_outcomes("s1", "sqli", 3, 3), err_outcomes("s1", "sqli", 3, 3))
        self.assertEqual(r["accepted"] + r["rejected"], [])


class BenchmarkAcceptance(unittest.TestCase):
    @unittest.skipUnless((ROOT / "benchmarks" / "manifests" / "real-v1.json").exists(), "corpus not generated")
    def test_at_least_85_percent_non_unknown(self):
        from reasoning.run_step2 import run
        report = run(ROOT)
        self.assertGreaterEqual(report["diagnosis_coverage"]["known_fraction"], 0.85)
        self.assertGreater(len(report["hypotheses"]), 0)


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step2.py
# ============================================================================
ROOT__step2 = (Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution")
sys.path.insert(0, str(ROOT__step2 / "python"))

from ai.guard import grounding, parse_json_object  # noqa: E402
from ai.prompts import build_request  # noqa: E402
from ai.providers import OfflineProvider  # noqa: E402
from ai.router import ModelRouter, fit_prompt, load_ai_config  # noqa: E402
from context.code_index import build_index, disconnected  # noqa: E402
from evaluation import intel_bench  # noqa: E402
from memory.store import MemoryStore  # noqa: E402
from reasoning.ai_reasoner import reconcile  # noqa: E402
from reasoning.self_assessment import assess_capabilities  # noqa: E402


class FakeClock:
    def __init__(self):
        self.t = 1_700_000_000.0

    def __call__(self):
        return self.t


class AITest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmpdir = Path(self.tmp.name)

    def _enable_offline_qito(self):
        from unittest import mock

        import qito
        from qito import QITO, configured_transport
        from qito.runtime_config import AIExecutionSettings, APITransportSettings
        from qito.transport import TransportReply

        class _Transport:
            async def generate(self, request):
                text = json.dumps({
                    "classification": "root_cause", "cause": "timing_too_short",
                    "confidence": 0.88, "supporting_refs": ["ev:1"],
                    "contradicting_refs": [], "alternatives": [],
                    "falsification_test": "A holdout case without the failure would contradict this.",
                    "reasoning": "restated from the deterministic rule diagnosis",
                }, sort_keys=True)
                return TransportReply(text, 7, 3, finish_reason="stop")

        settings = AIExecutionSettings(
            enabled=True, transport="api",
            api=APITransportSettings(
                provider="offline", model="o", base_url="https://offline.invalid/v1",
                api_key_env="RIFTAVYR_UNIT_TEST_KEY",
            ),
        )
        patches = [
            mock.patch.object(configured_transport, "OpenAICompatibleTransport",
                              lambda config, credentials: _Transport()),
            mock.patch.dict(os.environ, {"RIFTAVYR_UNIT_TEST_KEY": "k"}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        controller = QITO(ai_settings=settings)
        shared = mock.patch.object(qito, "shared_controller", lambda: controller)
        shared.start()
        self.addCleanup(shared.stop)

    def router(self):
        r = ModelRouter(ROOT__step2, usage_db=self.tmpdir / "u.db",
                        providers={"offline": OfflineProvider("offline", {"kind": "offline", "model": "o", "local": True, "quality": 1})})
        r.cfg["routes"] = {k: ["offline"] for k in r.cfg["routes"]}
        return r

    def test_config_valid(self):
        self.assertIn("offline", load_ai_config(ROOT__step2)["providers"])

    def test_router_validates_and_grounds(self):
        self._enable_offline_qito()
        ctx = {"evidence_ids": ["ev:1"], "items": [], "rule_diagnosis": {"cause": "timing_too_short", "confidence": 0.88}, "repeat_count": 2}
        resp = self.router().call(build_request("root_cause", ctx, "diagnose"))
        self.assertTrue(resp.ok)
        self.assertEqual(resp.parsed["cause"], "timing_too_short")
        self.assertTrue(resp.parsed["_grounding"]["supported"])
        self.assertEqual(self.router().ledger.compare_providers()[0]["calls"], 1)

    def test_ungrounded_output_never_overrides_rules(self):
        rule = {"cause": "timing_too_short", "confidence": 0.6}
        model = {"cause": "probe_blocked", "confidence": 0.99, "classification": "root_cause"}
        self.assertEqual(reconcile(rule, model, False, 3)["cause"], "timing_too_short")
        self.assertEqual(reconcile(rule, model, True, 3)["decision"], "model_override")

    def test_grounding_flags_invented_refs(self):
        g = grounding({"supporting_refs": ["ev:x"]}, {"ev:1"})
        self.assertFalse(g["supported"])
        self.assertEqual(g["invalid_refs"], ["ev:x"])

    def test_parse_json_with_fence(self):
        self.assertEqual(parse_json_object('```json\n{"a": 1}\n```'), {"a": 1})

    def test_fit_prompt_trims_items(self):
        ctx = {"items": [{"id": f"ev:{i}", "text": "x" * 400} for i in range(50)], "evidence_ids": [f"ev:{i}" for i in range(50)]}
        out = fit_prompt("head CONTEXT_JSON:" + json.dumps(ctx), 200, 1000)
        self.assertLess(len(out), 4200)

    def test_memory_hybrid_retrieval_dedup_and_restart(self):
        clock = FakeClock()
        path = self.tmpdir / "m.db"
        mem = MemoryStore(path, clock=clock)
        a = mem.remember("failure_pattern", "blind injection timed out before signal", cause="timing_too_short", vuln_class="sqli", confidence=0.7)
        b = mem.remember("failure_pattern", "blind injection timed out before signal", cause="timing_too_short", vuln_class="sqli", confidence=0.9)
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(b["version"], 2)
        mem.remember("failure_pattern", "footer banner matched rule", cause="shared_template_noise", vuln_class="xss_reflected")
        again = MemoryStore(path, clock=clock)
        top = again.search("signal arrived after timeout", vuln_class="sqli", limit=1)
        self.assertEqual(top[0]["cause"], "timing_too_short")
        self.assertEqual(again.search("anything", vuln_class="csrf"), [])

    def test_memory_rejections_aging_consolidation(self):
        clock = FakeClock()
        mem = MemoryStore(self.tmpdir / "m.db", clock=clock)
        mem.remember_rejection("hyp_abc", "loosen the rule", "recall did not move", cause="response_not_recognized")
        self.assertTrue(mem.was_rejected("hyp_abc"))
        for i in range(3):
            mem.remember("failure_pattern", f"sqli stage 18 fails timing too short variant {i}", vuln_class="sqli", stage_id="stage_18", cause="timing_too_short")
        self.assertEqual(len(mem.consolidate(min_members=3, threshold=0.5)), 1)
        clock.t += 400 * 86400
        self.assertGreater(mem.age(), 0)

    def test_code_index_and_assessment(self):
        index = build_index(ROOT__step2)
        self.assertIn("python/worker.py", index["files"])
        self.assertTrue(any(i["language"] == "go" for i in index["files"].values()))
        self.assertTrue(index["call_graph"])
        self.assertIn("modules", disconnected(index))
        statuses = {c["capability"]: c["status"] for c in assess_capabilities(ROOT__step2, index)}
        self.assertIn(statuses["ai_reasoning"], ("operational", "untested", "disconnected"))

    def test_benchmarks(self):
        report = intel_bench.run(ROOT__step2)
        self.assertEqual(report["hallucination"]["unsupported_accepted"], 0)
        self.assertTrue(report["consistency"]["consistent"])
        self.assertGreaterEqual(report["retrieval"]["precision_at_1"], 0.8)
        self.assertGreaterEqual(report["root_cause_holdout"]["accuracy"], 0.9)


if __name__ == "__main__":
    unittest.main()

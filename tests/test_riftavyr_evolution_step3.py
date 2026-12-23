"""RIFTAVYR Evolution step 3: candidate generation, patch validation and the evolution loop.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_step3_evolution.py
- tests/test_step4_loop.py
- tests/riftavyr_evolution/test_step3.py
- tests/riftavyr_evolution/test_step4.py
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
import random  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_step3_evolution.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"
sys.path.insert(0, str(ROOT / "python"))

from bridge import analyzer_bridge  # noqa: E402
from codegen.patch_proposer import PatchError, apply_patch, make_patch, propose_patches  # noqa: E402
from evaluation.replay_eval import evaluate  # noqa: E402
from knowledge.knowledge_store import KnowledgeStore  # noqa: E402
from optimization.artifact_mutators import (  # noqa: E402
    mutate_payloads,
    mutate_rules,
    mutate_stage_order,
    mutate_thresholds,
    propose_candidates,
)
from optimization.strategy_schema_v2 import SchemaError, validate_artifact, validate_mutation  # noqa: E402

STORE = KnowledgeStore(ROOT)
STATE = {
    "rules": STORE.rules,
    "families": STORE.families,
    "thresholds": {
        "confidence_cutoff": 0.5,
        "timeout_ms": 1000,
        "retry_budget": 1,
        "dedup_strictness": 0.5,
    },
    "stage_order": ["stage_01", "stage_02", "stage_03"],
}


def hyp(art, mut, cls="sqli", cause="response_not_recognized", rank=1, stage="stage_02"):
    return {
        "hypothesis_id": f"hyp_{art}{mut}{rank}", "artifact_type": art, "mutation": mut,
        "vuln_class": cls, "cause": cause, "rank": rank, "stage_id": stage,
        "statement": "s", "motivating_outcomes": ["e1"],
    }


class SchemaTests(unittest.TestCase):
    def test_closed_mutation_set(self):
        validate_mutation("rule", "tighten")
        for artifact, mutation in (
            ("rule", "reorder"), ("threshold", "add"), ("stage_order", "tighten"),
            ("payload", "merge"), ("nope", "add"),
        ):
            with self.assertRaises(SchemaError):
                validate_mutation(artifact, mutation)

    def test_artifact_validation(self):
        with self.assertRaises(SchemaError):
            validate_artifact("threshold", {"confidence_cutoff": 5})
        with self.assertRaises(SchemaError):
            validate_artifact("threshold", {"bogus": 1})
        with self.assertRaises(SchemaError):
            validate_artifact("stage_order", ["a", "a"])
        with self.assertRaises(SchemaError):
            validate_artifact("payload", {"family_id": "x", "probes": []})
        with self.assertRaises(SchemaError):
            validate_artifact("rule", {"rule_id": "x"})


class MutatorTests(unittest.TestCase):
    def test_rule_tighten_loosen_remove_add_split_merge(self):
        rng = random.Random(1)
        for mutation in ("tighten", "loosen", "remove", "add", "split", "merge"):
            result, target = mutate_rules(STATE["rules"], "sqli", mutation, rng)
            self.assertNotEqual(result, STATE["rules"], mutation)
            self.assertIn("rule_id", target)
        self.assertEqual(len(STORE.rules_for("sqli")), 3)

    def test_input_not_modified(self):
        before = json.dumps(STATE["rules"], sort_keys=True)
        mutate_rules(STATE["rules"], "sqli", "tighten", random.Random(1))
        self.assertEqual(before, json.dumps(STATE["rules"], sort_keys=True))

    def test_disallowed_mutation_rejected(self):
        with self.assertRaises(SchemaError):
            mutate_rules(STATE["rules"], "sqli", "reorder", random.Random(1))

    def test_payload_and_threshold_and_order(self):
        for mutation in ("add", "split"):
            result, _ = mutate_payloads(STATE["families"], "sqli", mutation, random.Random(2))
            self.assertNotEqual(result, STATE["families"])
        result, _ = mutate_thresholds(STATE["thresholds"], "confidence_cutoff", "tighten")
        self.assertGreater(result["confidence_cutoff"], 0.5)
        result, _ = mutate_thresholds(STATE["thresholds"], "timeout_ms", "loosen")
        self.assertGreater(result["timeout_ms"], 1000)
        order, _ = mutate_stage_order(STATE["stage_order"], "stage_02", "reorder")
        self.assertEqual(order[0], "stage_02")
        with self.assertRaises(ValueError):
            mutate_stage_order(STATE["stage_order"], "stage_01", "reorder")
        with self.assertRaises(ValueError):
            mutate_thresholds(STATE["thresholds"], "nope", "tighten")

    def test_threshold_clamped(self):
        result, _ = mutate_thresholds({"confidence_cutoff": 0.98}, "confidence_cutoff", "tighten")
        self.assertLessEqual(result["confidence_cutoff"], 0.99)

    def test_deterministic_and_budgeted(self):
        hypotheses = [
            hyp("rule", "tighten", rank=1),
            hyp("payload", "add", rank=2),
            hyp("threshold", "tighten", rank=3, cause="weak_signal_trusted"),
            hyp("stage_order", "reorder", rank=4),
        ]
        first = propose_candidates(hypotheses, STATE, seed=7, budget=3)
        second = propose_candidates(hypotheses, STATE, seed=7, budget=3)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 3)
        self.assertEqual(first[0]["hypothesis_id"], hypotheses[0]["hypothesis_id"])
        self.assertTrue(all(candidate["evidence"] for candidate in first))

    def test_unmutable_hypothesis_skipped(self):
        self.assertEqual(propose_candidates([hyp("rule", "tighten", cls="not_a_class")], STATE), [])
        self.assertEqual(propose_candidates([hyp("code_patch", "add")], STATE), [])


class PatchTests(unittest.TestCase):
    SRC = "MIN_CONF = 0.5\nRETRIES = 2\n"

    def test_apply_exact_once(self):
        patch = make_patch("adjust_constant", "a.py", "MIN_CONF = 0.5", "MIN_CONF = 0.45", "r", "h", [])
        self.assertIn("MIN_CONF = 0.45", apply_patch(self.SRC, patch))
        with self.assertRaises(PatchError):
            apply_patch("x", patch)
        with self.assertRaises(PatchError):
            apply_patch(self.SRC + self.SRC, patch)

    def test_bad_patch_rejected(self):
        with self.assertRaises(PatchError):
            make_patch("rewrite_everything", "a.py", "a", "b", "r", "h", [])
        with self.assertRaises(PatchError):
            make_patch("adjust_constant", "a.py", "a", "a", "r", "h", [])

    def test_proposer_adjusts_constants(self):
        hypotheses = [{**hyp("threshold", "loosen", cause="timing_too_short"), "statement": "s"}]
        patches = propose_patches(
            hypotheses, {"a.py": self.SRC},
            {"timing_too_short": {"file": "a.py", "constant": "MIN_CONF", "step": "0.05"}},
        )
        self.assertEqual(patches[0]["replace"], "MIN_CONF = 0.45")
        self.assertEqual(propose_patches(hypotheses, {"a.py": self.SRC}, {}), [])
        self.assertEqual(
            propose_patches(
                hypotheses, {"a.py": "none"},
                {"timing_too_short": {"file": "a.py", "constant": "MIN_CONF"}},
            ),
            [],
        )


class ReplayTests(unittest.TestCase):
    @unittest.skipUnless((ROOT / "benchmarks" / "manifests" / "real-v1.json").exists(), "corpus not generated")
    def test_replay_cutoff_and_live_needed(self):
        baseline = evaluate(ROOT, None)["metrics"]["overall"]
        candidate = {"artifact_type": "threshold", "mutation": "tighten", "after": {"confidence_cutoff": 0.9}}
        tightened = evaluate(ROOT, candidate)["metrics"]["overall"]
        self.assertLessEqual(tightened["fp"], baseline["fp"])
        self.assertLessEqual(tightened["tp"], baseline["tp"])
        self.assertEqual(
            evaluate(ROOT, {"artifact_type": "payload", "mutation": "add", "after": []}),
            {"status": "needs_live_analyzer", "metrics": None},
        )


class BridgeTests(unittest.TestCase):
    def test_apply_and_status(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "analyzer_path": Path(tmp), "scan_command": ["true"], "artifact_dir": "qaee_artifacts",
                "allowed_targets": [],
            }
            approvals = Path(tmp) / "approvals"
            approvals.mkdir()
            sha = lambda value: hashlib.sha256(  # noqa: E731
                json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            artifacts = {"rules": {"a": 1}, "thresholds": {"a": 1}}
            approval = {
                "approval_id": "x1",
                "approved_by": "op",
                "artifact_hashes": {key: sha(value) for key, value in artifacts.items()},
            }
            (approvals / "x1.json").write_text(json.dumps(approval))
            written = analyzer_bridge.apply_artifacts(artifacts, cfg, approval, approvals)
            self.assertEqual(len(written), 2)
            self.assertTrue(analyzer_bridge.status(cfg)["analyzer_found"])
            with self.assertRaises(ValueError):
                analyzer_bridge.apply_artifacts({"../../outside": []}, cfg, approval, approvals)

    def test_scan_requires_exact_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "analyzer_path": Path(tmp), "scan_command": ["echo", "{}"], "artifact_dir": "a",
                "allowed_targets": [],
            }
            with self.assertRaises(ValueError):
                analyzer_bridge.pull("t", cfg)

    def test_scan_rejects_non_contract_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "analyzer_path": Path(tmp), "scan_command": ["echo", "{}"], "artifact_dir": "a",
                "allowed_targets": ["t"],
            }
            with self.assertRaises(Exception):  # noqa: B017
                analyzer_bridge.pull("t", cfg)


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/test_step4_loop.py
# ============================================================================
sys.path.insert(0, str(ROOT / "python"))

import loop_worker  # noqa: E402


class LoopWorkerTest(unittest.TestCase):
    def test_real_corpus_pass_is_deterministic_and_small(self):
        a = loop_worker.run(ROOT, {}, 4)
        b = loop_worker.run(ROOT, {}, 4)
        self.assertEqual(a["data_hash"], b["data_hash"])
        self.assertEqual([c["id"] for c in a["candidates"]], [c["id"] for c in b["candidates"]])
        self.assertGreaterEqual(a["cases"], 300)
        self.assertLess(len(json.dumps(a)), 1 << 20)


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step3.py
# ============================================================================
ROOT__step3 = (Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution")
sys.path.insert(0, str(ROOT__step3 / "python"))

from context.assembler import load_root_causes  # noqa: E402
from evolution import patchset  # noqa: E402
from evolution.ledger import Ledger  # noqa: E402
from evolution.validator import validate  # noqa: E402


def make_repo(top: Path) -> Path:
    (top / "python").mkdir(parents=True)
    (top / "python" / "m.py").write_text("LIMIT = 1\n\ndef value():\n    return LIMIT\n")
    return top


def runner(exit_for_candidate: int):
    def run(workspace: Path, script: str, timeout: int):
        code = exit_for_candidate if workspace.name == "candidate" else 0
        return {"exit_code": code, "timed_out": False, "duration_ms": 1, "stdout": "", "stderr": ""}

    return run


class PatchSetTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = make_repo(Path(tmp.name) / "repo")
        self.base = Path(tmp.name) / "work"
        self.edit = [{"path": "python/m.py", "action": "edit", "find": "LIMIT = 1", "replace": "LIMIT = 2"}]

    def test_apply_leaves_live_source_untouched(self):
        manifest = patchset.apply(self.root, self.base, self.edit)
        self.assertIn("LIMIT = 1", (self.root / "python" / "m.py").read_text())
        self.assertIn("LIMIT = 2", (self.base / "candidate" / "python" / "m.py").read_text())
        self.assertEqual([], patchset.verify_manifest(self.base, manifest))

    def test_rejects_unsafe_changes(self):
        bad = [
            {"path": "../x.py", "action": "create", "content": "a = 1\n"},
            {"path": "config/settings.py", "action": "create", "content": "a = 1\n"},
            {"path": "python/m.py", "action": "write", "content": "LIMIT = 2\n"},
            {"path": "python/m.py", "action": "edit", "find": "absent", "replace": "x"},
            {**self.edit[0], "base_sha256": "0" * 64},
        ]
        for change in bad:
            with self.assertRaises(patchset.PatchSetError):
                patchset.render(self.root, [change])

    def test_validation_detects_regression(self):
        manifest = patchset.apply(self.root, self.base, self.edit)
        self.assertTrue(validate(self.base, manifest, runner(0))["accepted"])
        self.assertFalse(validate(self.base, manifest, runner(1))["accepted"])


class LedgerTest(unittest.TestCase):
    def test_rejections_are_remembered(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "i.db")
            spec = {"task_id": "t", "opportunity_id": "o", "hypothesis_id": None, "kind": "k", "target": "x"}
            ledger.record("c1", spec, "targeted", "rejected", {"reasons": ["go_unit fails"]})
            self.assertEqual("rejected", ledger.seen("c1"))
            self.assertIn("go_unit fails", ledger.failed_approaches("o")[0])

    def test_database_without_tables_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "empty.db"
            db.write_bytes(b"")
            self.assertEqual([], load_root_causes(db))


if __name__ == "__main__":
    unittest.main()


# ============================================================================
# Merged from legacy tests/riftavyr_evolution/test_step4.py
# ============================================================================
sys.path.insert(0, str(ROOT__step3 / "python"))

from continuous import dataset, engine, release  # noqa: E402
from continuous import evaluate as evaluate__step4  # noqa: E402

TARGET = "python/reasoning/failure_taxonomy.py"


def local_runner(workspace, script, timeout):
    started = time.time()
    proc = subprocess.run(["sh", "-c", script.replace("python3", sys.executable, 1)], cwd=workspace,
                          capture_output=True, text=True, timeout=timeout)
    return {"exit_code": proc.returncode, "timed_out": False, "stdout": proc.stdout, "stderr": proc.stderr,
            "duration_ms": int((time.time() - started) * 1000)}


class Step4Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "q"
        shutil.copytree(ROOT__step3, self.root, ignore=shutil.ignore_patterns("state", "workspaces", "releases", "__pycache__", "bin"))
        (self.root / "state").mkdir()
        self.db = self.root / "state" / "intelligence.db"

    def tearDown(self):
        self.tmp.cleanup()

    def candidate(self, cid="cnd_test"):
        base = self.root / "workspaces" / "candidates" / cid
        before = (self.root / TARGET).read_text()
        manifest = patchset.apply(self.root, base, [{"path": TARGET, "action": "write", "content": before + "\n# changed\n"}])
        spec = {"task_id": "t", "opportunity_id": "o", "hypothesis_id": None, "kind": "k", "target": TARGET}
        Ledger(self.db).record(cid, spec, "targeted", "accepted",
                               {"spec": spec, "strategy": "targeted", "manifest": manifest, "validation": {"accepted": True}, "reasons": []})
        return cid, before

    def test_unchanged_candidate_is_not_releasable(self):
        cid, _ = self.candidate()
        report = evaluate__step4.evaluate_candidate(self.root, cid, Ledger(self.db).get(cid), local_runner)
        self.assertEqual(report["verdict"], "insufficient_evidence")
        with self.assertRaises(release.ReleaseError):
            release.promote(self.root, self.db, cid, "reviewer")

    def test_release_and_verified_rollback(self):
        cid, before = self.candidate()
        record = Ledger(self.db).get(cid)
        report = self.root / "state" / "evaluations" / f"{cid}.json"
        report.parent.mkdir(parents=True)
        report.write_text(json.dumps({"verdict": "improved", "reasons": [], "manifest_hash": evaluate__step4.manifest_hash(record["manifest"])}))
        with self.assertRaises(release.ReleaseError):
            release.promote(self.root, self.db, cid, " ")
        rid = release.promote(self.root, self.db, cid, "reviewer")["release_id"]
        self.assertIn("# changed", (self.root / TARGET).read_text())
        self.assertTrue(release.rollback(self.root, self.db, "test", rid)["verified"])
        self.assertEqual((self.root / TARGET).read_text(), before)
        self.assertEqual(release.history(self.db)[-1]["status"], "rolled_back")

    def test_monitor_detects_regression(self):
        self.assertEqual(engine.monitor(self.root, self.db, local_runner)["regressions"], [])
        path = self.root / "python" / "reasoning" / "root_cause_engine.py"
        path.write_text(path.read_text() + "\n\ndef diagnose_all(outcomes, store, scan=None):\n    return []\n")
        self.assertIn("diagnosis_accuracy regressed", engine.monitor(self.root, self.db, local_runner)["regressions"])

    def test_dataset_import_is_idempotent(self):
        corpus = self.root / "benchmarks/corpus"
        case_path = next(corpus.rglob("*-pos-01.json"))
        case = json.loads(case_path.read_text())
        inbox = self.root / "state" / "inbox"
        (inbox / "truth").mkdir(parents=True)
        (inbox / "a.json").write_text(json.dumps(case["recorded_scan_result"]))
        (inbox / "truth" / f"{case['ground_truth']['target_id']}.json").write_text(json.dumps(case["ground_truth"]))
        self.assertEqual(dataset.import_inbox(self.root, inbox)["added"], 1)
        self.assertEqual(dataset.import_inbox(self.root, inbox)["added"], 0)

    def test_continuous_cycle_is_recorded(self):
        cfg = json.loads((self.root / "config/continuous.json").read_text())
        (self.root / "config/continuous.json").write_text(json.dumps({**cfg, "evolve_enabled": False}))
        report = engine.cycle(self.root, self.root / "state/none.db", self.db, set(), runner=local_runner)
        self.assertEqual(report["status"], "completed", report.get("error"))
        self.assertEqual(engine.scorecard(self.root, self.db)["releases"], 0)


if __name__ == "__main__":
    unittest.main()

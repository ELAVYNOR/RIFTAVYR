"""RIFTAVYR Evolution step 8: Python CLIs, dataset ingestion and evaluation statistics.

New tests written against the current implementation (no legacy source).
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

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402

import step2_cli  # noqa: E402
import step3_cli  # noqa: E402
import step4_cli  # noqa: E402
from continuous import dataset, evaluate  # noqa: E402

EVO = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"


@pytest.fixture
def evo_root(tmp_path):
    root = tmp_path / "evo"
    shutil.copytree(EVO, root, ignore=shutil.ignore_patterns("state", "workspaces", "releases", "__pycache__", "bin", "internal", "logs"))
    return root


def run_cli(module, monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["cli", *argv])
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = module.main()
    return rc, json.loads(out.getvalue())


# --- step 2 CLI --------------------------------------------------------------------------------
class TestStep2Cli:
    def test_index_writes_code_index_and_reports_counts(self, evo_root, monkeypatch):
        rc, out = run_cli(step2_cli, monkeypatch, "index", "--root", str(evo_root))
        assert rc == 0 and out["files"] > 0 and out["edges"] > 0
        assert (evo_root / "state" / "code_index.json").is_file()
        assert len(out["root_hash"]) == 64

    def test_memory_search_on_empty_store_returns_no_results(self, evo_root, monkeypatch):
        rc, out = run_cli(step2_cli, monkeypatch, "memory-search", "--root", str(evo_root), "--query", "sql")
        assert rc == 0 and out == {"results": []}

    def test_memory_maintain_reports_empty_stats(self, evo_root, monkeypatch):
        _, out = run_cli(step2_cli, monkeypatch, "memory-maintain", "--root", str(evo_root))
        assert out["stale"] == 0 and out["stats"]["total"] == 0

    def test_assess_lists_opportunities_with_evidence(self, evo_root, monkeypatch):
        _, out = run_cli(step2_cli, monkeypatch, "assess", "--root", str(evo_root))
        opportunities = out["assessment"]["opportunities"]
        assert opportunities and all(op["evidence"] for op in opportunities)

    def test_plan_embeds_assessment_and_analyses(self, evo_root, monkeypatch):
        _, out = run_cli(step2_cli, monkeypatch, "plan", "--root", str(evo_root))
        assert "assessment" in out and out["analyses"] == []

    def test_unknown_command_is_rejected_by_argparse(self, evo_root, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["cli", "explode", "--root", str(evo_root)])
        with pytest.raises(SystemExit) as exc:
            step2_cli.main()
        assert exc.value.code == 2

    def test_root_argument_is_required(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["cli", "index"])
        with pytest.raises(SystemExit):
            step2_cli.main()


# --- step 3 CLI ----------------------------------------------------------------------------------
class TestStep3Cli:
    def test_evolve_history_is_empty_on_fresh_root(self, evo_root, monkeypatch):
        _, out = run_cli(step3_cli, monkeypatch, "evolve-history", "--root", str(evo_root))
        assert out == {"candidates": []}

    def test_source_map_lists_entry_points(self, evo_root, monkeypatch):
        _, out = run_cli(step3_cli, monkeypatch, "source-map", "--root", str(evo_root))
        assert "cmd/qaee-guard/main.go" in out["entry_points"]
        assert "python/config_contract.py" in out["entry_points"]

    def test_unknown_candidate_history_query_is_empty(self, evo_root, monkeypatch):
        _, out = run_cli(step3_cli, monkeypatch, "evolve-history", "--root", str(evo_root), "--query", "nope")
        assert out == {"candidate": {}}


# --- step 4 CLI ----------------------------------------------------------------------------------
class TestStep4Cli:
    def test_releases_empty(self, evo_root, monkeypatch):
        _, out = run_cli(step4_cli, monkeypatch, "releases", "--root", str(evo_root))
        assert out == {"releases": []}

    def test_scorecard_on_fresh_root(self, evo_root, monkeypatch):
        _, out = run_cli(step4_cli, monkeypatch, "scorecard", "--root", str(evo_root))
        assert out["candidates"] == 0
        assert out["latest_metrics"] is None
        assert out["dataset"]["counts"] == {"holdout": 0, "train": 0, "validation": 0}

    def test_dataset_import_without_inbox_adds_nothing(self, evo_root, monkeypatch):
        _, out = run_cli(step4_cli, monkeypatch, "dataset-import", "--root", str(evo_root))
        assert out["added"] == 0 and out["rejected"] == []

    def test_evaluate_requires_candidate(self, evo_root, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["cli", "evaluate", "--root", str(evo_root)])
        with pytest.raises(SystemExit) as exc:
            step4_cli.main()
        assert exc.value.code == 2


# --- dataset ingestion & evaluation maths ----------------------------------------------------------
class TestDatasetAndEvaluate:
    def test_split_is_deterministic_and_valid(self):
        assert dataset.split_for("target-a") == dataset.split_for("target-a")
        assert {dataset.split_for(f"t{i}") for i in range(60)} <= {"train", "validation", "holdout"}

    def test_split_distribution_is_roughly_60_20_20(self):
        counts = {"train": 0, "validation": 0, "holdout": 0}
        for i in range(500):
            counts[dataset.split_for(f"target-{i}")] += 1
        assert counts["train"] > counts["validation"] and counts["train"] > counts["holdout"]

    def test_import_inbox_rejects_malformed_json(self, tmp_path):
        inbox = tmp_path / "in"
        inbox.mkdir()
        (inbox / "bad.json").write_text("{not json", encoding="utf-8")
        out = dataset.import_inbox(tmp_path, inbox)
        assert out["added"] == 0 and out["rejected"][0].startswith("bad.json: invalid JSON")

    def test_import_inbox_ignores_missing_directory(self, tmp_path):
        out = dataset.import_inbox(tmp_path, tmp_path / "absent")
        assert out["added"] == 0 and out["rejected"] == []

    def test_import_inbox_rejects_symlinks(self, tmp_path):
        inbox = tmp_path / "in"
        inbox.mkdir()
        real = tmp_path / "real.json"
        real.write_text("{}", encoding="utf-8")
        (inbox / "link.json").symlink_to(real)
        out = dataset.import_inbox(tmp_path, inbox)
        assert out["rejected"] and "unsafe file" in out["rejected"][0]

    def test_rate_handles_zero_denominator(self):
        assert evaluate.rate(1, 4) == 0.25
        assert evaluate.rate(0, 0) is None

    def test_mcnemar_identical_outcomes_is_not_significant(self):
        assert evaluate.mcnemar_p([True, False, True], [True, False, True]) == 1.0

    def test_manifest_hash_is_stable_and_content_sensitive(self):
        a = {"files": [{"path": "a.py", "sha256": "1"}]}
        b = {"files": [{"path": "a.py", "sha256": "2"}]}
        assert evaluate.manifest_hash(a) == evaluate.manifest_hash(dict(a))
        assert evaluate.manifest_hash(a) != evaluate.manifest_hash(b)

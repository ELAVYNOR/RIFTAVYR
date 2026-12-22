"""Security Analyzer step 33: stage summary generation and AI review-authority limits.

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

import json  # noqa: E402

from security_analyzer.core.stage_summary import write_stage_summaries  # noqa: E402
from security_analyzer.models.finding import FindingRecord, Severity, Verdict  # noqa: E402
from security_analyzer.verification.review_authority import (  # noqa: E402
    ProposedChange,
    ReviewAuthorityError,
    apply_ai_verdict_change,
    undo_last_change,
)


# --- stage summaries -------------------------------------------------------------------------------------------
def make_stage(root, name, output, artifacts=None):
    d = root / "stages" / name
    d.mkdir(parents=True)
    (d / "final_output.json").write_text(json.dumps(output))
    for rel, body in (artifacts or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(body))
    return d


class TestStageSummaries:
    def test_no_stages_dir_writes_nothing(self, tmp_path):
        assert write_stage_summaries(tmp_path) == []

    def test_successful_stage_summary_files(self, tmp_path):
        d = make_stage(tmp_path, "s1", {
            "stage_id": "recon", "stage_name": "Recon", "status": "SUCCESS",
            "normalized_output": {"summary": "ok", "metrics": {"hosts": 3, "canonical_commit": "x"}},
        })
        assert write_stage_summaries(tmp_path) == [str(d.resolve())]
        md = (d / "summary.md").read_text()
        data = json.loads((d / "summary.json").read_text())
        assert "# Recon (recon)" in md and "- hosts: 3" in md
        assert "canonical_commit" not in md and "Why not fully successful" not in md
        assert data["metrics"] == {"hosts": 3} and data["stage"] == "recon"

    def test_partial_stage_explains_why(self, tmp_path):
        d = make_stage(tmp_path, "s1", {
            "stage_id": "scan", "status": "PARTIAL",
            "normalized_output": {"summary": "half", "error": "timeout"},
            "tools": {"nmap": {"reason": "binary missing"}, "x": "bad"},
        })
        write_stage_summaries(tmp_path)
        assert json.loads((d / "summary.json").read_text())["why_not_success"] == ["half", "timeout", "binary missing"]

    def test_artifact_quality_findings_and_notes_are_summarized(self, tmp_path):
        d = make_stage(tmp_path, "s1", {
            "stage_id": "scan", "status": "SUCCESS",
            "normalized_output": {"artifacts": ["out/a.json", 5]},
        }, {"out/a.json": {"quality": {"grade": "A", "score": 97}, "findings": [1, 2],
                           "notes": [f"n{i}" for i in range(12)]}})
        write_stage_summaries(tmp_path)
        art = json.loads((d / "summary.json").read_text())["artifacts"]["out/a.json"]
        assert art["grade"] == "A" and art["findings"] == 2 and len(art["notes"]) == 10

    def test_artifact_paths_cannot_escape_scan_dir(self, tmp_path):
        scan = tmp_path / "scan"
        outside = tmp_path / "outside.json"
        outside.write_text(json.dumps({"findings": [1, 2, 3]}))
        d = make_stage(scan, "s1", {"stage_id": "x", "status": "SUCCESS",
                                    "normalized_output": {"artifacts": ["../outside.json"]}})
        write_stage_summaries(scan)
        assert json.loads((d / "summary.json").read_text())["artifacts"] == {}

    def test_corrupt_final_output_is_tolerated(self, tmp_path):
        d = tmp_path / "stages" / "bad"
        d.mkdir(parents=True)
        (d / "final_output.json").write_text("{not json")
        write_stage_summaries(tmp_path)
        assert "UNKNOWN" in (d / "summary.md").read_text()

    def test_symlinked_stage_directory_is_skipped(self, tmp_path):
        real = tmp_path / "elsewhere"
        real.mkdir()
        (real / "final_output.json").write_text("{}")
        (tmp_path / "stages").mkdir()
        (tmp_path / "stages" / "link").symlink_to(real, target_is_directory=True)
        assert write_stage_summaries(tmp_path) == []
        assert not (real / "summary.md").exists()

    def test_symlinked_stages_root_is_refused(self, tmp_path):
        real = tmp_path / "real_stages"
        (real / "s").mkdir(parents=True)
        (real / "s" / "final_output.json").write_text("{}")
        (tmp_path / "stages").symlink_to(real, target_is_directory=True)
        assert write_stage_summaries(tmp_path) == []


# --- AI review authority --------------------------------------------------------------------------------------
def finding(**kw):
    return FindingRecord(title="t", category="xss", severity=Severity.HIGH, verdict=Verdict.LIKELY,
                         confidence=0.8, asset_id="a", endpoint_id="e", evidence_ids=["ev1", "ev2"], **kw)


def change(kind, evidence=("ev1",), **kw):
    return ProposedChange(kind=kind, reason="because", cited_evidence_ids=tuple(evidence), **kw)


class TestReviewAuthority:
    def test_ai_can_never_confirm(self):
        with pytest.raises(ReviewAuthorityError, match="never set a finding to confirmed"):
            apply_ai_verdict_change(finding(), change("set_confirmed"), deterministic_check_agrees=True)

    def test_unknown_kind_and_missing_or_foreign_evidence_are_rejected(self):
        with pytest.raises(ReviewAuthorityError, match="unrecognized"):
            apply_ai_verdict_change(finding(), change("delete"), deterministic_check_agrees=True)
        with pytest.raises(ReviewAuthorityError, match="requires cited evidence"):
            apply_ai_verdict_change(finding(), change("raise_priority", evidence=()), deterministic_check_agrees=True)
        with pytest.raises(ReviewAuthorityError, match="not attached"):
            apply_ai_verdict_change(finding(), change("raise_priority", evidence=("zzz",)), deterministic_check_agrees=True)

    def test_raise_priority_logs_and_records_retest(self):
        f = apply_ai_verdict_change(finding(), change("raise_priority", requested_retest="replay"),
                                    deterministic_check_agrees=False)
        assert f.metadata["priority_raised"] is True and f.metadata["requested_retest"] == "replay"
        assert f.verdict is Verdict.LIKELY and f.metadata["review_log"][0]["applied"] is True

    def test_lower_confidence_floors_at_zero(self):
        f = finding()
        apply_ai_verdict_change(f, change("lower_confidence"), deterministic_check_agrees=False)
        assert f.confidence == pytest.approx(0.65)
        f.confidence = 0.05
        apply_ai_verdict_change(f, change("lower_confidence"), deterministic_check_agrees=False)
        assert f.confidence == 0.0

    def test_false_positive_requires_deterministic_agreement(self):
        f = apply_ai_verdict_change(finding(), change("mark_likely_false_positive"), deterministic_check_agrees=False)
        assert f.verdict is Verdict.LIKELY
        assert f.metadata["review_log"][-1]["applied"] is False
        f = apply_ai_verdict_change(f, change("mark_likely_false_positive"), deterministic_check_agrees=True)
        assert f.verdict is Verdict.FALSE_POSITIVE

    def test_undo_restores_each_change_kind(self):
        f = finding()
        apply_ai_verdict_change(f, change("lower_confidence"), deterministic_check_agrees=False)
        apply_ai_verdict_change(f, change("mark_likely_false_positive"), deterministic_check_agrees=True)
        apply_ai_verdict_change(f, change("raise_priority", requested_retest="r"), deterministic_check_agrees=False)
        undo_last_change(f)
        assert "priority_raised" not in f.metadata and "requested_retest" not in f.metadata
        undo_last_change(f)
        assert f.verdict is Verdict.LIKELY
        undo_last_change(f)
        assert f.confidence == 0.8 and f.metadata["review_log"] == []

    def test_undo_without_log_is_a_noop(self):
        f = finding()
        assert undo_last_change(f) is f and f.confidence == 0.8

    def test_undo_of_rejected_change_changes_nothing(self):
        f = apply_ai_verdict_change(finding(), change("mark_likely_false_positive"), deterministic_check_agrees=False)
        undo_last_change(f)
        assert f.verdict is Verdict.LIKELY and f.metadata["review_log"] == []

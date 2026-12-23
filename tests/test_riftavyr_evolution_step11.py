"""RIFTAVYR Evolution step 11: confidence calibration, failure taxonomy, hypotheses and self-assessment.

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

import ai.providers as ev_providers  # noqa: E402
from context import code_index as ci  # noqa: E402
from reasoning import confidence_calibrator as cal  # noqa: E402
from reasoning import failure_taxonomy as taxonomy  # noqa: E402
from reasoning import hypothesis_builder as hb  # noqa: E402
from reasoning import self_assessment as sa  # noqa: E402

EVO = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"

OUTCOMES = [{"kind": "tp", "confidence": 0.9}] * 8 + [{"kind": "fp", "confidence": 0.9}] * 2


# --- confidence calibration ---------------------------------------------------------------------------
class TestCalibration:
    def test_reliability_counts_only_tp_and_fp(self):
        mixed = OUTCOMES + [{"kind": "fn", "confidence": 0.5}, {"kind": "tp", "confidence": None}]
        assert cal.reliability(mixed)["samples"] == 10

    def test_sparse_bins_are_not_corrected(self):
        cmap = cal.build_correction_map(OUTCOMES, min_bin_samples=5)
        bins = cmap["groups"]["all"]["bins"]
        assert bins["9"] == pytest.approx(0.8)
        assert all(bins[str(i)] is None for i in range(9))
        assert cmap["groups"]["all"]["ece_before"] == pytest.approx(0.1)

    def test_apply_correction_maps_dense_bin_to_observed_accuracy(self):
        cmap = cal.build_correction_map(OUTCOMES, min_bin_samples=5)
        assert cal.apply_correction(0.9, cmap) == pytest.approx(0.8)

    def test_apply_correction_leaves_unsupported_bins_alone(self):
        cmap = cal.build_correction_map(OUTCOMES, min_bin_samples=5)
        assert cal.apply_correction(0.55, cmap) == pytest.approx(0.55)

    def test_calibration_removes_expected_calibration_error(self):
        cmap = cal.build_correction_map(OUTCOMES, min_bin_samples=5)
        assert cal.ece_after(OUTCOMES, cmap) == pytest.approx(0.0)

    def test_higher_min_bin_samples_disables_correction(self):
        cmap = cal.build_correction_map(OUTCOMES, min_bin_samples=50)
        assert cal.apply_correction(0.9, cmap) == pytest.approx(0.9)


# --- failure taxonomy and hypotheses --------------------------------------------------------------------
class TestTaxonomyAndHypotheses:
    def test_known_and_unknown_causes(self):
        assert taxonomy.is_known(taxonomy.UNKNOWN) is True
        assert taxonomy.is_known("definitely_not_a_cause") is False
        assert all(taxonomy.is_known(c) for c in list(taxonomy.CAUSES)[:3])

    def test_hypothesis_id_is_deterministic_and_input_sensitive(self):
        a = hb.hypothesis_id("no_probe_sent", "sqli", "stage-1", "rule")
        assert a == hb.hypothesis_id("no_probe_sent", "sqli", "stage-1", "rule")
        assert a != hb.hypothesis_id("no_probe_sent", "xss", "stage-1", "rule")

    def test_build_hypotheses_on_no_diagnoses_is_empty(self):
        assert hb.build_hypotheses([]) == []


# --- self assessment over the real source tree -------------------------------------------------------------
class TestSelfAssessment:
    @pytest.fixture(scope="class")
    def capabilities(self):
        return sa.assess_capabilities(EVO, ci.build_index(EVO))

    def test_each_capability_reports_modules_and_status(self, capabilities):
        assert capabilities
        for cap in capabilities:
            assert {"capability", "status", "modules"} <= set(cap)
            assert all({"module", "present", "parses"} <= set(m) for m in cap["modules"])

    def test_present_modules_parse(self, capabilities):
        for cap in capabilities:
            for m in cap["modules"]:
                if m["present"]:
                    assert m["parses"] is True, m["module"]

    def test_expected_capability_list_is_loadable(self):
        assert isinstance(sa.load_expected(EVO), list)


# --- Evolution provider adapters (offline) ------------------------------------------------------------------
class TestEvolutionProviders:
    def test_unknown_provider_name_is_rejected(self):
        with pytest.raises(Exception):  # noqa: B017
            ev_providers.build_evolution_provider("not-a-provider", {})

    def test_offline_provider_builds(self):
        provider = ev_providers.build_evolution_provider("local", {"kind": "offline", "model": "offline-model"})
        assert isinstance(provider, ev_providers.EvolutionOfflineProvider)

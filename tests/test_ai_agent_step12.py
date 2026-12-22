"""AI agent step 12: specialist profiles and investigation task decomposition.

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

from ai_agent.planning.specialist_profiles import (  # noqa: E402
    SpecialistProfile,
    get_specialist_profile,
    infer_specialist_profile,
    normalize_label,
    profile_skills,
    resolve_specialist_profile,
    specialist_profiles,
)
from ai_agent.planning.task_decomposer import (  # noqa: E402
    SpecialistTask,
    decompose_investigation,
    specialist_task_key,
)

URL = "https://app.example.test/api/items"


def ep(url=URL, **kw):
    return {"url": url, "scope_status": "in_scope", **kw}


def hyp(category="sqli", url=URL, **kw):
    return {"category": category, "endpoint_url": url, **kw}


# --- specialist profiles --------------------------------------------------------------------------------------
class TestSpecialistProfiles:
    def test_profile_ids_are_unique_and_canonical(self):
        ids = [p.profile_id for p in specialist_profiles()]
        assert len(ids) == len(set(ids)) and "sql_injection" in ids

    @pytest.mark.parametrize("kwargs", [
        dict(profile_id="Bad-Id"),
        dict(name=" "),
        dict(description=""),
        dict(max_turns=0),
        dict(max_turns=81),
        dict(max_children=5),
    ])
    def test_profile_validation(self, kwargs):
        base = dict(profile_id="ok_id", name="n", description="d", categories=("c",), skills=("s",))
        with pytest.raises(ValueError):
            SpecialistProfile(**{**base, **kwargs})

    def test_normalize_label(self):
        assert normalize_label("  Cross-Site Scripting! ") == "cross_site_scripting"
        assert normalize_label(None) == ""

    def test_category_resolution_and_explicit_profile_wins(self):
        assert resolve_specialist_profile("SQLi").profile_id == "sql_injection"
        assert resolve_specialist_profile("sqli", profile_id="xss").profile_id == "xss"
        assert resolve_specialist_profile("sqli", profile_id="nope") is None

    def test_signal_hint_resolution_is_deterministic(self):
        a = resolve_specialist_profile("unknown", technology="postgresql", signal="database query")
        b = resolve_specialist_profile("unknown", technology="postgresql", signal="database query")
        assert a is b and a.profile_id == "sql_injection"
        assert resolve_specialist_profile("unknown") is None

    def test_get_profile_unknown_is_none(self):
        assert get_specialist_profile("zzz_missing") is None

    def test_profile_skills_filters_and_bounds(self):
        p = get_specialist_profile("sql_injection")
        assert profile_skills(p) == list(p.skills)[:5]
        assert profile_skills(p, available=[]) == []
        for bad in (0, 6, True):
            with pytest.raises(ValueError):
                profile_skills(p, max_skills=bad)

    def test_infer_profile_prefers_skills_then_signals(self):
        assert infer_specialist_profile(skills=["vulnerabilities/xss"]).profile_id == "xss"
        assert infer_specialist_profile(task="webhook callback url fetch").profile_id == "ssrf"
        assert infer_specialist_profile(task="nothing relevant here") is None


# --- task decomposition ---------------------------------------------------------------------------------------
class TestDecomposeInvestigation:
    @pytest.mark.parametrize("n", [0, 17, True])
    def test_max_tasks_bounds(self, n):
        with pytest.raises(ValueError):
            decompose_investigation(hypotheses=[], max_tasks=n)

    def test_no_endpoints_means_no_tasks(self):
        assert decompose_investigation(hypotheses=[hyp()], endpoints=[]) == []

    def test_out_of_scope_and_excluded_endpoints_are_ignored(self):
        rows = [ep(scope_status="out_of_scope"), ep(excluded=True)]
        assert decompose_investigation(hypotheses=[hyp()], endpoints=rows) == []

    def test_hypothesis_for_unlisted_endpoint_is_dropped(self):
        assert decompose_investigation(hypotheses=[hyp(url="https://other.test/x")], endpoints=[ep()]) == []

    def test_non_http_scheme_is_dropped(self):
        assert decompose_investigation(hypotheses=[hyp(url="file:///etc/passwd")], endpoints=[ep()]) == []

    def test_task_is_built_with_bounded_read_only_objective(self):
        (t,) = decompose_investigation(hypotheses=[hyp(severity="high", hypothesis_id="h1")], endpoints=[ep()])
        assert isinstance(t, SpecialistTask)
        assert t.profile_id == "sql_injection" and t.priority == 80 and t.method == "GET"
        assert t.task_id.startswith("sp_") and "h1" in t.objective
        assert "locked scope" in t.objective and "read-only" in t.objective
        assert t.to_dict()["skills"] == list(t.skills)

    def test_ordering_by_severity_and_max_tasks(self):
        eps = [ep(URL + "/a"), ep(URL + "/b"), ep(URL + "/c")]
        hyps = [hyp(url=URL + "/a", severity="low"), hyp(url=URL + "/b", severity="critical"),
                hyp(url=URL + "/c", severity="medium")]
        tasks = decompose_investigation(hypotheses=hyps, endpoints=eps, max_tasks=2)
        assert [t.priority for t in tasks] == [100, 60]

    def test_existing_keys_are_skipped_and_key_matches_helper(self):
        key = specialist_task_key("sql_injection", URL)
        assert decompose_investigation(hypotheses=[hyp()], endpoints=[ep()], existing_keys={key}) == []

    def test_duplicate_hypotheses_merge_into_one_task(self):
        tasks = decompose_investigation(
            hypotheses=[hyp(hypothesis_id="h1"), hyp(hypothesis_id="h2")], endpoints=[ep()])
        assert len(tasks) == 1 and "h1" in tasks[0].objective and "h2" in tasks[0].objective

    def test_previous_findings_feed_planning(self):
        tasks = decompose_investigation(
            hypotheses=[], endpoints=[ep()],
            previous_findings=[{"finding_id": "f1", "vulnerability_class": "xss", "url": URL, "severity": "medium"}])
        assert [t.profile_id for t in tasks] == ["xss"]

    def test_idor_depends_on_authentication_for_same_endpoint(self):
        ids = {p.profile_id for p in specialist_profiles()}
        if not {"authentication", "authorization_idor"} <= ids:
            pytest.skip("profiles not registered")
        tasks = decompose_investigation(
            hypotheses=[hyp("authentication"), hyp("authorization_idor")], endpoints=[ep()])
        by = {t.profile_id: t for t in tasks}
        assert by["authorization_idor"].depends_on == (by["authentication"].task_id,)

    def test_control_characters_are_sanitized_in_objective(self):
        (t,) = decompose_investigation(
            hypotheses=[hyp(reason="line1\nline2\x00end")], endpoints=[ep()])
        assert "\n" not in t.objective and "\x00" not in t.objective

    def test_non_dict_rows_are_tolerated(self):
        assert decompose_investigation(hypotheses=["x", 1, None], endpoints=["y", ep()]) == []

from __future__ import annotations

from security_analyzer.runtime.nuclei_policy import (
    nuclei_excluded_tags,
    nuclei_tags_for_mode,
)


def test_threat_model_sql_injection_rule_accepts_non_get_methods():
    from security_analyzer.intelligence.threat_model_stage import _RULES

    rule = next(row for row in _RULES if row[0] == "sql_injection")
    applies = rule[1]
    for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        assert applies("https://example.test/api/resource", method, ["id"])


def test_nuclei_tags_are_not_restricted_by_assessment_mode():
    requested = ["cve", "exposure", "misconfig", "sqli", "rce", "takeover"]
    assert nuclei_tags_for_mode({"tags": requested}, "active") == tuple(sorted(requested))
    assert nuclei_tags_for_mode({"tags": requested}, "inactive") == tuple(sorted(requested))


def test_nuclei_sql_and_rce_templates_are_not_mandatorily_excluded():
    excluded = set(nuclei_excluded_tags({}))
    assert "sqli" not in excluded
    assert "rce" not in excluded


def test_nuclei_empty_tag_selection_means_no_tag_filter():
    assert nuclei_tags_for_mode({"tags": ""}, "inactive") == ()

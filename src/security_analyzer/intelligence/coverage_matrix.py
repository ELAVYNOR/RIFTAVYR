"""Coverage matrix (Step 2.1): every in-scope route+parameter must be tested
for each relevant vulnerability class, or carry a recorded reason why not.
Reads the same unified_endpoints inventory and the merged hypothesis list.
"""
from __future__ import annotations

from dataclasses import dataclass

_RELEVANT_CLASSES_BY_SIGNAL = {
    "has_id_segment": ("idor", "function_level_authz"),
    "is_write_method": ("mass_assignment", "business_logic"),
    "has_url_param": ("ssrf", "open_redirect"),
}


@dataclass(frozen=True, slots=True)
class CoverageRow:
    endpoint: str
    method: str
    expected_classes: tuple[str, ...]
    tested_classes: tuple[str, ...]
    untested_classes: tuple[str, ...]
    reason_if_untested: str | None


def build_coverage_matrix(endpoints: list[dict], hypotheses: list[dict]) -> list[CoverageRow]:
    tested_by_endpoint: dict[str, set[str]] = {}
    for h in hypotheses:
        tested_by_endpoint.setdefault(h["endpoint"], set()).add(h["category"])

    rows: list[CoverageRow] = []
    for ep in endpoints:
        url = ep.get("canonical_url") or ep.get("url") or ""
        method = str(ep.get("method", "GET")).upper()
        expected: set[str] = set()
        params = ep.get("query_param_names") or ep.get("parameters") or []
        names = {
            str(p.get("name", "") if isinstance(p, dict) else p).strip().lower()
            for p in params if isinstance(p, (str, dict))
        }
        if names & {"url", "uri", "dest", "destination", "callback", "webhook", "redirect", "next", "return", "returnurl"}:
            expected.update(("ssrf", "open_redirect"))
        if any(name.endswith("id") for name in names) or any(
            segment.isdigit() for segment in url.split("?", 1)[0].rstrip("/").split("/")
        ):
            expected.update(("idor", "function_level_authz"))
        if method in {"POST", "PUT", "PATCH"}:
            expected.update(("mass_assignment", "business_logic"))
        tested = tested_by_endpoint.get(url, set())
        untested = expected - tested
        rows.append(CoverageRow(
            endpoint=url, method=method,
            expected_classes=tuple(sorted(expected)),
            tested_classes=tuple(sorted(tested)),
            untested_classes=tuple(sorted(untested)),
            reason_if_untested=None,
        ))
    return rows


def coverage_gaps(rows: list[CoverageRow]) -> list[CoverageRow]:
    """Step 2.1 'done when' check: must be empty with no recorded reason."""
    return [r for r in rows if r.untested_classes and not r.reason_if_untested]

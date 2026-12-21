"""Rank threat-model hypotheses by severity and untested endpoint value."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

_SEVERITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _endpoints(hypothesis: dict[str, Any]) -> list[str]:
    for key in ("endpoints", "endpoint_urls"):
        value = hypothesis.get(key)
        if isinstance(value, list):
            return [str(item) for item in value]
    single = hypothesis.get("endpoint_url") or hypothesis.get("endpoint")
    return [str(single)] if single else []


def _dedupe_key(hypothesis: dict[str, Any]) -> tuple[str, str, str]:
    category = str(
        hypothesis.get("category")
        or hypothesis.get("vulnerability_class")
        or hypothesis.get("type")
        or ""
    ).strip().lower()
    method = str(hypothesis.get("method") or "GET").strip().upper()
    endpoints = tuple(sorted(_endpoints(hypothesis)))
    if category and endpoints:
        return (category, method, endpoints[0])

    # Missing metadata must not collapse unrelated hypotheses into one row.
    # Prefer a stable source identifier; fall back to a bounded semantic label.
    identity = (
        hypothesis.get("hypothesis_id")
        or hypothesis.get("id")
        or hypothesis.get("title")
        or hypothesis.get("name")
        or hypothesis.get("reason")
        or hypothesis.get("description")
    )
    fallback = str(identity or "unclassified").strip().lower()[:256]
    if not category:
        category = f"unclassified:{fallback}"
    if not endpoints:
        endpoint_key = f"unlocated:{fallback}"
    else:
        endpoint_key = endpoints[0]
    return (category, method, endpoint_key)


def score_hypothesis(hypothesis: dict[str, Any], covered: set[str]) -> float:
    severity = _SEVERITY.get(str(hypothesis.get("severity") or hypothesis.get("severity_potential") or "").lower(), 2)
    endpoints = _endpoints(hypothesis)
    uncovered = sum(endpoint not in covered for endpoint in endpoints)
    confidence = hypothesis.get("confidence")
    confidence_factor = (
        float(confidence) if isinstance(confidence, (int, float)) and not isinstance(confidence, bool)
        and 0.0 <= float(confidence) <= 1.0 else 1.0
    )
    base = severity * 2.0 + min(len(endpoints), 10) * 0.5 + min(uncovered, 10) * 1.5
    return round(base * confidence_factor, 4)


def rank_hypotheses(rows: Iterable[Any], covered: set[str] | None = None, limit: int = 25) -> list[dict[str, Any]]:
    """Dedupe near-identical hypotheses, score the rest, and attach the score.

    Dedup key is (category, method, first endpoint) so the same finding proposed
    twice with slightly different wording doesn't eat two slots in the ranked
    list — the higher-scoring copy wins. Each returned row carries its own
    "rank_score", so downstream consumers (the investigation brief, a human
    reviewer, the adaptive planner) can see why it was prioritized instead of
    only the final order.
    """
    covered = covered or set()
    best_by_key: dict[tuple[str, str, str], tuple[float, dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        key = _dedupe_key(row)
        score = score_hypothesis(row, covered)
        existing = best_by_key.get(key)
        if existing is None or score > existing[0]:
            best_by_key[key] = (score, row)
    scored_rows: list[dict[str, Any]] = []
    for score, row in best_by_key.values():
        enriched = dict(row)
        enriched["rank_score"] = score
        scored_rows.append(enriched)
    # Stable, deterministic order: score first, then hypothesis_id as a tie-break
    # so re-running the ranker on the same input never reshuffles equal scores.
    scored_rows.sort(
        key=lambda row: (-row["rank_score"], str(row.get("hypothesis_id") or "")),
    )
    return scored_rows[:max(0, limit)]


def group_by_class(rows: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        category = row.get("category") or row.get("vulnerability_class") or row.get("type") or "general"
        groups[str(category).lower()].append(row)
    return dict(groups)

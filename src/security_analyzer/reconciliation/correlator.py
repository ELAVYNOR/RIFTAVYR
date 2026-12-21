from __future__ import annotations

import hashlib
from typing import Any


def correlation_key(o: dict[str, Any]) -> str:
    """Conservative key: category + endpoint + method + parameter + identity + source location.

    Titles are never used. Observations lacking any locator get a unique key (never merged)."""
    locator = (o.get("endpoint"), o.get("source_file"), o.get("asset"))
    if not any(locator):
        material = "unique|" + o["observation_id"]
    else:
        material = "|".join(str(x) for x in (
            o.get("category"), o.get("endpoint"), o.get("method"), o.get("parameter"),
            o.get("identity_id"), o.get("source_file"), o.get("source_line") or "",
            o.get("asset") if not o.get("endpoint") else "",
        ))
    return "rec_" + hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:20]


def correlate(observations: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for o in observations:
        groups.setdefault(correlation_key(o), []).append(o)
    return groups

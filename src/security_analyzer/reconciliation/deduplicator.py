from __future__ import annotations

from typing import Any


def drop_exact_duplicates(observations: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Identical raw observation from the same artifact (same observation_id) collapses to one."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    dropped: list[str] = []
    for o in observations:
        if o["observation_id"] in seen:
            dropped.append(o["observation_id"])
            continue
        seen.add(o["observation_id"])
        unique.append(o)
    return unique, dropped


def duplicate_groups(groups: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    out = []
    for key, rows in sorted(groups.items()):
        if len(rows) > 1:
            out.append({
                "reconciliation_id": key,
                "observation_ids": [r["observation_id"] for r in rows],
                "tools": sorted({r["tool"] for r in rows}),
                "original_finding_ids": sorted({r["original_finding_id"] for r in rows if r["original_finding_id"]}),
            })
    return out

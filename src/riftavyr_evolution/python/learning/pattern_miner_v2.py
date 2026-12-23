"""Mine recurring error patterns from train outcomes and accept only those confirmed on holdout."""

from __future__ import annotations

from typing import Any

from evaluation.metrics_v2 import wilson_interval

MIN_SUPPORT = 5
HOLDOUT_MIN_SUPPORT = 3
MIN_RATE = 0.5


def _count(outcomes: list[dict[str, Any]]) -> dict[tuple[str, str, str], dict[str, int]]:
    """Key (stage, class, reason) -> {errors, total} over fn/tp (misses) and fp/tn (false positives)."""
    table: dict[tuple[str, str, str], dict[str, int]] = {}
    for o in outcomes:
        if o["kind"] not in ("tp", "fn", "fp", "tn"):
            continue
        family = "miss" if o["kind"] in ("tp", "fn") else "fp"
        key = (o["stage_id"], o["vuln_class"], family)
        row = table.setdefault(key, {"errors": 0, "total": 0})
        row["total"] += 1
        if o["kind"] in ("fn", "fp"):
            row["errors"] += 1
    return table


def _reason_table(outcomes: list[dict[str, Any]]) -> dict[tuple[str, str, str], int]:
    table: dict[tuple[str, str, str], int] = {}
    for o in outcomes:
        if o["kind"] in ("fn", "fp"):
            key = (o["stage_id"], o["vuln_class"], o["reason"])
            table[key] = table.get(key, 0) + 1
    return table


def mine(train: list[dict[str, Any]], holdout: list[dict[str, Any]], min_support: int = MIN_SUPPORT, min_rate: float = MIN_RATE, holdout_min_support: int = HOLDOUT_MIN_SUPPORT) -> dict[str, Any]:
    tr, ho = _count(train), _count(holdout)
    tr_reasons, ho_reasons = _reason_table(train), _reason_table(holdout)
    accepted, rejected = [], []
    for key in sorted(tr):
        stage, cls, family = key
        t = tr[key]
        if t["errors"] < min_support or t["errors"] / t["total"] < min_rate:
            continue
        h = ho.get(key, {"errors": 0, "total": 0})
        pattern = {
            "pattern_id": f"{family}:{stage}:{cls}",
            "statement": f"stage {stage} {'misses' if family == 'miss' else 'over-reports'} class {cls}",
            "train": {**t, "rate": round(t["errors"] / t["total"], 6)},
            "holdout": {"errors": h["errors"], "total": h["total"], "rate": None if h["total"] == 0 else round(h["errors"] / h["total"], 6)},
            "top_reasons": sorted(
                ({"reason": k[2], "train": n, "holdout": ho_reasons.get(k, 0)} for k, n in tr_reasons.items() if k[:2] == (stage, cls)),
                key=lambda r: (-r["train"], r["reason"]))[:3],
        }
        if h["total"] < holdout_min_support or h["errors"] == 0:
            pattern["rejection"] = "insufficient or absent holdout evidence"
            rejected.append(pattern)
            continue
        low = wilson_interval(h["errors"], h["total"])
        if low is None or h["errors"] / h["total"] < min_rate:
            pattern["rejection"] = "holdout rate not consistent with train rate"
            rejected.append(pattern)
            continue
        pattern["holdout"]["ci"] = [round(low[0], 6), round(low[1], 6)]
        accepted.append(pattern)
    return {"accepted": accepted, "rejected": rejected, "min_support": min_support, "holdout_min_support": holdout_min_support, "min_rate": min_rate}

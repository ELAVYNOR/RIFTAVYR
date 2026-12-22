"""Compare claimed confidence with observed correctness and build a correction map."""

from __future__ import annotations

from typing import Any, Iterable

BINS = 10


def _bin(conf: float) -> int:
    return min(BINS - 1, max(0, int(conf * BINS)))


def reliability(outcomes: Iterable[dict[str, Any]], min_bin_samples: int = 5) -> dict[str, Any]:
    """Outcomes with a confidence: tp is correct, fp is incorrect. Others are ignored."""
    bins = [{"n": 0, "correct": 0, "conf_sum": 0.0} for _ in range(BINS)]
    total = 0
    for o in outcomes:
        if o["kind"] not in ("tp", "fp") or o.get("confidence") is None:
            continue
        b = bins[_bin(float(o["confidence"]))]
        b["n"] += 1
        b["correct"] += 1 if o["kind"] == "tp" else 0
        b["conf_sum"] += float(o["confidence"])
        total += 1
    rows = []
    ece_num = 0.0
    for i, b in enumerate(bins):
        if b["n"] == 0:
            rows.append({"bin": i, "n": 0, "mean_confidence": None, "accuracy": None, "status": "empty"})
            continue
        mc, acc = b["conf_sum"] / b["n"], b["correct"] / b["n"]
        rows.append({"bin": i, "n": b["n"], "mean_confidence": round(mc, 6), "accuracy": round(acc, 6),
                     "status": "ok" if b["n"] >= min_bin_samples else "inconclusive"})
        ece_num += b["n"] * abs(mc - acc)
    ece = None if total == 0 else round(ece_num / total, 6)
    return {"samples": total, "bins": rows, "ece": ece}


def build_correction_map(outcomes: list[dict[str, Any]], min_bin_samples: int = 5, key: str | None = None) -> dict[str, Any]:
    """Return {group: {bin: corrected_value}}. key is None, 'vuln_class' or 'stage_id'. Weak bins keep identity."""
    groups: dict[str, list[dict[str, Any]]] = {"all": []} if key is None else {}
    for o in outcomes:
        if key is None:
            groups["all"].append(o)
        else:
            groups.setdefault(o[key], []).append(o)
    maps: dict[str, Any] = {}
    for name in sorted(groups):
        rel = reliability(groups[name], min_bin_samples)
        raw = [r["accuracy"] if r["status"] == "ok" else None for r in rel["bins"]]
        # monotone repair (pool adjacent violators over available bins)
        values = [(i, v) for i, v in enumerate(raw) if v is not None]
        fixed: dict[int, float] = {}
        blocks = [[i, v, rel["bins"][i]["n"]] for i, v in values]
        merged: list[list[Any]] = []
        for blk in blocks:
            merged.append([[blk[0]], blk[1] * blk[2], blk[2]])
            while len(merged) > 1 and merged[-2][1] / merged[-2][2] > merged[-1][1] / merged[-1][2]:
                last = merged.pop()
                merged[-1] = [merged[-1][0] + last[0], merged[-1][1] + last[1], merged[-1][2] + last[2]]
        for idxs, s, n in merged:
            for i in idxs:
                fixed[i] = round(s / n, 6)
        maps[name] = {"bins": {str(i): fixed.get(i) for i in range(BINS)}, "samples": rel["samples"], "ece_before": rel["ece"]}
    return {"key": key or "all", "min_bin_samples": min_bin_samples, "groups": maps}


def apply_correction(confidence: float, correction: dict[str, Any], group: str = "all") -> float:
    g = correction["groups"].get(group) or correction["groups"].get("all")
    if g is None:
        return confidence
    v = g["bins"].get(str(_bin(confidence)))
    return confidence if v is None else v


def ece_after(outcomes: list[dict[str, Any]], correction: dict[str, Any]) -> float | None:
    adjusted = []
    key = correction["key"]
    for o in outcomes:
        if o["kind"] not in ("tp", "fp") or o.get("confidence") is None:
            continue
        group = "all" if key == "all" else o[key]
        adjusted.append({**o, "confidence": apply_correction(float(o["confidence"]), correction, group)})
    return reliability(adjusted)["ece"]

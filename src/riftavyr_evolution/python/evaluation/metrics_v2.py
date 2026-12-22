"""Per-class, per-stage and per-severity metrics with Wilson confidence intervals.

Metrics with too few samples are 'inconclusive' and carry None values, never zero.
"""

from __future__ import annotations

import math
import statistics
from typing import Any, Iterable

DEFAULT_MIN_SAMPLES = 3
DEFAULT_Z = 1.96


def wilson_interval(successes: int, total: int, z: float = DEFAULT_Z) -> tuple[float, float] | None:
    if total <= 0 or successes < 0 or successes > total:
        return None
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return max(0.0, centre - margin), min(1.0, centre + margin)


def _ratio(num: int, den: int, min_samples: int, z: float) -> dict[str, Any]:
    if den < min_samples:
        return {"value": None, "ci_low": None, "ci_high": None, "samples": den, "status": "inconclusive"}
    ci = wilson_interval(num, den, z)
    return {
        "value": round(num / den, 6),
        "ci_low": round(ci[0], 6), "ci_high": round(ci[1], 6),
        "samples": den, "status": "ok",
    }


def summarize(outcomes: Iterable[dict[str, Any]], min_samples: int = DEFAULT_MIN_SAMPLES, z: float = DEFAULT_Z) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    durations: list[float] = []
    for o in outcomes:
        kind = o["kind"]
        if kind == "tp":
            tp += 1
            if o.get("duration_ms") is not None:
                durations.append(float(o["duration_ms"]))
        elif kind == "fp":
            fp += 1
        elif kind == "fn":
            fn += 1
        elif kind == "tn":
            tn += 1
    precision = _ratio(tp, tp + fp, min_samples, z)
    recall = _ratio(tp, tp + fn, min_samples, z)
    fpr = _ratio(fp, fp + tn, min_samples, z)
    fnr = _ratio(fn, fn + tp, min_samples, z)
    if precision["status"] == "ok" and recall["status"] == "ok":
        p_v, r_v = precision["value"], recall["value"]
        f1 = {"value": round(0.0 if p_v + r_v == 0 else 2 * p_v * r_v / (p_v + r_v), 6), "status": "ok"}
    else:
        f1 = {"value": None, "status": "inconclusive"}
    if durations:
        ttf = {"mean_ms": round(statistics.fmean(durations), 3), "median_ms": round(statistics.median(durations), 3),
               "samples": len(durations), "status": "ok"}
    else:
        ttf = {"mean_ms": None, "median_ms": None, "samples": 0, "status": "unavailable"}
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": fpr, "false_negative_rate": fnr,
        "time_to_find": ttf,
    }


def aggregate(outcomes: list[dict[str, Any]], min_samples: int = DEFAULT_MIN_SAMPLES, z: float = DEFAULT_Z) -> dict[str, Any]:
    """Overall plus breakdowns by class, stage and severity. Output keys are sorted for determinism."""
    groups: dict[str, dict[str, list[dict[str, Any]]]] = {"by_class": {}, "by_stage": {}, "by_severity": {}}
    for o in outcomes:
        if o["kind"] not in ("tp", "fp", "fn", "tn"):
            continue
        groups["by_class"].setdefault(o["vuln_class"], []).append(o)
        groups["by_stage"].setdefault(o["stage_id"], []).append(o)
        groups["by_severity"].setdefault(o["severity"], []).append(o)
    result: dict[str, Any] = {"overall": summarize(outcomes, min_samples, z)}
    for name, bucket in groups.items():
        result[name] = {key: summarize(bucket[key], min_samples, z) for key in sorted(bucket)}
    return result


def critical_regressions(
    baseline: dict[str, Any], candidate: dict[str, Any], critical_classes: Iterable[str], tolerance: float = 0.0
) -> list[dict[str, Any]]:
    """List critical classes whose recall dropped (or cannot be compared). Empty list means no regression.

    A class with inconclusive recall on either side is reported as 'inconclusive', never as pass.
    """
    findings: list[dict[str, Any]] = []
    for cls in sorted(critical_classes):
        b = baseline.get("by_class", {}).get(cls)
        c = candidate.get("by_class", {}).get(cls)
        if b is None or c is None:
            findings.append({"vuln_class": cls, "status": "inconclusive", "reason": "class missing"})
            continue
        bv, cv = b["recall"]["value"], c["recall"]["value"]
        if bv is None or cv is None:
            findings.append({"vuln_class": cls, "status": "inconclusive", "reason": "too few samples"})
        elif cv < bv - tolerance:
            findings.append({"vuln_class": cls, "status": "regression", "baseline": bv, "candidate": cv})
    return findings

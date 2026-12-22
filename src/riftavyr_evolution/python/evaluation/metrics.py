"""Strict binary classification and operational metrics for benchmark results."""

from __future__ import annotations

from typing import Any


def ratio(numerator: float, denominator: float) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator


def classification_metrics(
    truth: list[bool],
    predictions: list[bool],
    *,
    evidence_scores: list[float],
    runtime_ms: list[float],
    resource_units: list[float],
    completed: list[bool],
) -> dict[str, Any]:
    if not (len(truth) == len(predictions) == len(evidence_scores) == len(runtime_ms)
            == len(resource_units) == len(completed)):
        raise ValueError("metric vectors must have identical lengths")
    if not truth:
        raise ValueError("cannot evaluate an empty benchmark split")
    if any(type(v) is not bool for v in truth + predictions + completed):
        raise ValueError("truth, predictions, and completion flags must be booleans")
    if any(not 0.0 <= x <= 1.0 for x in evidence_scores):
        raise ValueError("evidence scores must be within [0, 1]")
    if any(x < 0 for x in runtime_ms + resource_units):
        raise ValueError("runtime and resource measurements must be non-negative")

    tp = sum(t and p and c for t, p, c in zip(truth, predictions, completed, strict=False))
    fp = sum((not t) and p and c for t, p, c in zip(truth, predictions, completed, strict=False))
    fn = sum(t and (not p or not c) for t, p, c in zip(truth, predictions, completed, strict=False))
    tn = sum((not t) and not p and c for t, p, c in zip(truth, predictions, completed, strict=False))
    attempted = len(truth)
    finished = sum(completed)
    detected = [e for t, p, e, c in zip(truth, predictions, evidence_scores, completed, strict=False) if t and p and c]

    return {
        "sample_count": attempted,
        "completed_count": finished,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "coverage": ratio(finished, attempted),
        "evidence_quality": ratio(sum(detected), len(detected)),
        "reliability": ratio(finished, attempted),
        "runtime_ms": round(sum(runtime_ms), 3),
        "mean_runtime_ms": round(sum(runtime_ms) / attempted, 3),
        "resource_units": round(sum(resource_units), 3),
        "mean_resource_units": round(sum(resource_units) / attempted, 3),
    }

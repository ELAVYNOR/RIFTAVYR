"""Turn diagnosed causes into ranked, deduplicated, falsifiable change hypotheses."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Iterable

from reasoning.failure_taxonomy import CAUSES, UNKNOWN

RISK = {"rule": 0.4, "payload": 0.3, "threshold": 0.5, "stage_order": 0.35, "code_patch": 0.9}
HARM = {
    "rule": "loosening or adding a rule may raise the false-positive rate on trap cases",
    "payload": "extra probes cost time and may trigger filters or add false positives",
    "threshold": "a shifted threshold trades recall against precision",
    "stage_order": "reordering or removing skips may raise runtime or hide stage failures",
}
MUTATION = {
    "no_probe_sent": "add", "wrong_probe": "split", "probe_blocked": "add", "response_not_recognized": "loosen",
    "state_auth_missing": "reorder", "timing_too_short": "loosen", "stage_skipped_or_crashed": "reorder",
    "duplicate_suppression_too_aggressive": "loosen", "blind_no_visible_output": "add", "second_order_trigger_missing": "add",
    "weak_signal_trusted": "tighten", "reflection_mistaken_for_execution": "tighten", "generic_error_page": "tighten",
    "shared_template_noise": "tighten", "confidence_too_high_for_evidence": "tighten",
}


def hypothesis_id(cause: str, vuln_class: str, stage_id: str, artifact: str) -> str:
    raw = json.dumps([cause, vuln_class, stage_id, artifact], sort_keys=True)
    return "hyp_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def build_hypotheses(
    diagnoses: Iterable[dict[str, Any]],
    failed_ids: set[str] | None = None,
    min_outcomes: int = 1,
    min_confidence: float = 0.5,
) -> list[dict[str, Any]]:
    failed = failed_ids or set()
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for d in diagnoses:
        if d["cause"] == UNKNOWN or d["confidence"] < min_confidence:
            continue
        groups.setdefault((d["cause"], d["vuln_class"], d["stage_id"]), []).append(d)
    result: list[dict[str, Any]] = []
    for (cause, cls, stage), items in sorted(groups.items()):
        if len(items) < min_outcomes:
            continue
        info = CAUSES[cause]
        artifact = info["artifact"]
        hid = hypothesis_id(cause, cls, stage, artifact)
        if hid in failed:
            continue
        n = len(items)
        mean_conf = sum(i["confidence"] for i in items) / n
        benefit = round(1 - math.exp(-n / 5.0), 6)
        evidence = round(mean_conf * (1 - 1 / (n + 1)), 6)
        risk = RISK[artifact]
        score = round(benefit * evidence * (1 - risk), 6)
        is_fp = info["kind"] == "false_positive"
        metric = "false_positive_rate" if is_fp else "recall"
        direction = "decrease" if is_fp else "increase"
        result.append({
            "hypothesis_id": hid,
            "cause": cause, "vuln_class": cls, "stage_id": stage,
            "artifact_type": artifact, "mutation": MUTATION[cause],
            "statement": f"{info['description']} Applying a '{MUTATION[cause]}' change to the {artifact} for class {cls} at {stage} should {direction} {metric}.",
            "expected_improvement": {"metric": metric, "direction": direction, "affected_outcomes": n},
            "possible_harm": HARM.get(artifact, "unknown side effects"),
            "falsification_test": f"On holdout, {metric} for class {cls} must move in the stated direction with non-overlapping confidence intervals, while precision stays at or above the gate floor; otherwise reject.",
            "motivating_outcomes": sorted({i["ref_id"] or i["finding_id"] or "" for i in items} - {""}),
            "scores": {"benefit": benefit, "evidence": evidence, "risk": risk, "rank_score": score},
        })
    result.sort(key=lambda h: (-h["scores"]["rank_score"], h["hypothesis_id"]))
    for rank, h in enumerate(result, start=1):
        h["rank"] = rank
    return result

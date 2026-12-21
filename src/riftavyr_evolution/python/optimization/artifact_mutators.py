"""Deterministic, hypothesis-driven mutation of rules, payloads, thresholds and stage order."""

from __future__ import annotations

import copy
import hashlib
import json
import random
from typing import Any

from optimization.strategy_schema_v2 import THRESHOLD_KEYS, validate_artifact, validate_mutation

STEP = 0.1
RULE_KINDS = ("signature", "differential", "context")


def _cid(parts: Any) -> str:
    return "cand2_" + hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]


def mutate_rules(
    rules: list[dict[str, Any]], vuln_class: str, mutation: str, rng: random.Random
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    validate_mutation("rule", mutation)
    out = copy.deepcopy(rules)
    mine = sorted((rule for rule in out if rule["class"] == vuln_class and rule["enabled"]), key=lambda rule: rule["rule_id"])
    if not mine and mutation != "add":
        raise ValueError(f"no enabled rule for class {vuln_class}")
    target = rng.choice(mine) if mine else None
    if mutation == "tighten":
        target["min_confidence"] = round(min(0.95, target["min_confidence"] + STEP), 4)
        target["version"] += 1
    elif mutation == "loosen":
        target["min_confidence"] = round(max(0.2, target["min_confidence"] - STEP), 4)
        target["version"] += 1
    elif mutation == "remove":
        target["enabled"] = False
        target["version"] += 1
    elif mutation in ("add", "split"):
        base = target or {"class": vuln_class, "stage_id": "stage_00", "min_confidence": 0.5}
        used = {rule["kind"] for rule in out if rule["class"] == vuln_class}
        kind = next((item for item in RULE_KINDS if item not in used), f"{base.get('kind', 'signature')}_variant")
        n = sum(1 for rule in out if rule["class"] == vuln_class) + 1
        new = {
            "rule_id": f"RL-{vuln_class.upper()}-{n:02d}", "class": vuln_class,
            "stage_id": base["stage_id"], "kind": kind,
            "description": f"{mutation} variant derived from a hypothesis",
            "min_confidence": base["min_confidence"], "enabled": True, "version": 1,
            "performance": {"status": "unmeasured", "true_positives": None, "false_positives": None},
        }
        if any(rule["rule_id"] == new["rule_id"] for rule in out):
            raise ValueError("generated rule id collides")
        out.append(new)
        target = new
    elif mutation == "merge":
        if len(mine) < 2:
            raise ValueError("merge needs two enabled rules")
        _, drop = mine[0], mine[1]
        drop["enabled"] = False
        drop["version"] += 1
        target = mine[0]
    for rule in out:
        validate_artifact(
            "rule",
            {key: rule[key] for key in ("rule_id", "class", "stage_id", "kind", "min_confidence", "enabled", "version")},
        )
    return out, {"rule_id": target["rule_id"]}


def mutate_payloads(
    families: list[dict[str, Any]], vuln_class: str, mutation: str, rng: random.Random
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    validate_mutation("payload", mutation)
    out = copy.deepcopy(families)
    mine = sorted((family for family in out if family["class"] == vuln_class), key=lambda family: family["family_id"])
    if not mine:
        raise ValueError(f"no payload family for class {vuln_class}")
    family = rng.choice(mine)
    if mutation == "add":
        n = len(family["probes"]) + 1
        family["probes"].append(f"{family['probes'][0]}#v{n}")
    elif mutation == "remove":
        if len(family["probes"]) < 2:
            raise ValueError("cannot remove the last probe")
        family["probes"].pop()
    elif mutation == "split":
        new = copy.deepcopy(family)
        new["family_id"] = f"{family['family_id']}-S{len(mine) + 1}"
        new["probes"] = family["probes"][-1:]
        out.append(new)
    for item in out:
        validate_artifact("payload", item)
    return out, {"family_id": family["family_id"]}


def mutate_thresholds(thresholds: dict[str, Any], key: str, mutation: str) -> tuple[dict[str, Any], dict[str, Any]]:
    validate_mutation("threshold", mutation)
    if key not in THRESHOLD_KEYS:
        raise ValueError(f"unknown threshold {key}")
    out = dict(thresholds)
    lo, hi = THRESHOLD_KEYS[key]
    current = out.get(key, (lo + hi) / 2)
    if key == "timeout_ms":
        new = current * (1.5 if mutation == "loosen" else 0.75)
    elif key == "retry_budget":
        new = current + (1 if mutation == "loosen" else -1)
    else:
        new = current + (-STEP if mutation == "loosen" else STEP)
    new = max(lo, min(hi, new))
    out[key] = int(new) if key in ("timeout_ms", "retry_budget") else round(new, 4)
    validate_artifact("threshold", out)
    return out, {"key": key, "before": current, "after": out[key]}


def mutate_stage_order(order: list[str], stage_id: str, mutation: str) -> tuple[list[str], dict[str, Any]]:
    validate_mutation("stage_order", mutation)
    if stage_id not in order:
        raise ValueError(f"stage {stage_id} not in order")
    out = list(order)
    index = out.index(stage_id)
    if mutation == "reorder":
        if index == 0:
            raise ValueError("stage already first")
        out[index - 1], out[index] = out[index], out[index - 1]
    else:
        out.pop(index)
    validate_artifact("stage_order", out)
    return out, {"stage_id": stage_id}


def propose_candidates(
    hypotheses: list[dict[str, Any]], state: dict[str, Any], seed: int = 42, budget: int = 8
) -> list[dict[str, Any]]:
    """state: {'rules': [...], 'families': [...], 'thresholds': {...}, 'stage_order': [...]}."""
    rng = random.Random(seed)
    candidates: list[dict[str, Any]] = []
    for hypothesis in sorted(hypotheses, key=lambda item: (item.get("rank", 10**9), item["hypothesis_id"])):
        if len(candidates) >= budget:
            break
        artifact = hypothesis["artifact_type"]
        mutation = hypothesis["mutation"]
        vuln_class = hypothesis["vuln_class"]
        stage_id = hypothesis["stage_id"]
        try:
            if artifact == "rule":
                after, target = mutate_rules(state["rules"], vuln_class, mutation, rng)
            elif artifact == "payload":
                after, target = mutate_payloads(state["families"], vuln_class, mutation, rng)
            elif artifact == "threshold":
                key = "timeout_ms" if hypothesis["cause"] == "timing_too_short" else (
                    "confidence_cutoff" if mutation == "tighten" else "dedup_strictness"
                )
                after, target = mutate_thresholds(
                    state["thresholds"], key, "tighten" if mutation == "tighten" else "loosen"
                )
            elif artifact == "stage_order":
                stage_mutation = mutation if mutation in ("reorder", "remove") else "reorder"
                after, target = mutate_stage_order(state["stage_order"], stage_id, stage_mutation)
            else:
                continue
        except ValueError:
            continue
        candidates.append({
            "candidate_id": _cid([hypothesis["hypothesis_id"], artifact, mutation, target, seed]),
            "artifact_type": artifact, "mutation": mutation, "target": target, "after": after,
            "hypothesis_id": hypothesis["hypothesis_id"], "vuln_class": vuln_class, "stage_id": stage_id,
            "evidence": hypothesis.get("motivating_outcomes", []), "seed": seed,
        })
    return candidates

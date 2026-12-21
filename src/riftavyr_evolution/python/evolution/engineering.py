"""Turn plan items into engineering specifications with alternative strategies."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from evolution.source_intel import build_context

MAX_STRATEGIES = 2


def build_specs(root: Path, index: dict[str, Any], plan: dict[str, Any], limit: int = 3) -> list[dict[str, Any]]:
    specs = []
    ranked = sorted(plan["items"], key=lambda i: (-i["priority_score"], i["opportunity_id"]))
    for item in ranked[:limit]:
        ctx = build_context(root, index, item)
        if not ctx["files"]:
            continue
        symbols = {rel: ctx["interfaces"][rel] for rel in ctx["files"]}
        size = sum(index["files"][rel]["lines"] for rel in ctx["files"])
        strategies = [s["strategy"] for s in item["alternatives"] if not s["previously_failed"]][:MAX_STRATEGIES]
        spec = {
            "opportunity_id": item["opportunity_id"], "kind": item["kind"], "target": item["target"], "problem": item["why"],
            "hypothesis_id": item["hypothesis_id"], "expected_behavior": item["expected_behavior"],
            "falsification_test": item["falsification_test"], "files": ctx["files"], "symbols": symbols,
            "preserve_interfaces": ctx["interfaces"], "dependents": ctx["dependents"], "tests": ctx["tests"],
            "regression_areas": sorted(set(ctx["dependents"] + ctx["tests"])),
            "complexity": round(min(1.0, size / 1000 + len(ctx["dependents"]) / 20), 3),
            "strategies": strategies or [item["selected_strategy"]], "trace": item["trace"], "context": ctx,
        }
        raw = json.dumps([spec["opportunity_id"], ctx["hashes"]], sort_keys=True)
        spec["task_id"] = "task_" + hashlib.sha256(raw.encode()).hexdigest()[:16]
        specs.append(spec)
    return specs

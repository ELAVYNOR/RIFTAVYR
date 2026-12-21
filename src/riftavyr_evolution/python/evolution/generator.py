"""AI and deterministic candidate change generation."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from ai.prompts import build_request
from ai.router import ModelRouter
from codegen.patch_proposer import propose_patches
from optimization.artifact_mutators import mutate_payloads, mutate_rules
from reasoning.hypothesis_builder import build_hypotheses

ARTIFACTS = {"rule": ("knowledge/rule_library.json", "rules", mutate_rules),
             "payload": ("knowledge/payload_families.json", "families", mutate_payloads)}
CONSTANT_TARGETS = {"timing_too_short": {"file": "python/worker.py", "constant": "TIMEOUT_SECONDS", "step": "1"}}


def ai_changes(router: ModelRouter, spec: dict[str, Any], strategy: str, history: list[str]) -> dict[str, Any]:
    ctx = spec["context"]
    context = {"items": list(ctx["items"]), "evidence_ids": list(ctx["evidence_ids"])}
    task = {k: spec[k] for k in ("problem", "expected_behavior", "falsification_test", "files", "preserve_interfaces", "regression_areas")}
    instruction = (f"Strategy: {strategy}. Implement the task and add a new test file. "
                   f"Previously failed approaches: {json.dumps(history)}. Task: {json.dumps(task, sort_keys=True)}")
    resp = router.call(build_request("codegen", context, instruction, max_tokens=6000))
    if not resp.ok:
        return {"ok": False, "error": resp.error, "changes": []}
    parsed = resp.parsed or {}
    if not parsed["_grounding"]["supported"]:
        return {"ok": False, "error": "generated change cites no supplied source", "changes": []}
    changes = [dict(c, base_sha256=ctx["hashes"].get(c["path"], "")) for c in parsed["changes"]]
    return {"ok": bool(changes), "error": "" if changes else "model returned no changes", "changes": changes,
            "summary": parsed["summary"], "provenance": resp.provenance()}


def deterministic_changes(root: Path, spec: dict[str, Any], diagnoses: list[dict[str, Any]], seed: int = 42) -> list[dict[str, Any]]:
    out = []
    for hyp in build_hypotheses(diagnoses):
        if hyp["hypothesis_id"] != spec["hypothesis_id"]:
            continue
        entry = ARTIFACTS.get(hyp["artifact_type"])
        if entry:
            rel, key, mutate = entry
            doc = json.loads((root / rel).read_text(encoding="utf-8"))
            try:
                after, _ = mutate(doc[key], hyp["vuln_class"], hyp["mutation"], random.Random(seed))
            except ValueError:
                continue
            doc[key] = after
            out.append({"path": rel, "action": "write", "content": json.dumps(doc, indent=2, sort_keys=True) + "\n"})
        target = CONSTANT_TARGETS.get(hyp["cause"])
        if target and (root / target["file"]).is_file():
            sources = {target["file"]: (root / target["file"]).read_text(encoding="utf-8")}
            for patch in propose_patches([hyp], sources, CONSTANT_TARGETS):
                out.append({"path": patch["file"], "action": "edit", "find": patch["find"], "replace": patch["replace"]})
    return out

"""Small, structured code patches derived from hypotheses. Patches are exact find/replace edits."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

OPS = ("adjust_constant", "add_signal_pattern", "add_skip_condition", "add_retry", "add_response_shape")


class PatchError(ValueError):
    pass


def _pid(parts: Any) -> str:
    return "patch_" + hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]


def make_patch(
    op: str, file: str, find: str, replace: str, reason: str, hypothesis_id: str, outcomes: list[str]
) -> dict[str, Any]:
    if op not in OPS:
        raise PatchError(f"unknown operation {op}")
    if not find or find == replace:
        raise PatchError("find must be non-empty and differ from replace")
    return {
        "patch_id": _pid([op, file, find, replace]), "op": op, "file": file, "find": find,
        "replace": replace, "reason": reason, "hypothesis_id": hypothesis_id, "outcomes": outcomes,
    }


def apply_patch(source: str, patch: dict[str, Any]) -> str:
    if source.count(patch["find"]) != 1:
        raise PatchError("find text must occur exactly once")
    return source.replace(patch["find"], patch["replace"], 1)


def propose_patches(
    hypotheses: list[dict[str, Any]], sources: dict[str, str], targets: dict[str, dict[str, str]], limit: int = 5
) -> list[dict[str, Any]]:
    """Describe numeric constant edits for human review; this function never writes source files."""
    patches: list[dict[str, Any]] = []
    for hypothesis in sorted(hypotheses, key=lambda item: (item.get("rank", 10**9), item["hypothesis_id"])):
        if len(patches) >= limit:
            break
        spec = targets.get(hypothesis["cause"])
        if not spec or spec["file"] not in sources:
            continue
        match = re.search(
            rf"^({re.escape(spec['constant'])}\s*=\s*)(-?\d+(?:\.\d+)?)",
            sources[spec["file"]], re.M,
        )
        if not match:
            continue
        old = float(match.group(2))
        step = float(spec.get("step", "0.05"))
        new = old - step if hypothesis["mutation"] in ("loosen", "add") else old + step
        text = repr(int(new)) if match.group(2).lstrip("-").isdigit() else str(round(new, 4))
        patches.append(make_patch(
            "adjust_constant", spec["file"], match.group(0), match.group(1) + text,
            hypothesis["statement"], hypothesis["hypothesis_id"], hypothesis.get("motivating_outcomes", []),
        ))
    return patches

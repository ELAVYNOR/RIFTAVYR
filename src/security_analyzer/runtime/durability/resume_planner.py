"""Decide which stages to reuse and which to re-run on resume (Step 5)."""
from __future__ import annotations

from typing import Any

from security_analyzer.runtime.durability.artifact_lineage import downstream_of
from security_analyzer.runtime.durability.artifact_manifest import verify_artifacts


def plan_resume(workspace: Any, checkpoint_state: dict[str, Any]) -> dict[str, Any]:
    """Only unfinished or invalidated work is scheduled; valid completed stages are reused."""
    stages = checkpoint_state.get("stages", {})
    deps = {s: info.get("depends_on", []) for s, info in stages.items()}
    corrupted: dict[str, list[dict[str, str]]] = {}
    for stage_id, info in stages.items():
        if info.get("status") in ("SUCCESS", "PARTIAL"):
            problems = verify_artifacts(workspace, info.get("artifact_hashes", {}))
            if problems:
                corrupted[stage_id] = problems
    invalid = downstream_of(set(corrupted), deps)
    reuse, rerun, interrupted = [], [], []
    for stage_id, info in stages.items():
        status = info.get("status")
        if stage_id in invalid:
            rerun.append(stage_id)
        elif status in ("SUCCESS", "PARTIAL"):
            reuse.append(stage_id)
        else:
            rerun.append(stage_id)
            if status == "RUNNING":
                interrupted.append(stage_id)
    plan = {"reuse": sorted(reuse), "rerun": sorted(rerun), "interrupted": sorted(interrupted),
            "corrupted_artifacts": corrupted, "invalidated_downstream": sorted(invalid - set(corrupted))}
    from security_analyzer.runtime.durability.agent_execution import get_ledger
    agents = get_ledger(workspace)
    if agents.rows():
        plan["agents"] = agents.plan()
    return plan

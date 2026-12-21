"""Artifact lineage: which stage produced an artifact and what depends on it (Step 5)."""
from __future__ import annotations

from typing import Any

from security_analyzer.runtime.durability.workflow_state import now

LINEAGE_PATH = "runtime/artifact_lineage.json"


def build_lineage(workflow_state: dict[str, Any], scan_id: str) -> dict[str, Any]:
    producers: dict[str, str] = {}
    stages = workflow_state.get("stages", {})
    for stage_id, info in stages.items():
        for rel in info.get("output_artifacts", []):
            producers[rel] = stage_id
    edges = {stage_id: sorted(info.get("depends_on", [])) for stage_id, info in stages.items()}
    return {"schema_version": "1.0", "scan_id": scan_id, "generated_at": now(),
            "producers": producers, "stage_dependencies": edges}


def downstream_of(stage_ids: set[str], stage_dependencies: dict[str, list[str]]) -> set[str]:
    """Transitive closure of stages that depend (directly or not) on any stage in `stage_ids`."""
    affected = set(stage_ids)
    changed = True
    while changed:
        changed = False
        for stage, deps in stage_dependencies.items():
            if stage not in affected and affected.intersection(deps):
                affected.add(stage)
                changed = True
    return affected

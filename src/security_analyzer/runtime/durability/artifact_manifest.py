"""SHA-256 manifest of protected artifacts (Step 5)."""
from __future__ import annotations

from typing import Any

from security_analyzer.runtime.durability.workflow_state import now

MANIFEST_PATH = "runtime/artifact_manifest.json"


def _hash(workspace: Any, relative: str) -> str:
    path = workspace.resolve_path(relative)
    if path.is_symlink() or not path.is_file():
        return "MISSING"
    return workspace.file_sha256(relative)


def build_artifact_manifest(workspace: Any, artifacts_by_stage: dict[str, list[str]]) -> dict[str, Any]:
    entries = {}
    for stage_id, paths in artifacts_by_stage.items():
        for rel in paths:
            entries[rel] = {"stage_id": stage_id, "sha256": _hash(workspace, rel)}
    return {"schema_version": "1.0", "scan_id": workspace.scan_id, "generated_at": now(),
            "artifacts": entries}


def write_artifact_manifest(workspace: Any, artifacts_by_stage: dict[str, list[str]]) -> dict[str, Any]:
    manifest = build_artifact_manifest(workspace, artifacts_by_stage)
    workspace.write_json_atomic(MANIFEST_PATH, manifest)
    return manifest


def verify_artifacts(workspace: Any, expected: dict[str, str]) -> list[dict[str, str]]:
    """Return one problem per missing or modified artifact. `expected` maps path -> sha256."""
    problems = []
    for rel, digest in sorted(expected.items()):
        actual = _hash(workspace, rel)
        if actual == "MISSING":
            problems.append({"path": rel, "problem": "missing"})
        elif digest and actual != digest:
            problems.append({"path": rel, "problem": "sha256_mismatch"})
    return problems

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

SCHEMA_VERSION = "1.0"
FILES = {
    "inventory": "sast/repository_inventory.json", "architecture": "sast/architecture_map.json",
    "routes": "sast/route_inventory.json", "boundaries": "sast/trust_boundaries.json",
    "source_sink": "sast/source_sink_map.json", "call_graph": "sast/call_graph.json",
    "threat_model": "sast/threat_model.json", "hypotheses": "sast/sast_hypotheses.json",
    "reviewed": "sast/reviewed_findings.json", "graph": "sast/application_graph.json", "manifest": "sast/sast_manifest.json",
}


def write_artifacts(workspace: Any, session: dict[str, Any], docs: dict[str, Any], counts: dict[str, Any]) -> dict[str, Any]:
    files = {}
    for key, data in docs.items():
        path = FILES[key]
        workspace.write_json_atomic(path, {"schema_version": SCHEMA_VERSION, "scan_id": session["scan_id"],
                                           "session_id": session["session_id"], "kind": key,
                                           "repository_sha256": session["repository_sha256"], "data": data})
        files[key] = {"path": path, "sha256": workspace.file_sha256(path)}
    manifest = {"schema_version": SCHEMA_VERSION, "scan_id": session["scan_id"], "session_id": session["session_id"],
                "repository_sha256": session["repository_sha256"], "created_at": datetime.now(UTC).isoformat(),
                "files": files, "counts": counts}
    workspace.write_json_atomic(FILES["manifest"], manifest)
    return manifest

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from security_analyzer.reconciliation.contracts import OUTPUT_FILES, SCHEMA_VERSION
from security_analyzer.reconciliation.manifest import build_manifest
from security_analyzer.reconciliation.schemas import validate_manifest_schema


def _wrap(scan_id: str, key: str, payload: Any) -> dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, "scan_id": scan_id, "kind": key, "data": payload}


def publish_reconciliation(workspace: Any, result: dict[str, Any]) -> dict[str, Any]:
    scan_id = result["scan_id"]
    status = result["observation_status"]
    normalized = [{k: v for k, v in o.items() if not k.startswith("_") or k == "_description"}
                  | {"status": status.get(o["observation_id"], "rejected" if "_errors" in o else "accepted")}
                  for o in result["valid"]]
    docs = {
        "normalized": _wrap(scan_id, "normalized_findings", normalized),
        "rejected": _wrap(scan_id, "rejected_observations",
                          {"observations": [{"observation_id": o["observation_id"], "errors": o.get("_errors", []),
                                             "stage_id": o.get("stage_id"), "artifact_path": o.get("artifact_path")}
                                            for o in result["rejected"]], "quarantined_artifacts": result["quarantine"]}),
        "duplicates": _wrap(scan_id, "duplicate_groups", {"groups": result["duplicate_groups"],
                                                          "exact_duplicate_observation_ids": result["exact_duplicates"]}),
        "reconciled": _wrap(scan_id, "reconciled_findings", result["reconciled"]),
        "queue": _wrap(scan_id, "validated_finding_queue", [f["finding_id"] for f in result["queue"]]),
        "summary": _wrap(scan_id, "reconciliation_summary", result["counts"]),
    }
    files: dict[str, dict[str, Any]] = {}
    jsonl = "".join(json.dumps(r, sort_keys=True, default=str) + "\n" for r in result["raws"])
    workspace.write_text_atomic(OUTPUT_FILES["observations"], jsonl)
    files["observations"] = {"path": OUTPUT_FILES["observations"],
                             "sha256": hashlib.sha256(jsonl.encode()).hexdigest()}
    for key, doc in docs.items():
        workspace.write_json_atomic(OUTPUT_FILES[key], doc)
        files[key] = {"path": OUTPUT_FILES[key], "sha256": workspace.file_sha256(OUTPUT_FILES[key])}
    manifest = build_manifest(scan_id, files, result["counts"])
    errors = validate_manifest_schema(manifest)
    if errors:
        raise ValueError("; ".join(errors))
    workspace.write_json_atomic(OUTPUT_FILES["manifest"], manifest)
    # Publish to the runtime artifact bus (best-effort; reconciliation files remain authoritative).
    try:
        from security_analyzer.runtime.artifact_bus import ArtifactBus
        ArtifactBus(workspace).publish("reconciliation", manifest, kind="reconciliation_manifest",
                                       entry_id=f"reconciliation:{scan_id}")
    except Exception:  # noqa: BLE001
        logging.getLogger(__name__).debug("artifact bus publish failed", exc_info=True)
    return manifest

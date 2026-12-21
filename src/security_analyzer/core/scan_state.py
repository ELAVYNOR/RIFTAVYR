"""One-time compatibility transforms for persisted pipeline scan state."""
from __future__ import annotations


def migrate_legacy_stage_ids(state: dict) -> dict:
    """Retire the combined DNS stage and safely re-run its two new contracts.

    The old combined result cannot truthfully satisfy both new stage IDs because
    its artifacts carry the legacy producer ID and have no network-map contract.
    Keep the old record for audit, but initialize both new stages as pending.
    """
    if not isinstance(state, dict):
        return state
    stages = state.get("stages")
    if not isinstance(stages, dict) or "server_dns_checks" not in stages:
        return state
    legacy = stages.pop("server_dns_checks")
    if not isinstance(legacy, dict):
        legacy = {}
    for stage_id in ("dns_intelligence_validation", "network_service_mapping"):
        if stage_id in stages:
            continue
        stages[stage_id] = {
            "status": "PENDING", "fingerprint": "", "upstream_fingerprints": {},
            "reusable_partial": False, "summary": "Migrated from server_dns_checks; rerun for split contracts",
            "error": "", "artifacts": [], "started_at": "", "finished_at": "",
            "duration_sec": 0.0, "config_hash": "", "artifact_hashes": {}, "metrics": {},
            "migrated_from": "server_dns_checks",
            "legacy_status": str(legacy.get("status") or "UNKNOWN"),
        }
    state["stages"] = stages
    return state


WORKFLOW_VERSION = "riftavyr-workflow-1"


def stamp_workflow_metadata(state: dict, config_fingerprint: str) -> dict:
    """Version the persisted scan state; older workspaces simply gain the fields."""
    if isinstance(state, dict):
        state["workflow_version"] = WORKFLOW_VERSION
        state["config_fingerprint"] = config_fingerprint
    return state

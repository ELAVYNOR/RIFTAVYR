from __future__ import annotations

from typing import Any

from security_analyzer.core.stage_registry import load_validated_stage_artifact
from security_analyzer.reconciliation.contracts import SOURCE_ARTIFACT_SKIP
from security_analyzer.reconciliation.observation import build_observation
from security_analyzer.verification.finding_deduplicator import ANALYSIS_ARTIFACT_PRODUCERS

# Register additional producers here: artifact path -> (producer stage id, allowed stage ids)
EXTRA_PRODUCERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "analysis/source_intake.json": ("source_intake_analysis", ()),
}


def _items(path: str, payload: dict[str, Any]) -> list[tuple[Any, str]]:
    rows: list[tuple[Any, str]] = [(i, "") for i in payload.get("findings") or []]
    if path == "analysis/tls_posture.json":
        for host in payload.get("results") or []:
            if not isinstance(host, dict):
                continue
            h, port = str(host.get("hostname", "target")).lower(), host.get("port", 443)
            for issue in list(host.get("issues") or []) + list(host.get("findings") or []):
                if isinstance(issue, dict):
                    rows.append(({**issue, "location": issue.get("location") or f"https://{h}:{port}"}, "tls"))
    return rows


def collect_observations(workspace: Any, scan_id: str, extra_raw: list[dict[str, Any]] | None = None
                         ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (raw_records, observations, quarantined_artifacts)."""
    raws: list[dict[str, Any]] = []
    obs: list[dict[str, Any]] = []
    quarantine: list[dict[str, Any]] = []
    producers = {**ANALYSIS_ARTIFACT_PRODUCERS, **EXTRA_PRODUCERS}
    for path, (stage_id, allowed) in sorted(producers.items()):
        if path in SOURCE_ARTIFACT_SKIP:
            continue
        try:
            payload = load_validated_stage_artifact(workspace, stage_id, path, allowed_stage_ids=allowed)
        except Exception as exc:  # noqa: BLE001
            quarantine.append({"artifact_path": path, "stage_id": stage_id, "reason": type(exc).__name__})
            continue
        if payload is None:
            if workspace.resolve_path(path).exists():
                quarantine.append({"artifact_path": path, "stage_id": stage_id, "reason": "invalid_or_unrecorded"})
            continue
        try:
            digest = workspace.file_sha256(path)
        except OSError:
            quarantine.append({"artifact_path": path, "stage_id": stage_id, "reason": "unreadable"})
            continue
        for raw, hint in _items(path, payload):
            r, o = build_observation(raw, scan_id=scan_id, stage_id=stage_id, producer_id=stage_id,
                                     artifact_path=path, artifact_sha256=digest, default_tool=hint)
            raws.append(r)
            obs.append(o)
    sast_path = "sast/reviewed_findings.json"
    if workspace.resolve_path(sast_path).exists():
        try:
            from security_analyzer.integrations.sast.agentic.session import to_reconciliation_raw
            doc = workspace.read_json(sast_path)
            digest = workspace.file_sha256(sast_path)
            man = workspace.read_json("sast/sast_manifest.json")
            if doc.get("scan_id") == scan_id and (man.get("files") or {}).get("reviewed", {}).get("sha256") == digest:
                extra_raw = list(extra_raw or []) + to_reconciliation_raw(doc.get("data") or [], sast_path, digest)
            else:
                quarantine.append({"artifact_path": sast_path, "stage_id": "agentic_sast", "reason": "hash_or_scan_mismatch"})
        except Exception as exc:  # noqa: BLE001
            quarantine.append({"artifact_path": sast_path, "stage_id": "agentic_sast", "reason": type(exc).__name__})
    spec_path = "agents/specialist_findings.json"
    if workspace.resolve_path(spec_path).exists():
        try:
            doc = workspace.read_json(spec_path)
            digest = workspace.file_sha256(spec_path)
            man = workspace.read_json("agents/specialist_manifest.json")
            recorded = (man.get("files") or {}).get("findings") or {}
            rows = (doc.get("data") or {}).get("rows", [])
            if (doc.get("scan_id") == scan_id and man.get("scan_id") == scan_id
                    and recorded.get("sha256") == digest and isinstance(rows, list)):
                extra_raw = list(extra_raw or []) + [
                    {**row, "artifact_path": spec_path, "artifact_sha256": digest}
                    for row in rows if isinstance(row, dict)]
            else:
                quarantine.append({"artifact_path": spec_path, "stage_id": "specialists", "reason": "hash_or_scan_mismatch"})
        except Exception as exc:  # noqa: BLE001
            quarantine.append({"artifact_path": spec_path, "stage_id": "specialists", "reason": type(exc).__name__})
    for raw in extra_raw or []:  # SAST / Burp / agent results supplied by callers
        stage = str(raw.get("stage_id") or "external") if isinstance(raw, dict) else "external"
        r, o = build_observation(raw, scan_id=scan_id, stage_id=stage, producer_id=stage,
                                 artifact_path=str(raw.get("artifact_path") or "external") if isinstance(raw, dict) else "external",
                                 artifact_sha256=str(raw.get("artifact_sha256") or "") if isinstance(raw, dict) else "")
        raws.append(r)
        obs.append(o)
    return raws, obs, quarantine

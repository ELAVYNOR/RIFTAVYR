from __future__ import annotations

import hashlib
import json
from typing import Any

from security_analyzer.reconciliation import normalizer as N
from security_analyzer.reconciliation.contracts import SCHEMA_VERSION
from security_analyzer.reconciliation.models import Observation


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))


def _redact(value: Any) -> Any:
    try:
        from security_analyzer.verification.unified_evidence import redact_evidence
        return redact_evidence(value)
    except Exception:  # noqa: BLE001 - fail closed: drop payload rather than leak
        return {"redacted": True}


def build_observation(
    raw: Any, *, scan_id: str, stage_id: str, producer_id: str, artifact_path: str,
    artifact_sha256: str = "", default_tool: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (raw_record_preserved, normalized_observation_dict). Never raises on bad input."""
    raw_json = canonical_json(raw)
    raw_sha = hashlib.sha256(raw_json.encode("utf-8", "replace")).hexdigest()
    obs_id = "obs_" + hashlib.sha256(f"{scan_id}|{artifact_path}|{raw_sha}".encode()).hexdigest()[:20]
    raw_record = {"observation_id": obs_id, "artifact_path": artifact_path, "raw_sha256": raw_sha, "raw": raw}
    if not isinstance(raw, dict):
        return raw_record, {"observation_id": obs_id, "schema_version": SCHEMA_VERSION, "scan_id": scan_id,
                            "stage_id": stage_id, "producer_id": producer_id, "_malformed": True}
    meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    loc = meta.get("source_location") if isinstance(meta.get("source_location"), dict) else {}
    url = (raw.get("location") or raw.get("matched_at") or raw.get("matched-at") or meta.get("mutated_url")
           or meta.get("tested_url") or meta.get("target_url") or meta.get("url") or raw.get("url") or "")
    param = (meta.get("parameter_location") or meta.get("parameter") or raw.get("parameter") or "")
    ev = raw.get("evidence_ids") if isinstance(raw.get("evidence_ids"), list) else []
    tool = str(raw.get("tool") or raw.get("scanner_source") or default_tool or producer_id)[:128]
    try:
        conf = float(raw.get("confidence", 0.5))
    except (TypeError, ValueError):
        conf = -1.0
    obs = Observation(
        observation_id=obs_id, schema_version=SCHEMA_VERSION, scan_id=scan_id, stage_id=stage_id,
        producer_id=producer_id, tool=tool,
        category=N.normalize_category(raw.get("category")), original_category=str(raw.get("category") or "")[:120],
        severity=N.normalize_severity(raw.get("severity")), original_severity=str(raw.get("severity") or "")[:40],
        confidence=conf, title=str(raw.get("title") or "")[:300],
        original_finding_id=str(raw.get("finding_id") or "")[:128],
        cwe=N.normalize_cwe(raw.get("cwe") or meta.get("cwe")),
        asset=str(raw.get("asset_id") or "")[:128], endpoint=N.normalize_url(url),
        method=N.normalize_method(raw.get("method") or meta.get("method")),
        parameter=N.normalize_parameter(param),
        identity_id=str(raw.get("identity_id") or "anonymous")[:128].lower(),
        verdict=str(raw.get("verdict") or "")[:40].upper(),
        evidence_ids=[str(e)[:128] for e in ev[:100] if isinstance(e, (str, int))],
        source_file=N.normalize_source_path(loc.get("path") or meta.get("source_path")),
        source_line=N.normalize_line(loc.get("start_line") or loc.get("line") or meta.get("line_number")),
        timestamp=str(raw.get("created_at") or raw.get("timestamp") or "")[:40],
        invocation_id=str(raw.get("invocation_id") or "")[:128],
        artifact_path=artifact_path, artifact_sha256=artifact_sha256, raw_sha256=raw_sha,
    ).to_dict()
    obs["_description"] = _redact(str(raw.get("description") or raw.get("details") or "")[:2000])
    obs["_url_parameters"] = N.url_parameters(url)
    if not obs["parameter"] and len(obs["_url_parameters"]) == 1:
        obs["parameter"] = obs["_url_parameters"][0]
    return raw_record, obs

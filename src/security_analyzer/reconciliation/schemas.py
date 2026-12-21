from __future__ import annotations

import re
from typing import Any

from security_analyzer.reconciliation.contracts import HTTP_METHODS, SCHEMA_VERSION, SEVERITIES

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_STR = ("observation_id", "scan_id", "stage_id", "producer_id", "tool", "category", "severity")

OBSERVATION_SCHEMA: dict[str, Any] = {
    "schema_version": SCHEMA_VERSION,
    "required": list(REQUIRED_STR) + ["confidence"],
    "severity_enum": list(SEVERITIES),
}

MANIFEST_REQUIRED = ("schema_version", "scan_id", "created_at", "files", "counts")


def validate_observation_schema(obs: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(obs, dict):
        return ["observation is not an object"]
    if obs.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported schema_version")
    for key in REQUIRED_STR:
        if not isinstance(obs.get(key), str) or not obs.get(key):
            errors.append(f"missing or invalid {key}")
    if obs.get("severity") not in SEVERITIES:
        errors.append("severity not in enum")
    conf = obs.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not 0.0 <= float(conf) <= 1.0:
        errors.append("confidence must be a number in [0,1]")
    method = obs.get("method")
    if method and method not in HTTP_METHODS:
        errors.append("invalid HTTP method")
    line = obs.get("source_line")
    if line is not None and (isinstance(line, bool) or not isinstance(line, int) or line < 1):
        errors.append("source_line must be a positive integer")
    for key in ("artifact_sha256", "raw_sha256"):
        if obs.get(key) and not SHA256_RE.match(str(obs[key])):
            errors.append(f"{key} is not a SHA-256 hex digest")
    if not isinstance(obs.get("evidence_ids", []), list):
        errors.append("evidence_ids must be a list")
    return errors


def validate_manifest_schema(manifest: dict[str, Any]) -> list[str]:
    return [f"manifest missing {k}" for k in MANIFEST_REQUIRED if k not in manifest]

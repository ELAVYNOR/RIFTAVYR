from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Observation:
    observation_id: str
    schema_version: str
    scan_id: str
    stage_id: str
    producer_id: str
    tool: str
    category: str
    original_category: str
    severity: str
    original_severity: str
    confidence: float
    title: str = ""
    original_finding_id: str = ""
    cwe: str = ""
    asset: str = ""
    endpoint: str = ""
    method: str = ""
    parameter: str = ""
    identity_id: str = "anonymous"
    verdict: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    source_file: str = ""
    source_line: int | None = None
    timestamp: str = ""
    invocation_id: str = ""
    artifact_path: str = ""
    artifact_sha256: str = ""
    raw_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

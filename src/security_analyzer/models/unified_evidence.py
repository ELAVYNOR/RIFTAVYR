"""Canonical evidence envelope shared by RIFTAVYR evidence producers."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class EvidenceEnvelope:
    """Stable, provenance-aware representation of one evidence observation.

    ``payload_sha256`` hashes the protected original payload. ``payload`` is
    always the redacted representation returned to agents and report builders.
    """

    evidence_id: str
    scan_id: str
    source: str
    evidence_type: str
    producer_id: str
    created_at: str
    payload_sha256: str
    payload_bytes: int
    normalized_artifact: str
    protected_artifact: str
    summary: str = ""
    stage_id: str | None = None
    endpoint_id: str | None = None
    agent_id: str | None = None
    task_id: str | None = None
    finding_id: str | None = None
    parent_evidence_id: str | None = None
    replay_of: str | None = None
    target_url: str | None = None
    method: str | None = None
    correlation_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    payload: Any = None

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "EvidenceEnvelope":
        fields = cls.__dataclass_fields__
        return cls(**{key: value[key] for key in fields if key in value})

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def now() -> str:
        return datetime.now(UTC).isoformat()

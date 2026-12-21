from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class SourceFinding:
    rule_id: str
    title: str
    severity: str
    path: str
    line: int | None = None
    message: str = ""
    scanner: str = ""
    fingerprint: str = ""
    verified: bool = False
    evidence_status: str = "unverified_source_observation"
    category: str = ""
    sink: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass(frozen=True, slots=True)
class SourceScanResult:
    scanner: str
    status: str
    findings: tuple[SourceFinding, ...] = ()
    error_code: str | None = None
    duration_sec: float = 0.0
    artifact_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner, "status": self.status,
            "findings": [f.to_dict() for f in self.findings],
            "error_code": self.error_code, "duration_sec": self.duration_sec,
            "artifact_path": self.artifact_path,
        }

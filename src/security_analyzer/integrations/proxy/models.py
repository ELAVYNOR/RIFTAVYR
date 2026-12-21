from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ProxyRequestSummary:
    request_id: str
    method: str
    url: str
    status_code: int | None = None
    timestamp: str | None = None
    response_size: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id, "method": self.method, "url": self.url,
            "status_code": self.status_code, "timestamp": self.timestamp,
            "response_size": self.response_size,
        }

@dataclass(frozen=True, slots=True)
class ProxyReplayResult:
    status: str
    status_code: int | None
    elapsed_ms: int
    response_bytes: int = 0
    response_sha256: str = ""
    body_truncated: bool = False
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status, "status_code": self.status_code,
            "elapsed_ms": self.elapsed_ms, "response_bytes": self.response_bytes,
            "response_sha256": self.response_sha256,
            "body_truncated": self.body_truncated, "error_code": self.error_code,
        }

"""Scan-scoped MemoryStore over the persistent, append-only AgentMemory."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Mapping

from ai_agent.contracts.memory import MemoryRecord, MemoryScope
from ai_agent.core.errors import InvalidRequestError
from ai_agent.memory.agent_memory import AgentMemory
from security_analyzer.verification.unified_evidence import redact_evidence

__all__ = ["ScanMemoryStore"]

_PROJECT = "security_analyzer"
_DEFAULT_AGENT = "central-agent"


def _tag(key: str) -> str:
    return "key:" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:48]


class ScanMemoryStore:
    """Records keep the existing memory.jsonl format. Retention is append-only, so nothing is deleted."""

    def __init__(self, workspace: Any) -> None:
        self.workspace = workspace

    def _memory(self, scope: MemoryScope) -> AgentMemory:
        if scope.project != _PROJECT or scope.run_id not in ("", self.workspace.scan_id):
            raise InvalidRequestError("memory scope does not belong to this project scan")
        return AgentMemory(self.workspace, redactor=redact_evidence)  # reload so scan-stage writes are visible

    def _convert(self, row: Any, scope: MemoryScope, key: str = "") -> MemoryRecord:
        return MemoryRecord(key or row.memory_id, row.content, scope,
                            datetime.fromisoformat(row.created_at.replace("Z", "+00:00")).timestamp(),
                            {"kind": row.kind, "evidence_refs": list(row.evidence_refs), "confidence": row.confidence})

    async def put(self, scope: MemoryScope, key: str, value: Any, metadata: Mapping[str, Any] | None = None) -> MemoryRecord:
        if not key:
            raise InvalidRequestError("memory key is required")
        meta = dict(metadata or {})
        content = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
        row = self._memory(scope).add(
            agent_id=scope.agent_id or _DEFAULT_AGENT, kind=str(meta.get("kind", "observation")), content=content,
            confidence=str(meta.get("confidence", "medium")), evidence_refs=tuple(meta.get("evidence_refs", ())),
            visibility="private" if scope.agent_id else "shared", tags=(_tag(key),))
        return self._convert(row, scope, key)

    async def get(self, scope: MemoryScope, key: str) -> MemoryRecord | None:
        rows = self._memory(scope).search(agent_id=scope.agent_id or None, tags=(_tag(key),), limit=100)
        if not rows:
            return None
        return self._convert(max(rows, key=lambda r: r.created_at), scope, key)

    async def search(self, scope: MemoryScope, query: str = "", limit: int = 20) -> list[MemoryRecord]:
        if limit <= 0:
            return []
        rows = self._memory(scope).search(query, agent_id=scope.agent_id or None, limit=min(limit, 100))
        return [self._convert(row, scope) for row in rows]

    async def delete(self, scope: MemoryScope, key: str) -> bool:
        self._memory(scope)
        return False

    async def clear(self, scope: MemoryScope) -> int:
        self._memory(scope)
        return 0

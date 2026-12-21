"""Memory contracts. Every operation is scoped; there is no global memory namespace."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, runtime_checkable

__all__ = ["MemoryScope", "MemoryRecord", "MemoryStore"]


@dataclass(frozen=True, slots=True)
class MemoryScope:
    project: str
    tenant: str = ""
    run_id: str = ""
    agent_id: str = ""


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    key: str
    value: Any
    scope: MemoryScope
    created_at: float
    metadata: Mapping[str, Any] = field(default_factory=dict)


@runtime_checkable
class MemoryStore(Protocol):
    async def put(self, scope: MemoryScope, key: str, value: Any, metadata: Mapping[str, Any] | None = None) -> MemoryRecord: ...

    async def get(self, scope: MemoryScope, key: str) -> MemoryRecord | None: ...

    async def search(self, scope: MemoryScope, query: str = "", limit: int = 20) -> list[MemoryRecord]: ...

    async def delete(self, scope: MemoryScope, key: str) -> bool: ...

    async def clear(self, scope: MemoryScope) -> int: ...

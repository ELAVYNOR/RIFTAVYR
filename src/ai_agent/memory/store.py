"""In-memory scoped memory store. Scopes are isolated by project, tenant, run and agent."""
from __future__ import annotations

import asyncio
import copy
import time
from collections import OrderedDict
from typing import Any, Mapping

from ai_agent.contracts.memory import MemoryRecord, MemoryScope
from ai_agent.core.errors import InvalidRequestError

__all__ = ["InMemoryMemoryStore"]


def _own(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception as exc:
        raise InvalidRequestError("memory values must be copyable") from exc


def _copy_record(record: MemoryRecord) -> MemoryRecord:
    return MemoryRecord(record.key, _own(record.value), record.scope, record.created_at, _own(dict(record.metadata)))


class InMemoryMemoryStore:
    def __init__(self, max_records_per_scope: int = 1000) -> None:
        self._max = max(1, max_records_per_scope)
        self._data: dict[MemoryScope, OrderedDict[str, MemoryRecord]] = {}
        self._lock = asyncio.Lock()

    @staticmethod
    def _check(scope: MemoryScope) -> None:
        if not isinstance(scope, MemoryScope) or not scope.project:
            raise InvalidRequestError("memory operations require a scope with a project identity")

    async def put(self, scope: MemoryScope, key: str, value: Any, metadata: Mapping[str, Any] | None = None) -> MemoryRecord:
        self._check(scope)
        if not key:
            raise InvalidRequestError("memory key is required")
        record = MemoryRecord(key, _own(value), scope, time.time(), _own(dict(metadata or {})))
        async with self._lock:
            bucket = self._data.setdefault(scope, OrderedDict())
            bucket.pop(key, None)
            bucket[key] = record
            while len(bucket) > self._max:
                bucket.popitem(last=False)
            return _copy_record(record)

    async def get(self, scope: MemoryScope, key: str) -> MemoryRecord | None:
        self._check(scope)
        async with self._lock:
            record = self._data.get(scope, {}).get(key)
            return _copy_record(record) if record is not None else None

    async def search(self, scope: MemoryScope, query: str = "", limit: int = 20) -> list[MemoryRecord]:
        self._check(scope)
        needle = query.lower()
        async with self._lock:
            rows = list(self._data.get(scope, {}).values())
            hits = [r for r in rows if not needle or needle in r.key.lower() or needle in str(r.value).lower()]
            return [_copy_record(r) for r in hits[::-1][:max(0, limit)]]

    async def delete(self, scope: MemoryScope, key: str) -> bool:
        self._check(scope)
        async with self._lock:
            return self._data.get(scope, OrderedDict()).pop(key, None) is not None

    async def clear(self, scope: MemoryScope) -> int:
        self._check(scope)
        async with self._lock:
            return len(self._data.pop(scope, {}))

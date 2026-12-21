"""Durable, project/tenant/run/agent-scoped generic memory store."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Mapping

from ai_agent.contracts.memory import MemoryRecord, MemoryScope
from ai_agent.core.errors import ContractValidationError, InvalidRequestError

__all__ = ["SQLiteMemoryStore"]


class SQLiteMemoryStore:
    def __init__(self, path: str | Path, max_records_per_scope: int = 1000) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_records_per_scope = max(1, int(max_records_per_scope))
        with self._connect() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_agent_memory (
                    project TEXT NOT NULL,
                    tenant TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    memory_key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (
                        project, tenant, run_id, agent_id, memory_key
                    )
                )
                """
            )
            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_ai_agent_memory_scope
                ON ai_agent_memory(project, tenant, run_id, agent_id, created_at)
                """
            )

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=30000")
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _validate(scope: MemoryScope, key: str | None = None) -> None:
        if not isinstance(scope, MemoryScope) or not scope.project:
            raise InvalidRequestError("memory requires a valid project scope")
        if key is not None and (not isinstance(key, str) or not key):
            raise InvalidRequestError("memory key is required")

    @staticmethod
    def _scope(scope: MemoryScope) -> tuple[str, str, str, str]:
        return scope.project, scope.tenant, scope.run_id, scope.agent_id

    @staticmethod
    def _decode(row: tuple[Any, ...], scope: MemoryScope) -> MemoryRecord:
        try:
            value, metadata = json.loads(row[1]), json.loads(row[3])
            created_at = float(row[2])
        except (TypeError, ValueError) as exc:
            raise ContractValidationError("stored memory record is corrupted", details={"key": str(row[0])}) from exc
        if not isinstance(metadata, dict):
            raise ContractValidationError("stored memory record is corrupted", details={"key": str(row[0])})
        return MemoryRecord(key=row[0], value=value, scope=scope, created_at=created_at, metadata=metadata)

    async def put(
        self,
        scope: MemoryScope,
        key: str,
        value: Any,
        metadata: Mapping[str, Any] | None = None,
    ) -> MemoryRecord:
        self._validate(scope, key)
        try:
            value_json = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)
            metadata_json = json.dumps(
                dict(metadata or {}), sort_keys=True, ensure_ascii=False, allow_nan=False
            )
            stored_value, stored_metadata = json.loads(value_json), json.loads(metadata_json)
        except (TypeError, ValueError) as exc:
            raise InvalidRequestError("memory values must be JSON serializable") from exc

        created_at = time.time()
        with self._connect() as db:
            db.execute(
                """
                INSERT INTO ai_agent_memory (
                    project, tenant, run_id, agent_id, memory_key,
                    value_json, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project, tenant, run_id, agent_id, memory_key)
                DO UPDATE SET
                    value_json=excluded.value_json,
                    metadata_json=excluded.metadata_json,
                    created_at=excluded.created_at
                """,
                (*self._scope(scope), key, value_json, metadata_json, created_at),
            )
            db.execute(
                """
                DELETE FROM ai_agent_memory
                WHERE rowid IN (
                    SELECT rowid FROM ai_agent_memory
                    WHERE project=? AND tenant=? AND run_id=? AND agent_id=?
                    ORDER BY created_at DESC
                    LIMIT -1 OFFSET ?
                )
                """,
                (*self._scope(scope), self.max_records_per_scope),
            )
        return MemoryRecord(key, stored_value, scope, created_at, stored_metadata)

    async def get(self, scope: MemoryScope, key: str) -> MemoryRecord | None:
        self._validate(scope, key)
        with self._connect() as db:
            row = db.execute(
                """
                SELECT memory_key, value_json, created_at, metadata_json
                FROM ai_agent_memory
                WHERE project=? AND tenant=? AND run_id=? AND agent_id=?
                  AND memory_key=?
                """,
                (*self._scope(scope), key),
            ).fetchone()
        return self._decode(row, scope) if row else None

    async def search(
        self,
        scope: MemoryScope,
        query: str = "",
        limit: int = 20,
    ) -> list[MemoryRecord]:
        self._validate(scope)
        if type(limit) is not int or limit < 0:
            raise InvalidRequestError("memory search limit must be non-negative")
        needle = str(query).casefold()
        with self._connect() as db:
            rows = db.execute(
                """
                SELECT memory_key, value_json, created_at, metadata_json
                FROM ai_agent_memory
                WHERE project=? AND tenant=? AND run_id=? AND agent_id=?
                ORDER BY created_at DESC
                """,
                self._scope(scope),
            ).fetchall()
        records = [self._decode(row, scope) for row in rows]
        return [
            record for record in records
            if not needle
            or needle in record.key.casefold()
            or needle in json.dumps(record.value, sort_keys=True, default=str).casefold()
        ][:limit]

    async def delete(self, scope: MemoryScope, key: str) -> bool:
        self._validate(scope, key)
        with self._connect() as db:
            cursor = db.execute(
                """
                DELETE FROM ai_agent_memory
                WHERE project=? AND tenant=? AND run_id=? AND agent_id=?
                  AND memory_key=?
                """,
                (*self._scope(scope), key),
            )
        return cursor.rowcount > 0

    async def clear(self, scope: MemoryScope) -> int:
        self._validate(scope)
        with self._connect() as db:
            cursor = db.execute(
                """
                DELETE FROM ai_agent_memory
                WHERE project=? AND tenant=? AND run_id=? AND agent_id=?
                """,
                self._scope(scope),
            )
        return cursor.rowcount

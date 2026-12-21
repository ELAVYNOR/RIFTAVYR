"""Durable candidate history: strategy, changes, results, rejections."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from memory.store import MemoryStore


class Ledger:
    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.path = db_path
        self.memory = MemoryStore(db_path)
        self._exec("CREATE TABLE IF NOT EXISTS evolution_candidates (candidate_id TEXT PRIMARY KEY, task_id TEXT NOT NULL,"
                   " opportunity_id TEXT NOT NULL, hypothesis_id TEXT, kind TEXT NOT NULL, target TEXT NOT NULL,"
                   " strategy TEXT NOT NULL, status TEXT NOT NULL, record_json TEXT NOT NULL, created_at REAL NOT NULL)")

    def _exec(self, sql: str, args: tuple = ()) -> list[tuple]:
        with closing(sqlite3.connect(self.path, timeout=30)) as conn, conn:
            return conn.execute(sql, args).fetchall()

    def seen(self, candidate_id: str) -> str:
        rows = self._exec("SELECT status FROM evolution_candidates WHERE candidate_id=?", (candidate_id,))
        return rows[0][0] if rows else ""

    def failed_approaches(self, opportunity_id: str) -> list[str]:
        rows = self._exec("SELECT strategy, record_json FROM evolution_candidates WHERE opportunity_id=? AND status='rejected' "
                          "ORDER BY created_at DESC LIMIT 5", (opportunity_id,))
        return [f"{s}: {'; '.join(json.loads(r).get('reasons', []))[:300]}" for s, r in rows]

    def record(self, candidate_id: str, spec: dict[str, Any], strategy: str, status: str, record: dict[str, Any]) -> None:
        self._exec("INSERT OR REPLACE INTO evolution_candidates VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (candidate_id, spec["task_id"], spec["opportunity_id"], spec["hypothesis_id"], spec["kind"], spec["target"],
                    strategy, status, json.dumps(record, sort_keys=True), time.time()))
        if status in ("accepted", "rejected"):
            success = status == "accepted"
            reason = "; ".join(record.get("reasons", []))
            self.memory.remember("improvement_outcome", f"{spec['kind']} {strategy} {spec['target']} {status} {reason}"[:1000],
                                 confidence=0.8, provenance={"strategy": strategy, "success": success, "kind": spec["kind"],
                                                             "candidate_id": candidate_id})

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._exec("SELECT candidate_id, target, strategy, status, record_json FROM evolution_candidates "
                          "ORDER BY created_at DESC LIMIT ?", (limit,))
        return [{"candidate_id": c, "target": t, "strategy": s, "status": st, "reasons": json.loads(r).get("reasons", [])}
                for c, t, s, st, r in rows]

    def get(self, candidate_id: str) -> dict[str, Any]:
        rows = self._exec("SELECT record_json FROM evolution_candidates WHERE candidate_id=?", (candidate_id,))
        return json.loads(rows[0][0]) if rows else {}

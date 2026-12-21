"""Persistent token, latency and cost ledger for every model call, with provider comparison."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
import time
from pathlib import Path
from typing import Any

from ai_agent.contracts.model_io import ModelResponse

SCHEMA = """CREATE TABLE IF NOT EXISTS model_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, task TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
    model_version TEXT NOT NULL, prompt_version TEXT NOT NULL, request_hash TEXT NOT NULL, tokens_in INTEGER NOT NULL,
    tokens_out INTEGER NOT NULL, latency_ms REAL NOT NULL, cost_usd REAL NOT NULL, ok INTEGER NOT NULL, grounded INTEGER,
    error TEXT NOT NULL, params_json TEXT NOT NULL)"""


class UsageLedger:
    def __init__(self, db_path: str | Path) -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._session() as c:
            c.execute(SCHEMA)

    @contextmanager
    def _session(self):
        conn = self._conn()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def record(self, resp: ModelResponse, params: dict[str, Any], grounded: bool | None = None) -> None:
        with self._session() as c:
            c.execute("INSERT INTO model_calls (ts, task, provider, model, model_version, prompt_version, request_hash, tokens_in, tokens_out,"
                      " latency_ms, cost_usd, ok, grounded, error, params_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (time.time(), resp.task, resp.provider, resp.model, resp.model_version, resp.prompt_version, resp.request_hash,
                       resp.tokens_in, resp.tokens_out, resp.latency_ms, resp.cost_usd, int(resp.ok),
                       None if grounded is None else int(grounded), resp.error[:300], json.dumps(params, sort_keys=True)))

    def spent(self, since: float = 0.0) -> float:
        with self._session() as c:
            return float(c.execute("SELECT COALESCE(SUM(cost_usd),0) FROM model_calls WHERE ts >= ?", (since,)).fetchone()[0])

    def compare_providers(self, task: str | None = None) -> list[dict[str, Any]]:
        query = ("SELECT provider, model, COUNT(*), SUM(ok), AVG(latency_ms), SUM(tokens_in), SUM(tokens_out), SUM(cost_usd), "
                 "AVG(CASE WHEN grounded IS NULL THEN NULL ELSE grounded END) FROM model_calls")
        args: tuple[Any, ...] = ()
        if task:
            query += " WHERE task = ?"
            args = (task,)
        query += " GROUP BY provider, model ORDER BY provider"
        with self._session() as c:
            rows = c.execute(query, args).fetchall()
        return [{"provider": r[0], "model": r[1], "calls": r[2], "success_rate": round((r[3] or 0) / r[2], 4), "mean_latency_ms": round(r[4] or 0, 2),
                 "tokens_in": r[5] or 0, "tokens_out": r[6] or 0, "cost_usd": round(r[7] or 0, 6),
                 "grounded_rate": None if r[8] is None else round(r[8], 4)} for r in rows]

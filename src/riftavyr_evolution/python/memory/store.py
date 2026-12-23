"""Persistent semantic memory: hybrid structured + embedding retrieval, dedup, versioning, aging, consolidation."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
import urllib.error
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable

CATEGORIES = ("failure_pattern", "successful_reasoning", "rejected_hypothesis", "improvement_outcome", "knowledge")
DIM = 256
HALF_LIFE_DAYS = 45.0
STALE_DAYS = 180.0
_TOKEN = re.compile(r"[a-z0-9_]+")

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS memories (
        id TEXT PRIMARY KEY, category TEXT NOT NULL, text_hash TEXT NOT NULL UNIQUE, text TEXT NOT NULL,
        vuln_class TEXT NOT NULL DEFAULT '', stage_id TEXT NOT NULL DEFAULT '', cause TEXT NOT NULL DEFAULT '',
        confidence REAL NOT NULL, provenance_json TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
        created_at REAL NOT NULL, updated_at REAL NOT NULL, last_used_at REAL, uses INTEGER NOT NULL DEFAULT 0,
        successes INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active',
        embedding_json TEXT NOT NULL, superseded_by TEXT)""",
    """CREATE TABLE IF NOT EXISTS memory_versions (
        memory_id TEXT NOT NULL, version INTEGER NOT NULL, text TEXT NOT NULL, confidence REAL NOT NULL, changed_at REAL NOT NULL,
        PRIMARY KEY (memory_id, version))""",
    "CREATE INDEX IF NOT EXISTS idx_mem_filter ON memories(category, vuln_class, stage_id, cause, status)",
]

Embedder = Callable[[str], list[float]]


def normalize(text: str) -> str:
    return " ".join(_TOKEN.findall(text.lower()))


def hash_embed(text: str) -> list[float]:
    tokens = _TOKEN.findall(text.lower())
    vec = [0.0] * DIM
    grams = tokens + [f"{a}_{b}" for a, b in zip(tokens, tokens[1:], strict=False)]
    for gram in grams:
        digest = hashlib.blake2b(gram.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "big") % DIM
        vec[idx] += 1.0 if digest[4] & 1 else -1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


hash_embed.kind = "lexical"


def ollama_embedder(base_url: str, model: str, timeout: float = 10.0) -> Embedder:
    import ai  # noqa: F401 - puts src/ on the path

    from ai_agent.providers.embeddings import ollama_embed

    def embed(text: str) -> list[float]:
        vec = ollama_embed(base_url, model, text, timeout=timeout)
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    embed.kind = "semantic"
    embed.model = model
    return embed


def default_embedder(root: str | Path | None = None) -> Embedder:
    cfg_path = Path(root or ".") / "config" / "ai.json"
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8")).get("embedding", {})
        if cfg.get("kind") == "ollama":
            embed = ollama_embedder(cfg["base_url"], cfg["model"], float(cfg.get("timeout_seconds", 10)))
            embed("probe")
            return embed
    except (OSError, urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        pass
    return hash_embed


def cosine(a: Iterable[float], b: Iterable[float]) -> float:
    a, b = list(a), list(b)
    if len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b, strict=False))


class MemoryStore:
    def __init__(self, db_path: str | Path, embedder: Embedder | None = None, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.embed, self.now = embedder or hash_embed, clock
        with self._session() as c:
            for stmt in SCHEMA:
                c.execute(stmt)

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
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def remember(self, category: str, text: str, *, vuln_class: str = "", stage_id: str = "", cause: str = "",
                 confidence: float = 0.5, provenance: dict[str, Any] | None = None) -> dict[str, Any]:
        if category not in CATEGORIES:
            raise ValueError(f"unknown category {category!r}")
        if not text.strip() or not 0.0 <= confidence <= 1.0:
            raise ValueError("memory needs text and confidence within [0, 1]")
        key = hashlib.sha256(normalize(f"{category} {vuln_class} {stage_id} {cause} {text}").encode()).hexdigest()
        ts = self.now()
        with self._session() as c:
            row = c.execute("SELECT id, confidence, version, text FROM memories WHERE text_hash = ?", (key,)).fetchone()
            if row:
                conf = max(float(row["confidence"]), confidence)
                version = int(row["version"]) + 1
                c.execute("UPDATE memories SET confidence=?, version=?, updated_at=?, uses=uses+1, status='active' WHERE id=?", (conf, version, ts, row["id"]))
                c.execute("INSERT OR IGNORE INTO memory_versions VALUES (?,?,?,?,?)", (row["id"], version, row["text"], conf, ts))
                return {"id": row["id"], "created": False, "version": version}
            mem_id = "mem_" + key[:20]
            c.execute("INSERT INTO memories (id, category, text_hash, text, vuln_class, stage_id, cause, confidence, provenance_json, version,"
                      " created_at, updated_at, embedding_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (mem_id, category, key, text, vuln_class, stage_id, cause, confidence,
                       json.dumps(provenance or {}, sort_keys=True), 1, ts, ts, json.dumps(self.embed(text))))
            c.execute("INSERT INTO memory_versions VALUES (?,?,?,?,?)", (mem_id, 1, text, confidence, ts))
            return {"id": mem_id, "created": True, "version": 1}

    def remember_rejection(self, hypothesis_id: str, statement: str, reason: str, *, vuln_class: str = "", stage_id: str = "", cause: str = "") -> dict[str, Any]:
        return self.remember("rejected_hypothesis", f"{statement} rejected because {reason}", vuln_class=vuln_class, stage_id=stage_id, cause=cause,
                             confidence=0.8, provenance={"hypothesis_id": hypothesis_id, "reason": reason})

    def record_outcome(self, memory_id: str, success: bool) -> None:
        col = "successes" if success else "failures"
        ts = self.now()
        with self._session() as c:
            c.execute(f"UPDATE memories SET {col} = {col} + 1, last_used_at = ?, updated_at = ? WHERE id = ?", (ts, ts, memory_id))  # noqa: S608

    def _score(self, row: sqlite3.Row, qvec: list[float]) -> dict[str, float | str]:
        sim = max(0.0, cosine(json.loads(row["embedding_json"]), qvec))
        kind = getattr(self.embed, "kind", "lexical")
        total = row["successes"] + row["failures"]
        success = (row["successes"] + 1) / (total + 2)
        age_days = max(0.0, (self.now() - row["updated_at"]) / 86400)
        recency = 0.5 ** (age_days / HALF_LIFE_DAYS)
        relevance = 0.6 * sim + 0.2 * float(row["confidence"]) + 0.1 * success + 0.1 * recency
        return {"similarity_kind": kind, "similarity": round(sim, 6), "relevance": round(relevance, 6), "recency": round(recency, 6), "success_rate": round(success, 6)}

    def search(self, query: str, *, category: str | None = None, vuln_class: str | None = None, stage_id: str | None = None,
               cause: str | None = None, limit: int = 5, min_relevance: float = 0.15) -> list[dict[str, Any]]:
        where, args = ["status = 'active'"], []
        for col, val in (("category", category), ("vuln_class", vuln_class), ("stage_id", stage_id), ("cause", cause)):
            if val:
                where.append(f"{col} = ?")
                args.append(val)
        with self._session() as c:
            rows = c.execute(f"SELECT * FROM memories WHERE {' AND '.join(where)}", args).fetchall()  # noqa: S608
        qvec = self.embed(query)
        ranked = []
        for row in rows:
            scores = self._score(row, qvec)
            if scores["relevance"] >= min_relevance:
                ranked.append({"id": row["id"], "category": row["category"], "text": row["text"], "vuln_class": row["vuln_class"],
                               "stage_id": row["stage_id"], "cause": row["cause"], "confidence": row["confidence"], "version": row["version"],
                               "provenance": json.loads(row["provenance_json"]), **scores})
        ranked.sort(key=lambda r: (-r["relevance"], r["id"]))
        top = ranked[:limit]
        if top:
            ts = self.now()
            with self._session() as c:
                c.executemany("UPDATE memories SET last_used_at = ?, uses = uses + 1 WHERE id = ?", [(ts, r["id"]) for r in top])
        return top

    def was_rejected(self, hypothesis_id: str) -> bool:
        with self._session() as c:
            rows = c.execute("SELECT provenance_json FROM memories WHERE category='rejected_hypothesis' AND status='active'").fetchall()
        return any(json.loads(r[0]).get("hypothesis_id") == hypothesis_id for r in rows)

    def stats(self) -> dict[str, Any]:
        with self._session() as c:
            by_cat = {r[0]: r[1] for r in c.execute("SELECT category, COUNT(*) FROM memories WHERE status='active' GROUP BY category")}
            total = c.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
        return {"total": total, "active_by_category": by_cat}

    def age(self, stale_days: float = STALE_DAYS) -> int:
        cutoff = self.now() - stale_days * 86400
        with self._session() as c:
            cur = c.execute("UPDATE memories SET status='stale' WHERE status='active' AND updated_at < ? AND COALESCE(last_used_at, 0) < ?", (cutoff, cutoff))
            return cur.rowcount

    def consolidate(self, min_members: int = 3, threshold: float = 0.85) -> list[str]:
        with self._session() as c:
            rows = c.execute("SELECT * FROM memories WHERE status='active' AND category IN ('failure_pattern','successful_reasoning')").fetchall()
        groups: dict[tuple[str, str, str, str], list[sqlite3.Row]] = {}
        for r in rows:
            groups.setdefault((r["category"], r["vuln_class"], r["stage_id"], r["cause"]), []).append(r)
        created: list[str] = []
        for (cat, cls, stage, cause), members in sorted(groups.items()):
            vecs = {m["id"]: json.loads(m["embedding_json"]) for m in members}
            seed = members[0]
            cluster = [m for m in members if cosine(vecs[seed["id"]], vecs[m["id"]]) >= threshold]
            if len(cluster) < min_members:
                continue
            text = f"Recurring ({len(cluster)} observations): {seed['text']}"
            conf = min(0.99, sum(float(m["confidence"]) for m in cluster) / len(cluster) + 0.05)
            made = self.remember("knowledge", text, vuln_class=cls, stage_id=stage, cause=cause, confidence=conf,
                                 provenance={"consolidated_from": sorted(m["id"] for m in cluster), "source_category": cat})
            with self._session() as c:
                c.executemany("UPDATE memories SET status='consolidated', superseded_by=? WHERE id=?", [(made["id"], m["id"]) for m in cluster])
            created.append(made["id"])
        return created

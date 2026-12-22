"""Execution-context assembler: evidence from the Go store, memory, and source code."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from context.code_index import affected_by, tests_for
from memory.store import MemoryStore

ARTIFACT_FILES = {
    "rule": ["python/reasoning/root_cause_engine.py", "knowledge/rule_library.json"],
    "payload": ["knowledge/payload_families.json", "python/optimization/candidate_generator.py"],
    "threshold": ["python/loop_worker.py", "config/settings.yml"],
    "stage_order": ["python/ingest/evidence_pipeline.py", "internal/experiments/scheduler.go"],
}


def tokens(text: str) -> int:
    return max(1, len(text) // 4)


def open_ro(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def load_root_causes(db_path: str | Path) -> list[dict[str, Any]]:
    with closing(open_ro(db_path)) as conn:
        if not _columns(conn, "root_causes"):
            return []
        rows = conn.execute("SELECT id, run_id, outcome_kind, vuln_class, stage_id, cause, confidence, rule, ref_id, evidence_json FROM root_causes ORDER BY created_at, id").fetchall()
    return [{**dict(r), "evidence": json.loads(r["evidence_json"])} for r in rows]


def load_executions(db_path: str | Path, limit: int = 500) -> list[dict[str, Any]]:
    with closing(open_ro(db_path)) as conn:
        cols = _columns(conn, "executions")
        want = [c for c in ("execution_id", "run_id", "scan_id", "target_id", "analyzer_version", "observed_at", "status", "completeness", "stages_json") if c in cols]
        rows = conn.execute(f"SELECT {', '.join(want)} FROM executions ORDER BY observed_at DESC LIMIT ?", (limit,)).fetchall()  # noqa: S608
    return [dict(r) for r in rows]


def repeat_counts(db_path: str | Path, cause: str, vuln_class: str, stage_id: str) -> dict[str, int]:
    with closing(open_ro(db_path)) as conn:
        row = conn.execute("SELECT COUNT(*) AS n, COUNT(DISTINCT run_id) AS runs FROM root_causes WHERE cause=? AND vuln_class=? AND stage_id=?",
                           (cause, vuln_class, stage_id)).fetchone()
    return {"occurrences": int(row["n"]), "distinct_runs": int(row["runs"])}


def failed_stages(executions: list[dict[str, Any]], stage_id: str) -> list[dict[str, Any]]:
    out = []
    for ex in executions:
        for st in json.loads(ex.get("stages_json") or "[]"):
            if st.get("stage_id") == stage_id and st.get("status") in ("error", "timeout", "skipped"):
                out.append({"execution_id": ex["execution_id"], "status": st["status"], "tool": st.get("tool", ""), "duration_ms": st.get("duration_ms", 0)})
    return out


def assemble(root: Path, group: dict[str, Any], rows: list[dict[str, Any]], executions: list[dict[str, Any]], memory: MemoryStore | None,
             index: dict[str, Any] | None, budget_tokens: int = 3000, artifact: str = "rule") -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for r in rows[:12]:
        items.append({"id": f"ev:{r['id']}", "kind": "root_cause", "text": f"{r['outcome_kind']} {r['vuln_class']} at {r['stage_id']}: rule {r['rule']} says {r['cause']} ({r['confidence']}); {'; '.join(r['evidence'][:3])}"})
    for f in failed_stages(executions, group["stage_id"])[:6]:
        items.append({"id": f"ev:stage:{f['execution_id']}:{group['stage_id']}", "kind": "stage_failure", "text": json.dumps(f, sort_keys=True)})
    query = f"{group['cause']} {group['vuln_class']} {group['stage_id']}"
    if memory is not None:
        for m in memory.search(query, vuln_class=group["vuln_class"], limit=3):
            items.append({"id": f"mem:{m['id']}", "kind": "memory", "text": m["text"], "relevance": m["relevance"]})
    if index is not None:
        for rel in ARTIFACT_FILES.get(artifact, [])[:2]:
            info = index["files"].get(rel)
            if not info:
                continue
            names = ", ".join(s["name"] for s in info["symbols"][:10])
            items.append({"id": f"code:{rel}", "kind": "code", "text": f"{rel} sha {info['sha256'][:12]} symbols: {names}; affected: {', '.join(affected_by(index, rel)[:5])}; tests: {', '.join(tests_for(index, rel)[:3])}"})
    kept, used = [], 0
    for item in items:
        cost = tokens(item["text"])
        if used + cost > budget_tokens:
            continue
        kept.append(item)
        used += cost
    return {"vuln_class": group["vuln_class"], "stage_id": group["stage_id"], "artifact_type": artifact, "items": kept,
            "evidence_ids": [i["id"] for i in kept], "tokens": used, "dropped": len(items) - len(kept)}

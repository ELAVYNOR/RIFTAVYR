"""One bounded, restart-safe continuous cycle: recover, measure, protect, learn, evolve, evaluate, report."""

from __future__ import annotations

import fcntl
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from ai.router import ModelRouter
from continuous import dataset, evaluate, release
from evolution.ledger import Ledger
from evolution.pipeline import evolve
from evolution.validator import Runner, guard_runner
from memory.store import MemoryStore

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, at REAL NOT NULL, data_hash TEXT NOT NULL,"
    " code_hash TEXT NOT NULL, healthy INTEGER NOT NULL, metrics_json TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS cycles (id INTEGER PRIMARY KEY, at REAL NOT NULL, status TEXT NOT NULL,"
    " evolved INTEGER NOT NULL DEFAULT 0, report_json TEXT NOT NULL DEFAULT '{}')",
)


def sql(db: Path, text: str, args: tuple = ()) -> list[tuple]:
    db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db, timeout=30)) as conn, conn:
        for stmt in SCHEMA:
            conn.execute(stmt)
        return conn.execute(text, args).fetchall()


def code_hash(root: Path) -> str:
    digest = hashlib.sha256()
    paths = sorted([*(root / "python").rglob("*.py"), *root.glob("*.go"), *(root / "internal").rglob("*.go")])
    for path in paths:
        digest.update(path.relative_to(root).as_posix().encode() + path.read_bytes())
    return digest.hexdigest()


def monitor(root: Path, db: Path, runner: Runner) -> dict[str, Any]:
    cfg, inputs = evaluate.config(root), evaluate.build_inputs(root)
    current, stable = evaluate.measure(root, inputs, runner, cfg["seeds"][:1])
    rows = sql(db, "SELECT metrics_json FROM snapshots WHERE data_hash=? AND healthy=1 ORDER BY id DESC LIMIT 1", (inputs["data_hash"],))
    problems = evaluate.regressions(json.loads(rows[0][0]), current, cfg["max_resource_ratio"]) if rows else []
    sql(db, "INSERT INTO snapshots (at, data_hash, code_hash, healthy, metrics_json) VALUES (?,?,?,?,?)",
        (time.time(), inputs["data_hash"], code_hash(root), int(not problems), json.dumps(current)))
    result = {"data_hash": inputs["data_hash"], "regressions": problems, "metrics": evaluate.public(current), "rollback": None}
    if problems:
        MemoryStore(db).remember("failure_pattern", "performance regression: " + "; ".join(problems)[:800], confidence=0.9,
                                 provenance={"code_hash": code_hash(root)})
        active = [r for r in release.history(db) if r["status"] == "active"]
        healthy_at = sql(db, "SELECT at FROM snapshots WHERE data_hash=? AND healthy=1 ORDER BY id DESC LIMIT 1", (inputs["data_hash"],))
        if active and healthy_at and active[-1]["created_at"] > healthy_at[0][0]:
            result["rollback"] = release.rollback(root, db, "; ".join(problems)[:500])
            restored, _ = evaluate.measure(root, inputs, runner, cfg["seeds"][:1])
            result["restored_verified"] = not evaluate.regressions(json.loads(rows[0][0]), restored, cfg["max_resource_ratio"])
    return result


def trigger(db: Path, cfg: dict[str, Any], data_hash: str, regressed: bool) -> str:
    if regressed:
        return "performance"
    rows = sql(db, "SELECT at, report_json FROM cycles WHERE evolved=1 ORDER BY id DESC LIMIT 1")
    if not rows:
        return "first_run"
    if json.loads(rows[0][1]).get("data_hash") != data_hash:
        return "new_evidence"
    return "schedule" if time.time() - rows[0][0] >= cfg["evolve_every_hours"] * 3600 else ""


def cycle(root: Path, main_db: Path, intel_db: Path, failed: set[str], inbox: Path | None = None,
          runner: Runner | None = None) -> dict[str, Any]:
    if (root / "state" / "KILL").exists():
        raise RuntimeError("kill switch engaged")
    cfg = evaluate.config(root)
    guard = root / "bin" / "raee-guard"
    runner = runner or guard_runner(guard)
    (root / "state").mkdir(exist_ok=True)
    with open(root / "state" / "continuous.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("another continuous cycle is running") from exc
        sql(intel_db, "UPDATE cycles SET status='interrupted' WHERE status='running'")
        count = sql(intel_db, "SELECT COUNT(*) FROM cycles WHERE at > ?", (time.time() - 86400,))[0][0]
        if count >= cfg["max_cycles_per_day"]:
            raise RuntimeError("daily cycle budget used")
        sql(intel_db, "INSERT INTO cycles (at, status) VALUES (?, 'running')", (time.time(),))
        number = sql(intel_db, "SELECT MAX(id) FROM cycles")[0][0]
        report: dict[str, Any] = {"cycle": number, "recovered": release.recover(root, intel_db)}
        evolved = 0
        status = "failed"
        try:
            if inbox is not None:
                report["dataset_import"] = dataset.import_inbox(root, inbox)
            health = monitor(root, intel_db, runner)
            report.update(data_hash=health["data_hash"], health=health)
            why = trigger(intel_db, cfg, health["data_hash"], bool(health["regressions"]))
            report["trigger"] = why
            if why and cfg["evolve_enabled"]:
                with ModelRouter(root, usage_db=intel_db) as router:
                    outcome = evolve(root, main_db, intel_db, failed, guard, router, runner)
                evolved = 1
                report["evolution"] = outcome
                ledger = Ledger(intel_db)
                report["evaluations"] = []
                for cid in outcome["accepted"]:
                    result = evaluate.evaluate_candidate(root, cid, ledger.get(cid), runner)
                    report["evaluations"].append({k: result[k] for k in ("candidate_id", "verdict", "reasons", "gains")})
                    learn(intel_db, ledger.get(cid), result)
            memory = MemoryStore(intel_db)
            report["memory"] = {"stale": memory.age(), "consolidated": memory.consolidate()}
            status = "completed"
        except Exception as exc:  # noqa: BLE001
            report["error"] = f"{type(exc).__name__}: {exc}"[:600]
        report["status"] = status
        sql(intel_db, "UPDATE cycles SET status=?, evolved=?, report_json=? WHERE id=?", (status, evolved, json.dumps(report), number))
        out = root / "reports" / f"continuous-{number:06d}.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        return report


def learn(db: Path, record: dict[str, Any], result: dict[str, Any]) -> None:
    ok = result["verdict"] == "improved"
    if result["verdict"] == "insufficient_evidence":
        return
    MemoryStore(db).remember(
        "improvement_outcome",
        f"{record['spec']['kind']} {record['strategy']} {record['spec']['target']} benchmark {result['verdict']} "
        f"{'; '.join(result['reasons'])}"[:1000],
        confidence=0.85, provenance={"strategy": record["strategy"], "success": ok, "candidate_id": result["candidate_id"]})


def scorecard(root: Path, db: Path) -> dict[str, Any]:
    ledger = Ledger(db).history(10_000)
    releases = release.history(db)
    evaluations = [json.loads(p.read_text(encoding="utf-8")) for p in (root / "state" / "evaluations").glob("*.json")]
    snaps = sql(db, "SELECT data_hash, metrics_json, at FROM snapshots WHERE healthy=1 ORDER BY id")
    trend = None
    if snaps:
        same = [json.loads(m) for h, m, _ in snaps if h == snaps[-1][0]]
        if len(same) > 1:
            trend = {}
            for key in ("diagnosis_accuracy", "retrieval_precision"):
                trend[key] = None if same[0][key] is None else same[-1][key] - same[0][key]
            for key in ("recall", "precision", "fpr"):
                a, b = same[0]["groups"]["holdout"][key], same[-1]["groups"]["holdout"][key]
                trend[key] = None if a is None or b is None else b - a
    total = len(ledger)
    with ModelRouter(root, usage_db=db) as router:
        model_usage = router.ledger.compare_providers()
    return {
        "candidates": total,
        "validation_success_rate": evaluate.rate(sum(c["status"] == "accepted" for c in ledger), total),
        "improvement_acceptance_rate": evaluate.rate(sum(e["verdict"] == "improved" for e in evaluations), len(evaluations)),
        "releases": len(releases),
        "rollback_rate": evaluate.rate(sum(r["status"] == "rolled_back" for r in releases), len(releases)),
        "regression_events": sql(db, "SELECT COUNT(*) FROM snapshots WHERE healthy=0")[0][0],
        "latest_metrics": evaluate.public(json.loads(snaps[-1][1])) if snaps else None,
        "trend_on_same_data": trend,
        "model_usage": model_usage,
        "dataset": dataset.describe(root),
    }

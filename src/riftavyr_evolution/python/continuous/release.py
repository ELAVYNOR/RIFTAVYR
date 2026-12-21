"""Human-approved, journaled releases of evaluated candidates, with verified rollback."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from continuous.evaluate import manifest_hash
from evolution import patchset
from evolution.ledger import Ledger
from memory.store import MemoryStore

GRADER = ("python/evaluation/", "python/ingest/ground_truth_matcher.py")


class ReleaseError(RuntimeError):
    pass


def query(db: Path, sql: str, args: tuple = ()) -> list[tuple]:
    db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db, timeout=30)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS releases (release_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL,"
                     " status TEXT NOT NULL, approver TEXT NOT NULL, reason TEXT NOT NULL, files_json TEXT NOT NULL,"
                     " created_at REAL NOT NULL)")
        return conn.execute(sql, args).fetchall()


def history(db: Path) -> list[dict[str, Any]]:
    rows = query(db, "SELECT release_id, candidate_id, status, approver, reason, files_json, created_at FROM releases ORDER BY created_at")
    versions: dict[str, int] = {}
    out = []
    for rid, cid, status, approver, reason, files, at in rows:
        paths = [f["path"] for f in json.loads(files)]
        if status == "active":
            for path in paths:
                versions[path] = versions.get(path, 0) + 1
        out.append({"release_id": rid, "candidate_id": cid, "status": status, "approver": approver, "reason": reason,
                    "files": paths, "component_versions": {p: versions.get(p, 0) for p in paths}, "created_at": at})
    return out


def _digest(path: Path) -> str:
    return patchset.sha(path.read_bytes()) if path.is_file() else ""


def _put(source: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".qrel")
    shutil.copy2(source, tmp)
    os.replace(tmp, dest)


def _journal(folder: Path, data: dict[str, Any]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    tmp = folder / "journal.tmp"
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, folder / "journal.json")


def _restore(root: Path, folder: Path, files: list[dict[str, Any]]) -> None:
    for entry in files:
        live = root / entry["path"]
        if entry["created"]:
            live.unlink(missing_ok=True)
            if _digest(live) != entry["before_sha256"]:
                raise ReleaseError(f"restore verification failed for {entry['path']}")
        else:
            _put(folder / "before" / entry["path"], live)
            if _digest(live) != entry["before_sha256"]:
                raise ReleaseError(f"restore verification failed for {entry['path']}")


def recover(root: Path, db: Path) -> list[str]:
    done = []
    for path in sorted((root / "releases" / "code").glob("*/journal.json")) if (root / "releases" / "code").is_dir() else []:
        journal = json.loads(path.read_text(encoding="utf-8"))
        if journal["state"] not in ("applying", "rolling_back"):
            continue
        _restore(root, path.parent, journal["files"])
        status = "aborted" if journal["state"] == "applying" else "rolled_back"
        _journal(path.parent, {**journal, "state": status})
        query(db, "UPDATE releases SET status=? WHERE release_id=?", (status, journal["release_id"]))
        done.append(journal["release_id"])
    return done


def promote(root: Path, db: Path, cid: str, approver: str) -> dict[str, Any]:
    if (root / "state" / "KILL").exists():
        raise ReleaseError("kill switch engaged")
    if not approver.strip():
        raise ReleaseError("a human approver is required (--approved-by)")
    record = Ledger(db).get(cid)
    report_path = root / "state" / "evaluations" / f"{cid}.json"
    if "manifest" not in record or not report_path.is_file():
        raise ReleaseError("candidate must be validated and evaluated first")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report["verdict"] != "improved" or report["manifest_hash"] != manifest_hash(record["manifest"]):
        raise ReleaseError(f"not releasable: verdict {report['verdict']} {report['reasons']}")
    if not record.get("validation", {}).get("accepted"):
        raise ReleaseError("candidate did not pass validation")
    files = record["manifest"]["files"]
    source = root / "workspaces" / "candidates" / cid / "candidate"
    for entry in files:
        rel = entry["path"]
        if rel.startswith(GRADER):
            raise ReleaseError(f"{rel} changes the grader; merge it manually after review")
        patchset.check_path(root, rel, "create" if entry["created"] else "write")
        if _digest(root / rel) != entry["before_sha256"]:
            raise ReleaseError(f"live source changed since the candidate was built: {rel}")
        if _digest(source / rel) != entry["after_sha256"]:
            raise ReleaseError(f"candidate artifact was modified: {rel}")
    rid = "rel_" + hashlib.sha256(f"{cid}{time.time_ns()}".encode()).hexdigest()[:16]
    folder = root / "releases" / "code" / rid
    for entry in files:
        if not entry["created"]:
            _put(root / entry["path"], folder / "before" / entry["path"])
        _put(source / entry["path"], folder / "after" / entry["path"])
    journal = {"release_id": rid, "candidate_id": cid, "state": "applying", "files": files}
    _journal(folder, journal)
    query(db, "INSERT INTO releases VALUES (?,?,?,?,?,?,?)", (rid, cid, "applying", approver, "", json.dumps(files), time.time()))
    try:
        for entry in files:
            _put(folder / "after" / entry["path"], root / entry["path"])
    except OSError:
        recover(root, db)
        raise
    _journal(folder, {**journal, "state": "active"})
    query(db, "UPDATE releases SET status='active' WHERE release_id=?", (rid,))
    MemoryStore(db).remember("improvement_outcome", f"released {record['spec']['kind']} {record['strategy']} {record['spec']['target']} {cid}",
                             confidence=0.9, provenance={"strategy": record["strategy"], "success": True, "release_id": rid})
    return {"release_id": rid, "files": [f["path"] for f in files],
            "rebuild_required": any(f["path"].endswith((".go", "go.mod")) for f in files)}


def rollback(root: Path, db: Path, reason: str, release_id: str = "") -> dict[str, Any]:
    active = [r for r in history(db) if r["status"] == "active"]
    if not active:
        raise ReleaseError("no active release to roll back")
    latest = active[-1]
    if release_id and release_id != latest["release_id"]:
        raise ReleaseError(f"only the latest release can be rolled back: {latest['release_id']}")
    rid = latest["release_id"]
    folder = root / "releases" / "code" / rid
    journal = json.loads((folder / "journal.json").read_text(encoding="utf-8"))
    for entry in journal["files"]:
        if _digest(root / entry["path"]) != entry["after_sha256"]:
            raise ReleaseError(f"{entry['path']} was edited after release; restore it manually from {folder / 'before'}")
    _journal(folder, {**journal, "state": "rolling_back"})
    _restore(root, folder, journal["files"])
    _journal(folder, {**journal, "state": "rolled_back", "reason": reason})
    query(db, "UPDATE releases SET status='rolled_back', reason=? WHERE release_id=?", (reason, rid))
    record = Ledger(db).get(latest["candidate_id"])
    MemoryStore(db).remember("improvement_outcome", f"rolled back {rid} {latest['candidate_id']} because {reason}"[:1000], confidence=0.9,
                             provenance={"strategy": record.get("strategy", ""), "success": False, "release_id": rid})
    return {"release_id": rid, "restored": latest["files"], "verified": True}

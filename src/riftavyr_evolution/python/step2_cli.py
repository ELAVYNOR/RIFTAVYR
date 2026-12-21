#!/usr/bin/env python3
"""Step 2 entry point. Prints one JSON document."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from runtime_paths import project_paths, runtime_file  # noqa: E402

from ai.router import ModelRouter  # noqa: E402
from config_contract import load_contract  # noqa: E402
from context.assembler import load_root_causes  # noqa: E402
from context.code_index import build_index, save_index  # noqa: E402
from evaluation import intel_bench  # noqa: E402
from memory.store import MemoryStore  # noqa: E402
from reasoning.ai_reasoner import reason_over  # noqa: E402
from reasoning.planner import build_plan, write_plan  # noqa: E402
from reasoning.self_assessment import assess  # noqa: E402


def _paths(root: Path, db: str | None) -> tuple[Path, Path]:
    contract = load_contract(root)["runtime"]
    main_db = runtime_file(db) if db else root / contract["state_dir"] / contract["db_filename"]
    return main_db, root / contract["state_dir"] / "intelligence.db"


def run_all(root: Path, db: str | None, failed: set[str]) -> dict:
    main_db, intel_db = _paths(root, db)
    memory = MemoryStore(intel_db)
    router = ModelRouter(root, usage_db=intel_db)
    try:
        index = build_index(root)
        save_index(root, index)
        rows = load_root_causes(main_db) if main_db.is_file() else []
        analyses = reason_over(root, main_db, rows, router, memory, index) if rows else []
        assessment = assess(root, index, analyses, memory)
        plan = build_plan(root, assessment, analyses, memory, router, failed)
        plan_path = write_plan(root, plan)
        memory.age()
        consolidated = memory.consolidate()
        return {"analyses": analyses, "assessment": {k: assessment[k] for k in ("status_counts", "opportunities", "deferred_high_uncertainty")},
                "plan_id": plan["plan_id"], "plan_path": str(plan_path), "plan": plan, "memory": memory.stats(), "consolidated": consolidated,
                "model_usage": router.ledger.compare_providers(), "config_fingerprint": load_contract(root)["fingerprint"]}
    finally:
        router.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["index", "reason", "assess", "plan", "bench", "run", "memory-search", "memory-maintain"])
    parser.add_argument("--root", required=True)
    parser.add_argument("--db")
    parser.add_argument("--query", default="")
    parser.add_argument("--failed", default="[]", help="JSON list of failed hypothesis ids")
    args = parser.parse_args()
    root = project_paths(args.root)
    failed = set(json.loads(args.failed))
    main_db, intel_db = _paths(root, args.db)
    if args.command == "index":
        index = build_index(root)
        out = {"path": str(save_index(root, index)), "files": len(index["files"]), "root_hash": index["root_hash"], "edges": sum(len(v) for v in index["call_graph"].values())}
    elif args.command == "bench":
        out = intel_bench.run(root)
        out["path"] = str(intel_bench.write(root, out))
    elif args.command == "memory-search":
        out = {"results": MemoryStore(intel_db).search(args.query, limit=10)}
    elif args.command == "memory-maintain":
        memory = MemoryStore(intel_db)
        out = {"stale": memory.age(), "consolidated": memory.consolidate(), "stats": memory.stats()}
    else:
        out = run_all(root, args.db, failed)
        if args.command == "reason":
            out = {"analyses": out["analyses"], "model_usage": out["model_usage"]}
        elif args.command == "assess":
            out = {"assessment": out["assessment"]}
    print(json.dumps(out, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

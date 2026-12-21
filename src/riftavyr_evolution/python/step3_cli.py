#!/usr/bin/env python3
"""Step 3 entry point. Prints one JSON document."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from runtime_paths import project_paths, runtime_file  # noqa: E402

from config_contract import load_contract  # noqa: E402
from context.code_index import build_index  # noqa: E402
from evolution import source_intel  # noqa: E402
from evolution.ledger import Ledger  # noqa: E402
from evolution.pipeline import evolve  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["evolve", "evolve-history", "source-map"])
    parser.add_argument("--root", required=True)
    parser.add_argument("--db")
    parser.add_argument("--query", default="")
    parser.add_argument("--failed", default="[]")
    args = parser.parse_args()
    root = project_paths(args.root)
    contract = load_contract(root)["runtime"]
    state = root / contract["state_dir"]
    main_db = runtime_file(args.db) if args.db else state / contract["db_filename"]
    intel_db = state / "intelligence.db"
    if args.command == "evolve":
        out = evolve(root, main_db, intel_db, set(json.loads(args.failed)), root / "bin" / "qaee-guard")
    elif args.command == "evolve-history":
        ledger = Ledger(intel_db)
        out = {"candidate": ledger.get(args.query)} if args.query else {"candidates": ledger.history()}
    else:
        index = build_index(root)
        out = {"entry_points": source_intel.entry_points(root, index),
               "unused_dependencies": source_intel.unused_dependencies(root, index), "root_hash": index["root_hash"]}
    print(json.dumps(out, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

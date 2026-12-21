#!/usr/bin/env python3
"""Step 4 entry point. Prints one JSON document."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from runtime_paths import project_paths, runtime_file  # noqa: E402

from config_contract import load_contract  # noqa: E402
from continuous import dataset, engine, evaluate, release  # noqa: E402
from evolution.ledger import Ledger  # noqa: E402
from evolution.validator import guard_runner  # noqa: E402

COMMANDS = ["dataset-import", "evaluate", "code-release", "code-rollback", "releases", "monitor", "continuous", "scorecard"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("--root", required=True)
    parser.add_argument("--db")
    parser.add_argument("--candidate", default="")
    parser.add_argument("--approver", default="")
    parser.add_argument("--release", default="")
    parser.add_argument("--inbox", default="")
    parser.add_argument("--failed", default="[]")
    args = parser.parse_args()
    root = project_paths(args.root)
    contract = load_contract(root)["runtime"]
    state = root / contract["state_dir"]
    main_db = runtime_file(args.db) if args.db else state / contract["db_filename"]
    db = state / "intelligence.db"
    runner = guard_runner(root / "bin" / "qaee-guard")
    inbox = runtime_file(args.inbox) if args.inbox else None
    if args.command == "dataset-import":
        out = dataset.import_inbox(root, inbox or state / "inbox")
    elif args.command == "evaluate":
        if not args.candidate:
            parser.error("--candidate is required")
        ledger = Ledger(db)
        record = ledger.get(args.candidate)
        out = evaluate.evaluate_candidate(root, args.candidate, record, runner)
        engine.learn(db, record, out)
    elif args.command == "code-release":
        engine.monitor(root, db, runner)
        out = release.promote(root, db, args.candidate, args.approver)
        out["health"] = engine.monitor(root, db, runner)
    elif args.command == "code-rollback":
        out = release.rollback(root, db, f"manual rollback by {args.approver or 'operator'}", args.release)
    elif args.command == "releases":
        out = {"releases": release.history(db)}
    elif args.command == "monitor":
        out = engine.monitor(root, db, runner)
    elif args.command == "continuous":
        out = engine.cycle(root, main_db, db, set(json.loads(args.failed)), inbox or state / "inbox")
    else:
        out = engine.scorecard(root, db)
    print(json.dumps(out, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

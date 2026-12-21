"""python -m security_analyzer.final_audit <scan_id> [--output-root output] [--junit-summary FILE]"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from security_analyzer.final_audit.runner import run_final_audit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="riftavyr-final-audit")
    parser.add_argument("scan_id")
    parser.add_argument("--output-root", default="output")
    parser.add_argument("--test-summary", help="JSON file {passed, failed, skipped, errors} from the test run")
    args = parser.parse_args(argv)
    tests = json.loads(Path(args.test_summary).read_text()) if args.test_summary else None
    result = run_final_audit(args.scan_id, project_root=Path.cwd(), output_root=args.output_root,
                             test_results=tests)
    print(json.dumps(result["verdict"], indent=2))
    return 0 if result["verdict"]["production_ready"] else 1


if __name__ == "__main__":
    sys.exit(main())

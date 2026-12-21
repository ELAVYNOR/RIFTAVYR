#!/usr/bin/env python3
"""Validate and submit one ground-truth-v1 document to an evidence inbox."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from continuous import dataset  # noqa: E402
from ingest.result_ingestor import load_strict_json  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: submit_truth.py <inbox> <truth.json>", file=sys.stderr)
        return 2
    try:
        path = Path(argv[2])
        if path.is_symlink() or not path.is_file():
            raise ValueError("truth input must be a regular file")
        truth = load_strict_json(path.read_bytes())
        written = dataset.submit_truth(Path(argv[1]), truth)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"written": str(written)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

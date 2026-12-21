"""Versioned real-world benchmark dataset built from analyzer results plus operator ground truth."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from ingest.result_ingestor import load_strict_json, normalize_ground_truth, normalize_scan_result

SPLITS = ("train", "validation", "holdout")
SAFE_TARGET_ID = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")


def split_for(target_id: str) -> str:
    bucket = int(hashlib.sha256(target_id.encode()).hexdigest(), 16) % 10
    return "train" if bucket < 6 else "validation" if bucket < 8 else "holdout"


def import_inbox(root: Path, inbox: Path) -> dict[str, Any]:
    added, ungraded, rejected = 0, 0, []
    for path in sorted(inbox.glob("*.json")) if inbox.is_dir() else []:
        try:
            if path.is_symlink() or path.stat().st_size > 1 << 20:
                raise ValueError("unsafe file")
            scan = load_strict_json(path.read_bytes())
            target = normalize_scan_result(scan)["target_id"]
            truth_path = inbox / "truth" / f"{target}.json"
            if truth_path.is_symlink() or not truth_path.is_file():
                ungraded += 1
                continue
            truth = load_strict_json(truth_path.read_bytes())
            if normalize_ground_truth(truth)["target_id"] != target:
                raise ValueError("ground truth belongs to another target")
            body = json.dumps({"scan": scan, "truth": truth, "provenance": {"source": path.name, "real": True}}, sort_keys=True)
            case_id = hashlib.sha256(json.dumps([scan, truth], sort_keys=True).encode()).hexdigest()[:24]
            out = root / "state" / "datasets" / split_for(target) / f"{case_id}.json"
            if out.exists():
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            tmp = out.with_suffix(".tmp")
            tmp.write_text(body, encoding="utf-8")
            os.replace(tmp, out)
            added += 1
        except (ValueError, OSError, KeyError) as exc:
            rejected.append(f"{path.name}: {str(exc)[:160]}")
    return {"added": added, "ungraded": ungraded, "rejected": rejected[:20], **describe(root)}


def load(root: Path, limit: int) -> list[dict[str, Any]]:
    cases = []
    for split in SPLITS:
        for path in sorted((root / "state" / "datasets" / split).glob("*.json"))[:limit]:
            data = json.loads(path.read_text(encoding="utf-8"))
            cases.append({"id": path.stem, "split": split, "scan": data["scan"], "truth": data["truth"], "real": True})
    return cases


def describe(root: Path) -> dict[str, Any]:
    cases = load(root, 100_000)
    digest = hashlib.sha256("".join(sorted(c["id"] for c in cases)).encode()).hexdigest()
    return {"dataset_hash": digest, "counts": {s: sum(c["split"] == s for c in cases) for s in SPLITS}}


def submit_truth(inbox: Path, truth: dict[str, Any]) -> Path:
    normalized = normalize_ground_truth(truth)
    target = normalized["target_id"]
    if not isinstance(target, str) or not SAFE_TARGET_ID.fullmatch(target):
        raise ValueError("invalid target id")
    inbox = Path(inbox)
    if inbox.is_symlink():
        raise ValueError("inbox must not be a symlink")
    inbox.mkdir(parents=True, exist_ok=True)
    if inbox.is_symlink():
        raise ValueError("inbox must not be a symlink")
    inbox_root = inbox.resolve()
    truth_dir = inbox / "truth"
    if truth_dir.is_symlink():
        raise ValueError("truth directory must not be a symlink")
    truth_dir.mkdir(exist_ok=True)
    if truth_dir.is_symlink() or not truth_dir.resolve().is_relative_to(inbox_root):
        raise ValueError("truth directory must remain inside the inbox")
    out = truth_dir / f"{target}.json"
    if out.is_symlink():
        raise ValueError("unsafe truth path")

    fd, temporary = tempfile.mkstemp(prefix=f".{target}.", suffix=".tmp", dir=truth_dir)
    temporary_path = Path(temporary)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(truth, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if out.is_symlink():
            raise ValueError("unsafe truth path")
        os.replace(temporary_path, out)
    finally:
        temporary_path.unlink(missing_ok=True)
    return out

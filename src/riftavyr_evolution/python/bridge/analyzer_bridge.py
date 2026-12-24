#!/usr/bin/env python3
"""Scope-limited bridge between R-AEE and the analyzer. It never imports the analyzer.

config/bridge.json keys: analyzer_dir, scan_command, artifact_dir, evidence_dir, and allowed_targets.
Commands:
  pull <target>            scan an exact allowlisted target and report the evidence it produced
  apply <approved.json>    copy recognized approved artifacts into the analyzer artifact directory
  status                   print bridge and analyzer status
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

CONFIG = ROOT / "config" / "bridge.json"
ARTIFACT_NAMES = frozenset({"rules", "families", "thresholds", "stage_order", "patches"})
ARTIFACT_SHAPES = {
    "rules": dict, "families": dict, "thresholds": dict, "stage_order": list, "patches": list,
}
SAFE_APPROVAL_ID = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")


def load_config() -> dict:
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    if not isinstance(cfg.get("analyzer_dir"), str) or not isinstance(cfg.get("scan_command"), list):
        raise ValueError("bridge config requires analyzer_dir and scan_command")
    allowed = cfg.get("allowed_targets", [])
    if not isinstance(allowed, list) or any(not isinstance(item, str) or not item for item in allowed):
        raise ValueError("allowed_targets must be a list of non-empty strings")
    cfg["analyzer_path"] = (ROOT / cfg["analyzer_dir"]).resolve()
    return cfg


def _sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def verify_approval(approved: dict, approval: dict, approvals_dir: Path | None = None) -> None:
    if not isinstance(approval, dict):
        raise ValueError("approval record must be an object")
    for key in ("approval_id", "artifact_hashes"):
        if not approval.get(key):
            raise ValueError(f"approval record missing {key}")
    approval_id = approval["approval_id"]
    if not isinstance(approval_id, str) or not SAFE_APPROVAL_ID.fullmatch(approval_id):
        raise ValueError("approval_id is invalid")
    if not isinstance(approval["approved_by"], str) or not approval["approved_by"].strip():
        raise ValueError("approval record missing approved_by")
    directory = approvals_dir or ROOT / "approvals"
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("approval directory is missing or unsafe")
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        directory_fd = os.open(directory, directory_flags)
    except OSError as exc:
        raise ValueError("approval directory is missing or unsafe") from exc
    try:
        try:
            file_fd = os.open(f"{approval_id}.json", file_flags, dir_fd=directory_fd)
        except OSError as exc:
            raise ValueError("approval is not persisted or is unsafe") from exc
        with os.fdopen(file_fd, "r", encoding="utf-8") as stored:
            info = os.fstat(stored.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1 << 20:
                raise ValueError("approval file is not a regular file or is too large")
            persisted = json.load(stored)
    finally:
        os.close(directory_fd)
    if _sha(persisted) != _sha(approval):
        raise ValueError("approval differs from persisted record")
    hashes = approval["artifact_hashes"]
    if not isinstance(hashes, dict) or set(hashes) != set(approved):
        raise ValueError("approval does not cover exactly the supplied artifacts")
    for name, value in approved.items():
        if name not in ARTIFACT_SHAPES:
            raise ValueError(f"unknown artifact name: {name}")
        if not isinstance(value, ARTIFACT_SHAPES[name]):
            raise ValueError(f"artifact {name} has the wrong shape")
        if hashes[name] != _sha(value):
            raise ValueError(f"artifact {name} hash does not match approval")


def apply_artifacts(
    approved: dict,
    cfg: dict | None = None,
    approval: dict | None = None,
    approvals_dir: Path | None = None,
) -> list[str]:
    """Write only approved artifact categories after verifying a persisted, hash-bound approval."""
    cfg = cfg or load_config()
    if not isinstance(approved, dict):
        raise ValueError("approved artifacts must be an object")
    unknown = set(approved) - ARTIFACT_NAMES
    if unknown:
        raise ValueError(f"unknown artifact names: {sorted(unknown)}")
    verify_approval(approved, approval, approvals_dir)
    analyzer_path = Path(cfg["analyzer_path"]).resolve()
    artifact_dir = cfg.get("artifact_dir", "raee_artifacts")
    if not isinstance(artifact_dir, str) or not artifact_dir:
        raise ValueError("artifact_dir must be a non-empty relative path")
    out = (analyzer_path / artifact_dir).resolve()
    if out == analyzer_path or analyzer_path not in out.parents:
        raise ValueError("artifact_dir must stay inside the analyzer directory")
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, value in approved.items():
        path = out / f"{name}.json"
        tmp = out / f".{name}.tmp"
        tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(path)
        written.append(str(path))
    return written


def target_allowed(target: str, cfg: dict) -> bool:
    allowed = cfg.get("allowed_targets", [])
    return isinstance(target, str) and isinstance(allowed, list) and target in allowed


def pull(target: str, cfg: dict | None = None, timeout: int = 3600) -> dict:
    """Run the analyzer. Its own evolution link writes the inbox and provenance files."""
    cfg = cfg or load_config()
    if not target_allowed(target, cfg):
        raise ValueError("target is not on the configured exact-match allowlist")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    base = cfg["analyzer_path"]
    if not base.is_dir():
        raise FileNotFoundError(f"analyzer directory does not exist: {base}")
    command = cfg["scan_command"]
    if not command or any(not isinstance(item, str) for item in command):
        raise ValueError("scan_command must be a non-empty list of strings")
    artifacts = base / cfg.get("evidence_dir", "QR upgradation")
    before = set((artifacts / "provenance").glob("*.json"))
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(base), str(base / "src"), str(ROOT.parent), env.get("PYTHONPATH", "")]))
    env["RIFTAVYR_PROJECT_ROOT"] = str(base)
    proc = subprocess.run([*command, target], cwd=base, env=env, capture_output=True, text=True, timeout=timeout)
    new = sorted(set((artifacts / "provenance").glob("*.json")) - before)
    if not new:
        raise RuntimeError(f"analyzer exited {proc.returncode} without evidence: {proc.stderr[-500:]}")
    return {
        "exit_code": proc.returncode,
        "inbox": str(artifacts / "state" / "inbox"),
        "executions": [json.loads(path.read_text(encoding="utf-8")) for path in new],
    }


def analyzer_runnable(cfg: dict) -> tuple[bool, str]:
    base = cfg["analyzer_path"]
    if not base.is_dir():
        return False, "analyzer directory missing"
    command = cfg.get("scan_command")
    if not isinstance(command, list) or not command or any(not isinstance(item, str) for item in command):
        return False, "scan_command must be a non-empty list of strings"
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(base), str(base / "src"), env.get("PYTHONPATH", "")]))
    try:
        proc = subprocess.run([*command, "--help"], cwd=base, env=env, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return proc.returncode == 0, "" if proc.returncode == 0 else proc.stderr[-300:]


def status(cfg: dict | None = None) -> dict:
    cfg = cfg or load_config()
    runnable, reason = analyzer_runnable(cfg)
    return {
        "analyzer_dir": str(cfg["analyzer_path"]),
        "analyzer_found": cfg["analyzer_path"].is_dir(),
        "analyzer_runnable": runnable,
        "analyzer_problem": reason,
        "scan_command": cfg["scan_command"],
        "artifact_dir": cfg.get("artifact_dir", "raee_artifacts"),
        "allowed_targets": list(cfg.get("allowed_targets", [])),
        "target_policy": "exact_allowlist",
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    command = argv[1]
    if command == "pull" and len(argv) == 3:
        print(json.dumps(pull(argv[2])))
    elif command == "apply" and len(argv) == 3:
        bundle = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
        print(json.dumps(apply_artifacts(bundle.get("artifacts", {}), approval=bundle.get("approval"))))
    elif command == "status":
        print(json.dumps(status()))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

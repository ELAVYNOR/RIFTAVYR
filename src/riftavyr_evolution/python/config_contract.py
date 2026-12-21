#!/usr/bin/env python3
"""Single validated configuration contract over config/settings.py and config/settings.yml."""

from __future__ import annotations

import hashlib
import json
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTROL_KEYS = frozenset({
    "autonomy_mode", "executable_code_promotion", "allowed_directories", "allowed_tools",
    "max_cycles_per_day", "max_candidates_per_cycle", "max_disk_mb", "max_cpu_seconds",
    "max_memory_mb", "min_recall_gain", "precision_floor", "max_false_positive_rate",
    "regression_window", "cooldown_cycles", "interval_seconds", "kill_switch_file",
})


def _scalar(text: str):
    if text.startswith("[") and text.endswith("]"):
        return [item.strip() for item in text[1:-1].split(",") if item.strip()]
    if text in ("true", "false"):
        return text == "true"
    for cast in (int, float):
        try:
            return cast(text)
        except ValueError:
            pass
    return text


def load_control(path: Path) -> dict:
    values: dict = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        key, sep, value = line.partition(":")
        key = key.strip()
        if not sep or key not in CONTROL_KEYS or key in values:
            raise ValueError(f"invalid or duplicate setting: {key}")
        values[key] = _scalar(value.strip())
    return values


def load_contract(root: Path = ROOT) -> dict:
    runtime = runpy.run_path(str(root / "config" / "settings.py"))["export_validated_config"]()
    control = load_control(root / "config" / "settings.yml")
    ai = json.loads((root / "config" / "ai.json").read_text(encoding="utf-8"))
    body = {"runtime": runtime, "control": control, "ai": {k: v for k, v in ai.items() if k != "providers"},
            "ai_providers": sorted(ai["providers"])}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return {**body, "fingerprint": hashlib.sha256(encoded).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(load_contract(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT), sort_keys=True))

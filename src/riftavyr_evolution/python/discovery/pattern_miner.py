"""Deterministic pattern mining over SHA-256-verified training observations.

Enforces:
- Strict train/holdout split separation (raises DataLeakageError if holdout rows enter selection).
- SHA-256 integrity re-verification before trusting any observation.
- Separation of raw observations, derived metrics, and hypotheses.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import statistics
from pathlib import Path
from typing import Any


class DataLeakageError(RuntimeError):
    """Raised when held-out evaluation records are passed into pattern mining or candidate search."""


def assign_data_split(record_key: str, holdout_percent: int = 20) -> str:
    """Deterministically assign a record to 'train' or 'holdout' via SHA-256 bucketing."""
    if not (10 <= holdout_percent <= 50):
        raise ValueError("holdout_percent must be between 10 and 50")
    digest = hashlib.sha256(record_key.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big") % 100
    return "holdout" if bucket < holdout_percent else "train"


def compute_observation_hash(row: sqlite3.Row | dict[str, Any]) -> str:
    neg_str = "true" if bool(row["negative_evidence"]) else "false"
    canonical = (
        f"obs:v2|{row['id']}|{row['run_id']}|{row['timestamp']}|{row['component']}|"
        f"{row['operation']}|{int(row['duration_ms'])}|{row['status']}|"
        f"{int(row['heap_alloc_bytes'])}|{row['input_fingerprint']}|{row['output_fingerprint']}|"
        f"{row['environment']}|{row['strategy_id']}|{row['benchmark_id']}|"
        f"{neg_str}|{row['provenance_json']}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_verified_observations(
    db_path: str,
    holdout_percent: int = 20,
    split_filter: str | None = "train",
) -> tuple[list[dict[str, Any]], list[str], int]:
    """Load observations from SQLite in read-only mode, verify SHA-256 hashes, and partition train/holdout.

    Returns:
        (selected_observations, rejected_tampered_ids, holdout_excluded_count)
    """
    path_obj = Path(db_path).resolve()
    if not path_obj.exists():
        raise FileNotFoundError(f"SQLite database not found: {path_obj}")

    uri = f"file:{path_obj.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT id, run_id, timestamp, component, operation, duration_ms, status,
                   heap_alloc_bytes, input_fingerprint, output_fingerprint,
                   provenance_json, environment, strategy_id, benchmark_id,
                   negative_evidence, secrets_redacted, record_hash
            FROM observations
            ORDER BY timestamp ASC, id ASC
            """
        ).fetchall()
    finally:
        conn.close()

    selected: list[dict[str, Any]] = []
    tampered_ids: list[str] = []
    holdout_excluded = 0

    for row in rows:
        if compute_observation_hash(row) != row["record_hash"]:
            tampered_ids.append(row["id"])
            continue

        # The learner's own bookkeeping is not evidence; learning from it makes equal runs differ.
        if row["operation"] == "discover_and_generate" and row["status"] == "success":
            continue

        split = assign_data_split(row["id"], holdout_percent=holdout_percent)
        if split_filter is not None and split != split_filter:
            holdout_excluded += 1
            continue

        prov = json.loads(row["provenance_json"]) if row["provenance_json"] else {}
        selected.append(
            {
                "id": row["id"],
                "run_id": row["run_id"],
                "timestamp": row["timestamp"],
                "component": row["component"],
                "operation": row["operation"],
                "duration_ms": int(row["duration_ms"]),
                "status": row["status"],
                "heap_alloc_bytes": int(row["heap_alloc_bytes"]),
                "input_fingerprint": row["input_fingerprint"],
                "output_fingerprint": row["output_fingerprint"],
                "environment": row["environment"],
                "strategy_id": row["strategy_id"],
                "benchmark_id": row["benchmark_id"],
                "negative_evidence": bool(row["negative_evidence"]),
                "provenance": prov,
                "data_split": split,
            }
        )

    return selected, tampered_ids, holdout_excluded


def assert_no_holdout_leakage(observations: list[dict[str, Any]], holdout_percent: int = 20) -> None:
    """Verify zero holdout records exist in any dataset entering learning or candidate selection."""
    for obs in observations:
        if obs.get("data_split") == "holdout":
            raise DataLeakageError(f"Holdout record {obs.get('id')} leaked into training/selection input")
        obs_id = obs.get("id", "")
        if obs_id and assign_data_split(obs_id, holdout_percent=holdout_percent) == "holdout":
            raise DataLeakageError(f"Record {obs_id} belongs to holdout split and cannot be used for selection")


def mine_observation_patterns(
    observations: list[dict[str, Any]],
    min_support: int = 2,
    holdout_percent: int = 20,
) -> list[dict[str, Any]]:
    """Mine recurring behavioral patterns across (component, operation, strategy_id, environment)."""
    assert_no_holdout_leakage(observations, holdout_percent=holdout_percent)

    groups: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = {}
    for obs in observations:
        key = (
            obs.get("component", ""),
            obs.get("operation", ""),
            obs.get("strategy_id", "") or "unassigned",
            obs.get("benchmark_id", "") or "unassigned",
            obs.get("environment", "local"),
        )
        groups.setdefault(key, []).append(obs)

    patterns: list[dict[str, Any]] = []
    for (comp, op, strat_id, bench_id, env), items in sorted(groups.items()):
        total = len(items)
        if total < min_support:
            continue

        durations = [int(x["duration_ms"]) for x in items]
        failures = [x for x in items if x.get("status") in ("failed", "incomplete")]
        successes = [x for x in items if x.get("status") == "success"]
        mean_dur = round(statistics.fmean(durations), 3)
        max_dur = max(durations)
        failure_rate = round(len(failures) / total, 4)

        pattern_type = "stable_execution"
        if failure_rate >= 0.4:
            pattern_type = "recurring_failure_cluster"
        elif max_dur >= 40 and mean_dur >= 25.0:
            pattern_type = "elevated_latency_cluster"

        patterns.append(
            {
                "pattern_id": hashlib.sha256(f"pat|{comp}|{op}|{strat_id}|{bench_id}|{env}".encode()).hexdigest()[:16],
                "classification": "derived_metric",
                "pattern_type": pattern_type,
                "component": comp,
                "operation": op,
                "strategy_id": strat_id,
                "benchmark_id": bench_id,
                "environment": env,
                "support_count": total,
                "success_count": len(successes),
                "failure_count": len(failures),
                "failure_rate": failure_rate,
                "mean_duration_ms": mean_dur,
                "max_duration_ms": max_dur,
                "evidence_observation_ids": [x["id"] for x in items],
            }
        )

    return patterns

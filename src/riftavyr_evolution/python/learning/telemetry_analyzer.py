"""Read-only analytical helpers over versioned, sanitized SQLite telemetry records.

Design constraints:
- Never modifies active Go state or configuration.
- Opens SQLite in read-only mode (URI ?mode=ro) when reading directly.
- Re-verifies SHA-256 record hashes before trusting any row; tampered rows are
  rejected and counted rather than silently aggregated.
- Separates raw observations, negative evidence, and verified facts.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import statistics
from pathlib import Path
from typing import Any


def compute_observation_hash(
    obs_id: str,
    run_id: str,
    timestamp: str,
    component: str,
    operation: str,
    duration_ms: int,
    status: str,
    heap_alloc_bytes: int,
    input_fp: str,
    output_fp: str,
    environment: str,
    strategy_id: str,
    benchmark_id: str,
    negative_evidence: bool,
    provenance_json: str,
) -> str:
    neg_str = "true" if negative_evidence else "false"
    canonical = (
        f"obs:v2|{obs_id}|{run_id}|{timestamp}|{component}|{operation}|"
        f"{duration_ms}|{status}|{heap_alloc_bytes}|{input_fp}|{output_fp}|"
        f"{environment}|{strategy_id}|{benchmark_id}|{neg_str}|{provenance_json}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def analyze_sqlite_telemetry(db_path: str, run_id_filter: str | None = None) -> dict[str, Any]:
    """Read sanitized observations in read-only mode and produce cross-run analytics."""
    path_obj = Path(db_path).resolve()
    if not path_obj.exists():
        raise FileNotFoundError(f"SQLite database not found: {path_obj}")

    uri = f"file:{path_obj.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row

    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, run_id, timestamp, component, operation, duration_ms, status,
                   heap_alloc_bytes, input_fingerprint, output_fingerprint,
                   provenance_json, environment, strategy_id, benchmark_id,
                   negative_evidence, secrets_redacted, record_hash
            FROM observations
            ORDER BY timestamp ASC
            """
        )
        rows = cur.fetchall()
    finally:
        conn.close()

    verified_rows: list[dict[str, Any]] = []
    rejected_tampered_ids: list[str] = []

    for row in rows:
        neg_bool = bool(row["negative_evidence"])
        expected_hash = compute_observation_hash(
            row["id"],
            row["run_id"],
            row["timestamp"],
            row["component"],
            row["operation"],
            int(row["duration_ms"]),
            row["status"],
            int(row["heap_alloc_bytes"]),
            row["input_fingerprint"],
            row["output_fingerprint"],
            row["environment"],
            row["strategy_id"],
            row["benchmark_id"],
            neg_bool,
            row["provenance_json"],
        )
        if expected_hash != row["record_hash"]:
            rejected_tampered_ids.append(row["id"])
            continue

        verified_rows.append(
            {
                "id": row["id"],
                "run_id": row["run_id"],
                "component": row["component"],
                "operation": row["operation"],
                "duration_ms": int(row["duration_ms"]),
                "status": row["status"],
                "strategy_id": row["strategy_id"],
                "benchmark_id": row["benchmark_id"],
                "environment": row["environment"],
                "negative_evidence": neg_bool,
                "provenance": json.loads(row["provenance_json"]),
            }
        )

    durations = [r["duration_ms"] for r in verified_rows]
    distinct_runs = sorted({r["run_id"] for r in verified_rows})
    negative_records = [r for r in verified_rows if r["negative_evidence"]]
    successful_records = [r for r in verified_rows if r["status"] == "success"]

    by_strategy: dict[str, dict[str, int]] = {}
    for r in verified_rows:
        sid = r["strategy_id"] or "unassigned"
        bucket = by_strategy.setdefault(sid, {"total": 0, "success": 0, "negative_evidence": 0})
        bucket["total"] += 1
        if r["status"] == "success":
            bucket["success"] += 1
        if r["negative_evidence"]:
            bucket["negative_evidence"] += 1

    current_run_count = (
        sum(1 for r in verified_rows if r["run_id"] == run_id_filter)
        if run_id_filter
        else len(verified_rows)
    )

    return {
        "classification": "derived_metric",
        "total_verified_observations": len(verified_rows),
        "current_run_observations": current_run_count,
        "distinct_runs_observed": len(distinct_runs),
        "successful_count": len(successful_records),
        "negative_evidence_count": len(negative_records),
        "rejected_tampered_count": len(rejected_tampered_ids),
        "rejected_tampered_ids": rejected_tampered_ids,
        "mean_duration_ms": round(statistics.fmean(durations), 3) if durations else 0.0,
        "strategy_breakdown": by_strategy,
    }

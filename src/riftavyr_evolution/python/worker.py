"""Strict JSON-lines subprocess analytical worker for R-AEE.

Protocol rules:
- Accepts exactly one JSON object per line on stdin.
- Rejects duplicate JSON object keys, non-standard JSON constants (NaN, Infinity),
  unsupported protocol versions, oversized payloads, and unknown operations.
- Never imports or touches the sibling analyzer package.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from typing import Any

_PYTHON_DIR = Path(__file__).resolve().parent
_CONFIG_DIR = _PYTHON_DIR.parent / "config"
if str(_CONFIG_DIR) not in sys.path:
    sys.path.insert(0, str(_CONFIG_DIR))
if str(_PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(_PYTHON_DIR))

from discovery.capability_analyzer import analyze_capabilities  # noqa: E402
from discovery.coverage_analyzer import analyze_coverage  # noqa: E402
from discovery.failure_analyzer import analyze_failures  # noqa: E402
from discovery.opportunity_detector import detect_opportunities  # noqa: E402
from discovery.pattern_miner import load_verified_observations, mine_observation_patterns  # noqa: E402
from evaluation.benchmark import evaluate_manifest  # noqa: E402
from knowledge.knowledge_store import KnowledgeError, KnowledgeStore  # noqa: E402
from learning.telemetry_analyzer import analyze_sqlite_telemetry  # noqa: E402
from optimization.candidate_generator import STRATEGY_TEMPLATES, generate_candidate_strategies  # noqa: E402
from optimization.strategy_memory import build_strategy_memory  # noqa: E402
from reasoning.hypothesis_builder import build_hypotheses  # noqa: E402
from reasoning.root_cause_engine import coverage as diagnosis_coverage  # noqa: E402
from reasoning.root_cause_engine import diagnose_all  # noqa: E402
from settings import export_validated_config  # noqa: E402

PROTOCOL_VERSION = "1.0"
MAX_MESSAGE_BYTES = export_validated_config()["max_protocol_message_bytes"]
ALLOWED_REQUEST_KEYS = {"version", "request_id", "operation", "payload"}

DEFAULT_BENCHMARK_EXPECTATIONS: dict[str, list[str]] = {
    "bench_synthetic_v1": [
        "synthetic_probe_baseline",
        "synthetic_probe_timeout_edge",
        "synthetic_probe_boundary_check",
    ]
}

DEFAULT_REGISTERED_CAPABILITIES: list[dict[str, Any]] = [
    {"id": "strat_baseline_v1", "supported": True, "tool_available": True},
    {"id": "strat_aggressive_v1", "supported": True, "tool_available": True},
    {"id": "strat_adaptive_timeout_v1", "supported": True, "tool_available": True},
    {"id": "strat_fallback_retry_v1", "supported": True, "tool_available": True},
    {"id": "strat_bounded_concurrency_v1", "supported": True, "tool_available": True},
    {"id": "strat_fixture_partition_v1", "supported": True, "tool_available": True},
    {"id": "container_sandbox_isolation", "supported": False, "tool_available": False},
]


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        seen.add(key)
        obj[key] = value
    return obj


def _reject_non_standard_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {val!r}")


def _validate_no_nonfinite_floats(obj: Any) -> None:
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError("Non-finite float not allowed")
    if isinstance(obj, dict):
        for v in obj.values():
            _validate_no_nonfinite_floats(v)
    elif isinstance(obj, list):
        for item in obj:
            _validate_no_nonfinite_floats(item)


def parse_strict_request(raw_line: str) -> dict[str, Any]:
    raw_bytes = raw_line.encode("utf-8")
    if not raw_bytes.strip():
        raise ValueError("Empty request")
    if len(raw_bytes) > MAX_MESSAGE_BYTES:
        raise ValueError(f"Message exceeds max size ({len(raw_bytes)} > {MAX_MESSAGE_BYTES})")

    parsed = json.loads(
        raw_line,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_standard_constant,
    )
    if not isinstance(parsed, dict):
        raise ValueError("Top-level request must be a JSON object")
    _validate_no_nonfinite_floats(parsed)

    unknown = set(parsed.keys()) - ALLOWED_REQUEST_KEYS
    if unknown:
        raise ValueError(f"Unknown request fields: {sorted(unknown)}")

    missing = ALLOWED_REQUEST_KEYS - set(parsed.keys())
    if missing:
        raise ValueError(f"Missing required request fields: {sorted(missing)}")

    if parsed["version"] != PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol version: {parsed['version']!r}")
    if not isinstance(parsed["request_id"], str) or not parsed["request_id"].strip():
        raise ValueError("request_id must be a non-empty string")
    if not isinstance(parsed["operation"], str) or not parsed["operation"].strip():
        raise ValueError("operation must be a non-empty string")
    if not isinstance(parsed["payload"], dict):
        raise ValueError("payload must be a JSON object")

    return parsed


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    req_id = req["request_id"]
    op = req["operation"]
    payload = req["payload"]

    if op == "health_check":
        return {
            "version": PROTOCOL_VERSION,
            "request_id": req_id,
            "status": "ok",
            "result": {
                "worker_ready": True,
                "supported_operations": [
                    "health_check",
                    "analyze_observations",
                    "aggregate_knowledge",
                    "discover_and_generate",
                    "analyze_capabilities",
                    "evaluate_benchmark",
                    "knowledge_summary",
                    "reason_outcomes",
                ],
            },
        }

    if op in ("knowledge_summary", "reason_outcomes"):
        try:
            store = KnowledgeStore(_PYTHON_DIR.parent)
        except KnowledgeError as exc:
            return _error_response(req_id, "KNOWLEDGE_INVALID", str(exc))
        if op == "knowledge_summary":
            return {"version": PROTOCOL_VERSION, "request_id": req_id, "status": "ok", "result": store.summary()}
        outcomes = payload.get("outcomes")
        failed = payload.get("failed_hypothesis_ids", [])
        if not isinstance(outcomes, list) or not isinstance(failed, list):
            return _error_response(req_id, "INVALID_PAYLOAD", "outcomes and failed_hypothesis_ids must be lists")
        try:
            diagnoses = diagnose_all(outcomes, store, payload.get("scan"))
        except (KeyError, TypeError) as exc:
            return _error_response(req_id, "INVALID_PAYLOAD", f"malformed outcome: {exc}")
        return {"version": PROTOCOL_VERSION, "request_id": req_id, "status": "ok", "result": {
            "diagnoses": diagnoses, "coverage": diagnosis_coverage(diagnoses),
            "hypotheses": build_hypotheses(diagnoses, failed_ids=set(map(str, failed)))}}

    if op == "evaluate_benchmark":
        manifest_path = payload.get("manifest_path")
        candidate_path = payload.get("candidate_path")
        split = payload.get("split", "holdout")
        if not isinstance(manifest_path, str) or not isinstance(candidate_path, str):
            return _error_response(req_id, "INVALID_PAYLOAD", "manifest_path and candidate_path are required")
        if split not in ("train", "holdout", "all"):
            return _error_response(req_id, "INVALID_PAYLOAD", "split must be train, holdout, or all")
        result = evaluate_manifest(manifest_path, candidate_path, split=split)
        return {
            "version": PROTOCOL_VERSION,
            "request_id": req_id,
            "status": "ok",
            "result": result,
        }

    if op in ("analyze_observations", "aggregate_knowledge"):
        db_path = payload.get("db_path")
        if not isinstance(db_path, str) or not db_path.strip():
            return _error_response(req_id, "INVALID_PAYLOAD", "db_path is required")
        run_id_filter = payload.get("run_id")
        if run_id_filter is not None and not isinstance(run_id_filter, str):
            return _error_response(req_id, "INVALID_PAYLOAD", "run_id must be a string")

        analytics = analyze_sqlite_telemetry(db_path, run_id_filter=run_id_filter)
        return {
            "version": PROTOCOL_VERSION,
            "request_id": req_id,
            "status": "ok",
            "result": analytics,
        }

    if op in ("discover_and_generate", "analyze_capabilities"):
        db_path = payload.get("db_path")
        if not isinstance(db_path, str) or not db_path.strip():
            return _error_response(req_id, "INVALID_PAYLOAD", "db_path is required")

        seed = int(payload.get("seed", 42))
        min_samples = int(payload.get("min_evidence_sample_size", 3))
        max_candidates = int(payload.get("max_candidates_per_run", 4))
        max_evals = int(payload.get("max_search_evaluations", 24))
        max_params = int(payload.get("max_strategy_parameters", 6))
        holdout_pct = int(payload.get("holdout_split_percent", 20))

        train_obs, tampered_ids, holdout_excluded = load_verified_observations(
            db_path, holdout_percent=holdout_pct, split_filter="train"
        )
        patterns = mine_observation_patterns(train_obs, min_support=2, holdout_percent=holdout_pct)
        failures = analyze_failures(train_obs, holdout_percent=holdout_pct)
        coverage = analyze_coverage(train_obs, DEFAULT_BENCHMARK_EXPECTATIONS, holdout_percent=holdout_pct)
        capabilities = analyze_capabilities(train_obs, DEFAULT_REGISTERED_CAPABILITIES, holdout_percent=holdout_pct)

        known_ids = [t["strategy_id"] for t in STRATEGY_TEMPLATES.values()] + [
            "strat_baseline_v1",
            "strat_aggressive_v1",
        ]
        strat_mem = build_strategy_memory(
            train_obs, known_strategy_ids=known_ids, min_sample_size=min_samples, holdout_percent=holdout_pct
        )

        opp_report = detect_opportunities(
            patterns=patterns,
            failure_clusters=failures,
            coverage_reports=coverage,
            capability_reports=capabilities,
            total_train_observations=len(train_obs),
            min_sample_size=min_samples,
        )

        candidates: list[dict[str, Any]] = []
        if op == "discover_and_generate" and not opp_report["abstained"]:
            candidates = generate_candidate_strategies(
                observations=train_obs,
                opportunities=opp_report["opportunities"],
                strategy_memory=strat_mem,
                seed=seed,
                max_candidates=max_candidates,
                max_search_evaluations=max_evals,
                max_strategy_parameters=max_params,
                min_sample_size=min_samples,
                holdout_percent=holdout_pct,
            )

        return {
            "version": PROTOCOL_VERSION,
            "request_id": req_id,
            "status": "ok",
            "result": {
                "classification": "hypothesis",
                "train_observations_used": len(train_obs),
                "holdout_observations_isolated": holdout_excluded,
                "rejected_tampered_count": len(tampered_ids),
                "patterns": patterns,
                "failure_clusters": failures,
                "coverage": coverage,
                "capabilities": capabilities,
                "strategy_memory": strat_mem,
                "abstained": opp_report["abstained"],
                "abstention_reason": opp_report["abstention_reason"],
                "opportunities": opp_report["opportunities"],
                "candidates": candidates,
            },
        }

    return _error_response(req_id, "UNSUPPORTED_OPERATION", f"Unsupported operation: {op}")


def _error_response(req_id: str, code: str, message: str) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "request_id": req_id,
        "status": "error",
        "error": {"code": code, "message": message},
    }


def main() -> int:
    line = sys.stdin.readline(MAX_MESSAGE_BYTES + 16)
    req_id = "unknown"
    try:
        req = parse_strict_request(line)
        req_id = req["request_id"]
        resp = handle_request(req)
    except Exception as exc:  # noqa: BLE001
        resp = _error_response(req_id, "PROTOCOL_ERROR", str(exc))

    sys.stdout.write(json.dumps(resp, allow_nan=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

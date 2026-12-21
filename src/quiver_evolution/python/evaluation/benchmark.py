"""Versioned, deterministic evaluation of Phase 3 declarative strategy candidates.

This module never imports or executes candidate source code. Candidate strategies are
strict JSON data interpreted by a closed set of built-in strategy templates.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
from pathlib import Path
from typing import Any

from evaluation.metrics import classification_metrics
from optimization.strategy_schema import compute_candidate_hash

_TEMPLATE_PARAMETERS = {
    "adaptive_timeout_backoff": {"timeout_multiplier", "max_retries", "backoff_base_ms"},
    "fallback_retry_budget": {"max_retries", "backoff_base_ms", "fail_fast_on_protocol_error"},
    "bounded_worker_concurrency": {"worker_concurrency", "batch_size"},
    "fixture_batch_partitioning": {"batch_size", "priority_uncovered_first"},
}
_ALLOWED_TEMPLATES = set(_TEMPLATE_PARAMETERS)
_REQUIRED_MANIFEST = {"benchmark_id", "version", "seed", "cases"}


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _load_json(path: str | Path, expected_name: str) -> tuple[dict[str, Any], bytes]:
    source = Path(path)
    if source.is_symlink() or source.name != expected_name or not source.is_file():
        raise ValueError(f"artifact must be a regular {expected_name} file")
    raw = source.read_bytes()
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("benchmark artifact exceeds 4 MiB")
    value = json.loads(raw, object_pairs_hook=_strict_object, parse_constant=_reject_constant)
    if not isinstance(value, dict):
        raise ValueError("benchmark artifact must be a JSON object")
    return value, raw


def _validate_manifest(manifest: dict[str, Any]) -> None:
    if set(manifest) != _REQUIRED_MANIFEST:
        raise ValueError("benchmark manifest has missing or unexpected fields")
    if manifest["version"] != "1.0.0" or not isinstance(manifest["benchmark_id"], str) or not manifest["benchmark_id"]:
        raise ValueError("unsupported benchmark identity or version")
    if type(manifest["seed"]) is not int or manifest["seed"] < 0:
        raise ValueError("benchmark seed must be a non-negative integer")
    cases = manifest["cases"]
    if not isinstance(cases, list) or not cases:
        raise ValueError("benchmark must contain at least one case")
    seen: set[str] = set()
    for case in cases:
        required = {
            "case_id", "split", "category", "ground_truth", "signal", "valid_input",
            "duration_ms", "timeout_ms", "transient_failures", "evidence_score",
            "runtime_ms", "resource_units", "expected_detection",
        }
        if not isinstance(case, dict) or set(case) != required:
            raise ValueError("benchmark case has missing or unexpected fields")
        case_id = case["case_id"]
        if not isinstance(case_id, str) or not case_id or case_id in seen:
            raise ValueError("benchmark case IDs must be unique non-empty strings")
        seen.add(case_id)
        if case["split"] not in {"train", "holdout"}:
            raise ValueError(f"invalid split for case {case_id}")
        if case["category"] not in {"positive", "negative", "edge", "malformed", "false_positive_trap"}:
            raise ValueError(f"invalid case category for case {case_id}")
        for field in ("ground_truth", "signal", "valid_input", "expected_detection"):
            if type(case[field]) is not bool:
                raise ValueError(f"{field} must be boolean in {case_id}")
        for field in ("duration_ms", "timeout_ms", "transient_failures", "runtime_ms", "resource_units"):
            value = case[field]
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError(f"{field} must be finite and non-negative in {case_id}")
        if case["timeout_ms"] <= 0:
            raise ValueError(f"timeout_ms must be positive in {case_id}")
        score = case["evidence_score"]
        if type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError(f"evidence_score must be within [0,1] in {case_id}")
        if case["expected_detection"] != case["ground_truth"]:
            raise ValueError(f"fixture oracle mismatch in {case_id}")
    if not any(c["split"] == "train" for c in cases) or not any(c["split"] == "holdout" for c in cases):
        raise ValueError("benchmark requires separate train and holdout cases")


def candidate_identity(candidate: dict[str, Any]) -> str:
    required = {
        "strategy_id", "version", "template_name", "parameters", "prerequisites",
        "intended_scope", "risk_classification",
    }
    allowed = required | {
        "candidate_id", "candidate_hash", "classification", "verified",
        "promotion_eligible", "expected_benefit", "resource_cost", "search_seed",
        "search_params", "confidence", "sample_size", "provenance",
    }
    if not isinstance(candidate, dict) or not required.issubset(candidate) or set(candidate) - allowed:
        raise ValueError("candidate has missing or unexpected strategy identity fields")
    if candidate.get("classification", "hypothesis") != "hypothesis" or candidate.get("verified", False) is not False:
        raise ValueError("Phase 4 only accepts unverified Phase 3 hypotheses")
    if candidate.get("promotion_eligible", False) is not False:
        raise ValueError("Phase 4 candidates cannot be promotion eligible")
    if "search_seed" in candidate and (type(candidate["search_seed"]) is not int or candidate["search_seed"] < 0):
        raise ValueError("candidate search_seed must be a non-negative integer")
    if "search_params" in candidate and not isinstance(candidate["search_params"], dict):
        raise ValueError("candidate search_params must be an object")
    for field in ("strategy_id", "version", "template_name", "intended_scope"):
        if not isinstance(candidate[field], str) or not candidate[field]:
            raise ValueError(f"candidate {field} must be a non-empty string")
    if not isinstance(candidate["prerequisites"], list) or not all(isinstance(x, str) for x in candidate["prerequisites"]):
        raise ValueError("candidate prerequisites must be a list of strings")
    if candidate["risk_classification"] not in {"low", "medium", "high"}:
        raise ValueError("candidate risk classification is invalid")
    if candidate["template_name"] not in _ALLOWED_TEMPLATES:
        raise ValueError("candidate template is not in the evaluator allowlist")
    expected = compute_candidate_hash(
        candidate["strategy_id"], candidate["version"], candidate["template_name"],
        candidate["parameters"], candidate["prerequisites"],
        candidate["intended_scope"], candidate["risk_classification"],
    )
    supplied = candidate.get("candidate_hash")
    if supplied is not None and supplied != expected:
        raise ValueError("candidate hash mismatch")
    return expected


def _parameters(candidate: dict[str, Any]) -> dict[str, Any]:
    params = candidate["parameters"]
    if not isinstance(params, dict) or len(params) > 16:
        raise ValueError("candidate parameters must be an object with at most 16 keys")
    if set(params) - _TEMPLATE_PARAMETERS[candidate["template_name"]]:
        raise ValueError("candidate contains parameters unsupported by its strategy template")
    if "timeout_multiplier" in params:
        value = params["timeout_multiplier"]
        if type(value) not in (int, float) or not math.isfinite(value) or not 1.0 <= value <= 5.0:
            raise ValueError("timeout_multiplier outside supported range")
    if "max_retries" in params and (type(params["max_retries"]) is not int or not 0 <= params["max_retries"] <= 5):
        raise ValueError("max_retries outside supported range")
    if "worker_concurrency" in params and (type(params["worker_concurrency"]) is not int or not 1 <= params["worker_concurrency"] <= 16):
        raise ValueError("worker_concurrency outside supported range")
    if "batch_size" in params and (type(params["batch_size"]) is not int or not 1 <= params["batch_size"] <= 128):
        raise ValueError("batch_size outside supported range")
    if "backoff_base_ms" in params and (type(params["backoff_base_ms"]) is not int or not 0 <= params["backoff_base_ms"] <= 60000):
        raise ValueError("backoff_base_ms outside supported range")
    if "priority_uncovered_first" in params and type(params["priority_uncovered_first"]) is not bool:
        raise ValueError("priority_uncovered_first must be boolean")
    if "fail_fast_on_protocol_error" in params and type(params["fail_fast_on_protocol_error"]) is not bool:
        raise ValueError("fail_fast_on_protocol_error must be boolean")
    return params


def evaluate_manifest(
    manifest_path: str | Path,
    candidate_path: str | Path,
    *,
    split: str = "holdout",
) -> dict[str, Any]:
    if split not in {"train", "holdout", "all"}:
        raise ValueError("split must be train, holdout, or all")
    manifest_source = Path(manifest_path)
    candidate_source = Path(candidate_path)
    if manifest_source.parent.resolve() != candidate_source.parent.resolve():
        raise ValueError("benchmark and candidate artifacts must share one isolated workspace")
    manifest, manifest_raw = _load_json(manifest_path, "benchmark.json")
    candidate, candidate_raw = _load_json(candidate_path, "candidate.json")
    _validate_manifest(manifest)
    candidate_hash = candidate_identity(candidate)
    params = _parameters(candidate)

    cases = [c for c in manifest["cases"] if split == "all" or c["split"] == split]
    if not cases:
        raise ValueError(f"benchmark split {split!r} is empty")

    multiplier = float(params.get("timeout_multiplier", 1.0))
    retries = int(params.get("max_retries", 0))
    concurrency = int(params.get("worker_concurrency", 1))
    batch_size = int(params.get("batch_size", 1))
    backoff_base_ms = int(params.get("backoff_base_ms", 0))
    fail_fast = params.get("fail_fast_on_protocol_error", True)
    if type(fail_fast) is not bool:
        raise ValueError("fail_fast_on_protocol_error must be boolean")

    truth: list[bool] = []
    predictions: list[bool] = []
    evidence: list[float] = []
    runtimes: list[float] = []
    resources: list[float] = []
    completed: list[bool] = []
    case_results: list[dict[str, Any]] = []

    for case in cases:
        # The evaluator is deliberately closed-world: it interprets declarative
        # parameters and never imports, evals, execs, or launches candidate code.
        within_timeout = case["duration_ms"] <= case["timeout_ms"] * multiplier
        retries_sufficient = case["transient_failures"] <= retries
        malformed_allowed = case["valid_input"] or not fail_fast
        predicted = bool(
            case["signal"] and within_timeout and retries_sufficient and malformed_allowed
            and case["evidence_score"] >= 0.8
        )
        retry_attempts = min(retries, int(case["transient_failures"]))
        runtime = float(case["runtime_ms"]) / concurrency + retry_attempts * backoff_base_ms
        resource = float(case["resource_units"]) * (1.0 + 0.1 * concurrency) / batch_size
        is_complete = True

        truth.append(case["ground_truth"])
        predictions.append(predicted)
        evidence.append(float(case["evidence_score"]))
        runtimes.append(runtime)
        resources.append(resource)
        completed.append(is_complete)
        case_results.append({
            "case_id": case["case_id"],
            "category": case["category"],
            "truth": case["ground_truth"],
            "prediction": predicted,
            "completed": is_complete,
        })

    metrics = classification_metrics(
        truth, predictions, evidence_scores=evidence, runtime_ms=runtimes,
        resource_units=resources, completed=completed,
    )
    return {
        "benchmark_id": manifest["benchmark_id"],
        "benchmark_version": manifest["version"],
        "benchmark_hash": hashlib.sha256(manifest_raw).hexdigest(),
        "candidate_hash": candidate_hash,
        "candidate_artifact_hash": hashlib.sha256(candidate_raw).hexdigest(),
        "split": split,
        "seed": manifest["seed"],
        "python_version": platform.python_version(),
        "metrics": metrics,
        "cases": case_results,
        "execution_model": "trusted_worker_declarative_interpreter_no_candidate_code_execution",
    }

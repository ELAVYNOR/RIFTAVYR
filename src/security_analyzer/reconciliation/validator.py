from __future__ import annotations

from typing import Any

from security_analyzer.reconciliation.schemas import validate_observation_schema


def validate_observation(obs: dict[str, Any]) -> list[str]:
    if obs.get("_malformed"):
        return ["malformed raw observation (not an object)"]
    errors = validate_observation_schema(obs)
    if not (obs.get("endpoint") or obs.get("asset") or obs.get("source_file")):
        errors.append("no endpoint, asset or source location")
    return errors


def split_valid(observations: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    ok: list[dict[str, Any]] = []
    bad: list[dict[str, Any]] = []
    for o in observations:
        try:
            errs = validate_observation(o)
        except Exception as exc:  # noqa: BLE001 - one bad record must not stop the batch
            errs = [f"validator error: {type(exc).__name__}"]
        (bad if errs else ok).append({**o, "_errors": errs} if errs else o)
    return ok, bad

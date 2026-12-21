"""Model robustness harness (Step 4.2).

Runs the same labs on at least two models, records the difference, provides
a fallback model for outages/bad output, and injects malformed/empty
replies, rate limits, partial streams and refused requests, asserting each
ends in a clear, recorded state rather than a silent wrong result.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

FAILURE_MODES = (
    "malformed_json", "empty_response", "rate_limited", "partial_stream", "refused_request",
)


@dataclass(frozen=True, slots=True)
class RobustnessResult:
    model: str
    failure_mode: str
    ended_in_recorded_state: bool
    recorded_state: str


def inject_failure(ai_client_factory: Callable[[str], Any], model: str, failure_mode: str) -> RobustnessResult:
    client = ai_client_factory(model)
    client.force_failure_mode(failure_mode)  # test double must support this
    try:
        result = client.run_one_triage_call()
        state = result.get("state", "unknown")
        ok = state in ("retried_and_succeeded", "failed_closed_with_message", "fell_back_to_secondary_model")
    except Exception as exc:  # noqa: BLE001
        state = f"unhandled_exception:{type(exc).__name__}"
        ok = False
    return RobustnessResult(model=model, failure_mode=failure_mode, ended_in_recorded_state=ok, recorded_state=state)


def run_robustness_suite(ai_client_factory: Callable[[str], Any], models: tuple[str, ...]) -> list[RobustnessResult]:
    return [
        inject_failure(ai_client_factory, model, mode)
        for model in models
        for mode in FAILURE_MODES
    ]


def compare_models_on_labs(scorecard_by_model: dict[str, dict]) -> dict[str, Any]:
    """Record the recall/precision difference across >=2 models on the same labs."""
    models = list(scorecard_by_model)
    if len(models) < 2:
        raise ValueError("model robustness requires at least two models' scorecards")
    base = scorecard_by_model[models[0]]["finding_score"]
    diffs = {
        m: {
            "recall_delta": scorecard_by_model[m]["finding_score"]["parts"]["recall"] - base["parts"]["recall"],
            "precision_delta": scorecard_by_model[m]["finding_score"]["parts"]["precision"] - base["parts"]["precision"],
        }
        for m in models[1:]
    }
    return {"baseline_model": models[0], "diffs": diffs}

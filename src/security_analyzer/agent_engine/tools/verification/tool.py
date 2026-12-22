# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Let an agent request bounded, scope-checked candidate and PoC replays.

State-changing PoCs are enabled only by assessment.mode=inactive and still
require the existing human action-approval guard.
"""
from __future__ import annotations

import asyncio
import json
import threading
from contextvars import ContextVar, Token
from typing import Any

from agents import RunContextWrapper, function_tool

from ai_agent.engine.agent_engine.core.action_approvals import check_action

_replayer: ContextVar[Any] = ContextVar("riftavyr_agent_replayer", default=None)
_budget: ContextVar[dict[str, int] | None] = ContextVar("riftavyr_agent_verify_budget", default=None)
_poc_policy: ContextVar[dict[str, str] | None] = ContextVar("riftavyr_agent_poc_policy", default=None)
_stats_lock = threading.Lock()
STATS: dict[str, int] = {
    "calls": 0, "rejected": 0, "partial": 0, "not_replayable": 0, "refused": 0,
    "poc_calls": 0, "poc_needs_human_review": 0, "poc_refused": 0,
}


def set_replayer(replayer: Any, *, max_calls: int) -> tuple[Token, Token]:
    if isinstance(max_calls, bool) or not isinstance(max_calls, int) or max_calls < 0:
        raise ValueError("max_calls must be a non-negative integer")
    return _replayer.set(replayer), _budget.set({"left": max_calls, "total": max_calls})


def reset_replayer(tokens: tuple[Token, Token]) -> None:
    _replayer.reset(tokens[0])
    _budget.reset(tokens[1])


def set_poc_policy(*, assessment_mode: str) -> Token:
    """Bind the one YAML assessment mode to the PoC replay capability."""
    if assessment_mode not in {"active", "inactive"}:
        raise ValueError("assessment_mode must be 'active' or 'inactive'")
    return _poc_policy.set({"assessment_mode": assessment_mode})


def reset_poc_policy(token: Token) -> None:
    _poc_policy.reset(token)


def _action_approvals_enabled(ctx: RunContextWrapper) -> bool:
    context = ctx.context if isinstance(ctx.context, dict) else {}
    guard = getattr(context.get("coordinator"), "action_approvals", None)
    settings = getattr(guard, "settings", None)
    return bool(getattr(settings, "enabled", False))


def reset_stats() -> None:
    with _stats_lock:
        for key in STATS:
            STATS[key] = 0


def _bump(key: str) -> None:
    with _stats_lock:
        STATS[key] = STATS.get(key, 0) + 1


@function_tool(timeout=60)
async def verify_candidate(
    ctx: RunContextWrapper, finding_id: str, endpoint: str, expected_status_code: str = ""
) -> str:
    """Run one anonymous scope-checked GET; returns rejected/partial, never confirmed."""
    del ctx
    replayer = _replayer.get()
    budget = _budget.get()
    if replayer is None or budget is None:
        _bump("refused")
        return json.dumps({"status": "unavailable", "reason": "verification is not enabled for this scan"})
    if budget["left"] <= 0:
        _bump("refused")
        return json.dumps({"status": "refused", "reason": "verification call budget used up"})
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        _bump("not_replayable")
        return json.dumps({"status": "not_replayable", "reason": "endpoint is invalid or too long"})
    budget["left"] -= 1
    _bump("calls")
    candidate: dict[str, str] = {"finding_id": str(finding_id)[:128], "endpoint": endpoint}
    if isinstance(expected_status_code, str) and expected_status_code.isdigit():
        candidate["expected_status_code"] = expected_status_code
    try:
        result = await asyncio.to_thread(
            replayer.replay_candidate, candidate, stage_id="ai_agent_investigation"
        )
    except Exception as exc:
        _bump("not_replayable")
        return json.dumps({"status": "not_replayable", "reason": f"replay failed ({type(exc).__name__})"})
    status = str(result.get("verification_status") or "not_replayable")
    if status not in {"rejected", "partial", "not_replayable"}:
        status = "not_replayable"
    _bump(status)
    return json.dumps({"status": status, "reason": str(result.get("reason", ""))[:300]})


@function_tool(timeout=20)
async def get_verification_budget(ctx: RunContextWrapper) -> str:
    """Read-only: how many verify_candidate / submit_poc_sequence calls remain this scan.

    Call this before planning a batch of verification work, instead of guessing
    at the remaining budget from how many calls you have made yourself — other
    specialists share the same scan-wide budget.
    """
    budget = _budget.get()
    policy = _poc_policy.get()
    if budget is None:
        return json.dumps({"available": False, "reason": "verification is not enabled for this scan"})
    return json.dumps({
        "available": True,
        "calls_remaining": budget["left"],
        "calls_total": budget.get("total", budget["left"]),
        "active_exploitation_enabled": bool(
            policy
            and policy.get("assessment_mode") == "inactive"
            and _action_approvals_enabled(ctx)
        ),
    })


@function_tool(timeout=90, strict_mode=False)
async def submit_poc_sequence(ctx: RunContextWrapper, candidate_id: str, steps: str) -> str:
    """Replay a short, explicit proof-of-concept request sequence and record evidence.

    `steps` is a JSON array of at most 5 objects, each with "method" (GET, HEAD,
    OPTIONS, POST, PUT, PATCH, or DELETE), "url" (absolute, in-scope), and an
    optional "body" (string, 8 KB max). Every step is replayed exactly as given,
    scope-checked first. A non-GET/HEAD/OPTIONS step additionally requires
    assessment.mode=inactive and approval by the existing human action-approval
    guard. Every call goes through that guard. This tool never returns a confirmed verdict;
    the best outcome is
    needs_human_review, because only `evidence_verification` or a person makes that call.
    """
    budget = _budget.get()
    replayer = _replayer.get()
    policy = _poc_policy.get()
    if replayer is None or budget is None:
        _bump("refused")
        return json.dumps({"status": "unavailable", "reason": "verification is not enabled for this scan"})
    if budget["left"] <= 0:
        _bump("refused")
        return json.dumps({"status": "refused", "reason": "verification call budget used up"})
    try:
        parsed_steps = json.loads(steps)
    except json.JSONDecodeError:
        _bump("poc_refused")
        return json.dumps({"status": "not_replayable", "reason": "steps must be a JSON array"})
    allow_state_changing = bool(policy and policy.get("assessment_mode") == "inactive")
    blocked = await check_action(
        ctx, "submit_poc_sequence",
        {"candidate_id": str(candidate_id)[:128], "steps": parsed_steps,
         "allow_state_changing": allow_state_changing},
    )
    if blocked is not None:
        _bump("poc_refused")
        return json.dumps({"status": "refused", "reason": str(blocked)[:500]})
    budget["left"] -= 1
    _bump("poc_calls")
    try:
        result = await asyncio.to_thread(
            replayer.replay_poc_sequence,
            parsed_steps,
            candidate_id=str(candidate_id),
            stage_id="ai_agent_investigation",
            allow_state_changing=allow_state_changing,
        )
    except Exception as exc:
        _bump("poc_refused")
        return json.dumps({"status": "not_replayable", "reason": f"replay failed ({type(exc).__name__})"})
    status = str(result.get("verification_status") or "not_replayable")
    if status == "needs_human_review":
        _bump("poc_needs_human_review")
    elif status == "refused":
        _bump("poc_refused")
    return json.dumps({
        "status": status,
        "reason": str(result.get("reason", ""))[:400],
        "evidence_path": result.get("evidence_path"),
        "steps_replayed": result.get("steps_replayed", 0),
    })

"""State-machine validation and conservative race planning for RIFTAVYR.

This module is a planning/validation layer only. It never sends requests or performs
state-changing operations. Destructive actions are classified semantically, including
compound route/action names.
"""
from __future__ import annotations

import re
from typing import Any

DESTRUCTIVE_ACTIONS = frozenset({
    "pay", "payment", "charge", "transfer", "refund", "delete", "purge",
    "remove", "cancel", "deactivate", "revoke", "withdraw", "settle",
})
DESTRUCTIVE = set(DESTRUCTIVE_ACTIONS)
_ACTION_ORDER = (
    "create", "validate", "verify", "approve", "pay", "fulfil", "complete",
    "confirm", "cancel", "refund", "return", "delete", "remove", "purge",
    "transfer", "update",
)
_ACTION_ALIASES = {
    "new": "create", "insert": "create", "register": "create",
    "authorize": "approve", "authorise": "approve", "accept": "approve",
    "charge": "pay", "checkout": "pay", "payment": "pay",
    "ship": "fulfil", "fulfill": "fulfil", "dispatch": "fulfil",
    "finalize": "complete", "finalise": "complete", "finish": "complete",
    "remove": "delete", "destroy": "delete", "purge": "purge",
    "revoke": "revoke", "deactivate": "deactivate",
    "move": "transfer", "send": "transfer",
}


def normalize_action(value: str) -> dict[str, Any]:
    """Normalize snake/camel/kebab/compound action names to a conservative class."""
    raw = str(value or "").strip()
    if not raw:
        return {"raw": raw, "normalized": "", "action": "", "destructive": False}
    split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw)
    tokens = [part.lower() for part in re.split(r"[^A-Za-z0-9]+", split) if part]
    normalized = "_".join(tokens)
    # Prefer destructive semantics even when the route has a generic prefix.
    destructive_order = ("purge", "delete", "destroy", "remove", "refund", "transfer",
                         "withdraw", "revoke", "deactivate", "charge", "payment", "pay",
                         "settle", "cancel")
    selected = next((token for token in destructive_order if token in tokens), "")
    if not selected:
        selected = next((token for token in _ACTION_ORDER if token in tokens), "")
    action = _ACTION_ALIASES.get(selected, selected)
    destructive = action in DESTRUCTIVE_ACTIONS
    return {"raw": raw, "normalized": normalized, "action": action,
            "destructive": destructive, "tokens": tokens}


def validate_sequence(
    transitions: dict[str, list[str]],
    initial: str,
    events: list[str],
) -> dict[str, Any]:
    """Walk an explicit state machine; malformed or absent transitions fail closed."""
    if not isinstance(transitions, dict) or not isinstance(initial, str) or not isinstance(events, list):
        return {"final_state": initial if isinstance(initial, str) else "",
                "valid": False, "violations": [{"reason": "invalid_state_machine_input"}]}
    state = initial
    violations: list[dict[str, Any]] = []
    visited = [state]
    for event in events:
        if not isinstance(event, str) or not event:
            violations.append({"from": state, "attempted": event, "legal": transitions.get(state, []),
                               "reason": "invalid_event"})
            continue
        legal = transitions.get(state, [])
        if event == state:
            continue
        if isinstance(legal, list) and event in legal:
            state = event
            visited.append(state)
        else:
            violations.append({"from": state, "attempted": event,
                               "legal": legal if isinstance(legal, list) else [],
                               "reason": "illegal_transition"})
    return {"final_state": state, "valid": not violations,
            "violations": violations, "visited_states": visited}


def race_plan(
    action: str,
    *,
    isolated_test_data: bool,
    concurrency: int = 5,
    allow_destructive_lab: bool = False,
    approval_id: str | None = None,
) -> dict[str, Any]:
    """Return a bounded plan; destructive actions require explicit lab approval.

    A plan is never executed by this function. The default remains deny-by-default.
    """
    classification = normalize_action(action)
    destructive = bool(classification["destructive"])
    approved_lab = bool(isolated_test_data and allow_destructive_lab and str(approval_id or "").strip())
    blocked_reason = ""
    if not isolated_test_data:
        blocked_reason = "isolated test data required"
    elif destructive and not approved_lab:
        blocked_reason = "destructive action requires explicit isolated-lab approval"
    blocked = bool(blocked_reason)
    try:
        bounded_concurrency = max(2, min(int(concurrency), 10))
    except (TypeError, ValueError):
        bounded_concurrency = 2
    return {
        "action": action,
        "action_classification": classification,
        "execution_status": "BLOCKED" if blocked else "PLANNED_NOT_EXECUTED",
        "concurrency": 0 if blocked else bounded_concurrency,
        "isolated_test_data": bool(isolated_test_data),
        "approval_id": str(approval_id or "") if approved_lab else "",
        "checks": ["state_consistency", "duplicate_transaction_detection", "atomicity",
                   "idempotency", "authorization_at_commit"],
        "blocked_reason": blocked_reason,
        "execution_performed": False,
    }

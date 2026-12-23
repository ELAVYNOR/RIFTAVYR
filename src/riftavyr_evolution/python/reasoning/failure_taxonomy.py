"""Closed, documented list of reasons a scanner misses a vulnerability or over-reports."""

from __future__ import annotations

MISS = "miss"
FALSE_POSITIVE = "false_positive"

# cause_id -> (kind, description, artifact_to_change)
CAUSES: dict[str, dict[str, str]] = {
    "no_probe_sent": {"kind": MISS, "artifact": "stage_order", "description": "No probe was sent to this location, so the check never ran."},
    "wrong_probe": {"kind": MISS, "artifact": "payload", "description": "A probe was sent but it does not fit the input context or parameter."},
    "probe_blocked": {"kind": MISS, "artifact": "payload", "description": "A filter or WAF likely blocked the probe before it reached the code."},
    "response_not_recognized": {"kind": MISS, "artifact": "rule", "description": "The response held a sign of the issue but no rule recognized it."},
    "state_auth_missing": {"kind": MISS, "artifact": "stage_order", "description": "The check needs an authenticated or multi-step state that the scan did not have."},
    "timing_too_short": {"kind": MISS, "artifact": "threshold", "description": "The timeout or observation window ended before the signal could appear."},
    "stage_skipped_or_crashed": {"kind": MISS, "artifact": "stage_order", "description": "The stage was skipped, crashed or errored, so nothing was tested."},
    "duplicate_suppression_too_aggressive": {"kind": MISS, "artifact": "threshold", "description": "Deduplication merged distinct issues into one."},
    "blind_no_visible_output": {"kind": MISS, "artifact": "payload", "description": "The issue is blind: the response shows nothing without an out-of-band or timing signal."},
    "second_order_trigger_missing": {"kind": MISS, "artifact": "stage_order", "description": "The effect appears in a later request that the scan never made."},
    "weak_signal_trusted": {"kind": FALSE_POSITIVE, "artifact": "rule", "description": "A weak signal was accepted as proof."},
    "reflection_mistaken_for_execution": {"kind": FALSE_POSITIVE, "artifact": "rule", "description": "Reflected or echoed input was treated as executed input."},
    "generic_error_page": {"kind": FALSE_POSITIVE, "artifact": "rule", "description": "A generic error page was read as a vulnerability signature."},
    "shared_template_noise": {"kind": FALSE_POSITIVE, "artifact": "rule", "description": "Content shared by every page matched the rule."},
    "confidence_too_high_for_evidence": {"kind": FALSE_POSITIVE, "artifact": "threshold", "description": "The confidence value was higher than the evidence supports."},
    "cause_unknown": {"kind": "unknown", "artifact": "none", "description": "Evidence is too thin to name a cause."},
}

MISS_CAUSES = sorted(c for c, v in CAUSES.items() if v["kind"] == MISS)
FP_CAUSES = sorted(c for c, v in CAUSES.items() if v["kind"] == FALSE_POSITIVE)
UNKNOWN = "cause_unknown"


def is_known(cause_id: str) -> bool:
    return cause_id in CAUSES

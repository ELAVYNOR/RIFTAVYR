"""Tiered safe verification toolbox with positive ("confirmed") outcomes
(Step 2.2). Every method below returns a structured VerificationOutcome:
confirmed | refuted | inconclusive, with the evidence and the control used.
Active verification methods require a fresh locked-scope check and retain per-method
request caps. State-changing verification additionally requires explicit approval
and verified rollback.
"""
from __future__ import annotations

import hashlib
import math
import statistics
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Callable


class VerificationResult(StrEnum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class VerificationOutcome:
    result: VerificationResult
    method: str
    evidence_refs: tuple[str, ...]
    control_used: str
    telemetry: dict[str, Any] = field(default_factory=dict)


def _hash_body(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _require_scope_guard(scope_guard: Callable[[], bool], *, method: str) -> None:
    if not callable(scope_guard) or scope_guard() is not True:
        raise PermissionError(f"{method} requires an affirmative locked-scope check")


def _require_approval_guard(approval_guard: Callable[[], bool], *, method: str) -> None:
    if not callable(approval_guard) or approval_guard() is not True:
        raise PermissionError(f"{method} requires explicit action approval")


def differential_test(
    send: Callable[[dict], Any], *, request_a: dict, request_b: dict,
    scope_guard: Callable[[], bool],
) -> VerificationOutcome:
    """Same request with two identities / two values / with-and-without a token."""
    _require_scope_guard(scope_guard, method="differential_test")
    resp_a = send(request_a)
    resp_b = send(request_b)
    hash_a, hash_b = _hash_body(resp_a.content), _hash_body(resp_b.content)
    status_differs = resp_a.status_code != resp_b.status_code
    body_differs = hash_a != hash_b
    return VerificationOutcome(
        # A generic response difference is only a signal; it does not establish
        # an authorization bypass or security impact by itself.
        result=VerificationResult.INCONCLUSIVE,
        method="differential_test",
        evidence_refs=(hash_a, hash_b),
        control_used="paired_identity_or_token_request",
        telemetry={"status_a": resp_a.status_code, "status_b": resp_b.status_code,
                   "status_differs": status_differs, "body_differs": body_differs},
    )


def boolean_error_differential(
    send: Callable[[dict], Any], *, control: dict, true_case: dict, false_case: dict,
    trials: int, scope_guard: Callable[[], bool],
    confirmation_check: Callable[[str, str, str], bool] | None = None,
) -> VerificationOutcome:
    """Injection classes: control + repeated true/false trials to rule out noise."""
    _require_scope_guard(scope_guard, method="boolean_error_differential")
    if type(trials) is not int or not 2 <= trials <= 5:
        raise ValueError("boolean_error_differential requires 2..5 trials per case")
    control_hash = _hash_body(send(control).content)
    true_hashes = [_hash_body(send(true_case).content) for _ in range(trials)]
    false_hashes = [_hash_body(send(false_case).content) for _ in range(trials)]
    stable_true = len(set(true_hashes)) == 1
    stable_false = len(set(false_hashes)) == 1
    differs_from_control = stable_true and true_hashes[0] != control_hash
    true_false_differ = stable_true and stable_false and true_hashes[0] != false_hashes[0]
    confirmed = bool(
        differs_from_control and true_false_differ and callable(confirmation_check)
        and confirmation_check(control_hash, true_hashes[0], false_hashes[0]) is True
    )
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed else VerificationResult.INCONCLUSIVE,
        method="boolean_error_differential",
        evidence_refs=(control_hash, *true_hashes, *false_hashes),
        control_used="boolean_true_false_control",
    )


def timing_oracle(
    send: Callable[[dict], float], *, baseline: dict, probe: dict, trials: int,
    threshold_stdev: float, scope_guard: Callable[[], bool],
) -> VerificationOutcome:
    """Timing-based checks within locked scope, with a hard trial cap."""
    _require_scope_guard(scope_guard, method="timing_oracle")
    if type(trials) is not int or not 2 <= trials <= 10:
        raise ValueError("timing_oracle requires 2..10 trials per case")
    if not math.isfinite(threshold_stdev) or threshold_stdev < 5:
        raise ValueError("timing_oracle threshold must be finite and at least 5 standard deviations")
    baseline_times = [send(baseline) for _ in range(trials)]
    probe_times = [send(probe) for _ in range(trials)]
    base_mean, base_stdev = statistics.mean(baseline_times), statistics.pstdev(baseline_times) or 0.001
    probe_mean = statistics.mean(probe_times)
    z_score = (probe_mean - base_mean) / base_stdev
    confirmed = z_score >= threshold_stdev
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed else VerificationResult.INCONCLUSIVE,
        method="timing_oracle",
        evidence_refs=(f"baseline_mean={base_mean:.4f}", f"probe_mean={probe_mean:.4f}"),
        control_used="repeated_baseline_timing",
        telemetry={"z_score": z_score, "trials": trials},
    )


def out_of_band_confirmation(
    register_callback: Callable[[], str], check_callback: Callable[[str], bool],
    *, timeout_sec: float, scope_guard: Callable[[], bool],
) -> VerificationOutcome:
    """SSRF/blind issues via a RIFTAVYR-owned callback listener."""
    _require_scope_guard(scope_guard, method="out_of_band_confirmation")
    if not 0 < timeout_sec <= 30:
        raise ValueError("out-of-band timeout must be in (0, 30] seconds")
    token = register_callback()
    if not isinstance(token, str) or not token or len(token) > 256:
        raise ValueError("callback registration returned an invalid token")
    deadline = time.monotonic() + timeout_sec
    observed = False
    while time.monotonic() < deadline:
        if check_callback(token):
            observed = True
            break
        time.sleep(1)
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if observed else VerificationResult.INCONCLUSIVE,
        method="out_of_band_confirmation",
        evidence_refs=(token,),
        control_used="riftavyr_owned_oob_listener",
    )


def authorization_matrix_check(
    send: Callable[[dict], Any], *, identity_a: dict, identity_b: dict,
    resource_request: dict, owned_by_a: bool, expected_owner_marker: str | None = None,
    scope_guard: Callable[[], bool],
) -> VerificationOutcome:
    """Can identity B read/change identity A's object? Uses .env-supplied owned_resource_ids."""
    _require_scope_guard(scope_guard, method="authorization_matrix_check")
    if not owned_by_a:
        return VerificationOutcome(
            result=VerificationResult.INCONCLUSIVE, method="authorization_matrix_check",
            evidence_refs=(), control_used="owned_resource_ids_required",
        )
    resp_as_b = send({**resource_request, "identity": identity_b})
    body = getattr(resp_as_b, "content", b"")
    marker_seen = expected_owner_marker is not None and bool(expected_owner_marker) and expected_owner_marker.encode() in body
    accessed = 200 <= resp_as_b.status_code < 300 and marker_seen
    return VerificationOutcome(
        result=(VerificationResult.CONFIRMED if accessed else
                VerificationResult.INCONCLUSIVE if 200 <= resp_as_b.status_code < 300 else
                VerificationResult.REFUTED),
        method="authorization_matrix_check",
        evidence_refs=(_hash_body(resp_as_b.content),),
        control_used="cross_identity_ownership_check",
        telemetry={"status": resp_as_b.status_code},
    )


def state_change_with_rollback(
    do_action: Callable[[], Any], check_state: Callable[[], bytes], undo_action: Callable[[], Any],
    *, scope_guard: Callable[[], bool], approval_guard: Callable[[], bool],
) -> VerificationOutcome:
    """State-changing verification requires locked scope, explicit approval and rollback."""
    _require_scope_guard(scope_guard, method="state_change_with_rollback")
    _require_approval_guard(approval_guard, method="state_change_with_rollback")
    before_hash = _hash_body(check_state())
    after_hash = before_hash
    rollback_confirmed = False
    try:
        do_action()
        after_hash = _hash_body(check_state())
    finally:
        undo_action()
        rollback_confirmed = _hash_body(check_state()) == before_hash
    confirmed = before_hash != after_hash
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed and rollback_confirmed else VerificationResult.INCONCLUSIVE,
        method="state_change_with_rollback",
        evidence_refs=(before_hash, after_hash),
        control_used="rollback_verified_state_change",
        telemetry={"rollback_confirmed": rollback_confirmed},
    )

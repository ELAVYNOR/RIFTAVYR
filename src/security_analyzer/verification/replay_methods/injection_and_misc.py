"""NoSQL injection, open redirect, mass assignment, path traversal, CSRF,
session fixation, race condition, workflow step skipping (Step 3.3).
Each reuses verification_toolbox primitives with a class-specific control.
"""
from __future__ import annotations

from security_analyzer.verification.replay_methods import ReplayMethodSpec, register
from security_analyzer.verification.verification_toolbox import (
    VerificationOutcome, VerificationResult, boolean_error_differential, differential_test, _require_approval_guard,
)


def replay_nosql_injection(send, *, control, true_case, false_case, scope_guard):
    return boolean_error_differential(send, control=control, true_case=true_case, false_case=false_case,
                                      trials=3, scope_guard=scope_guard)


def replay_sql_injection(send, *, control, true_case, false_case, scope_guard):
    return boolean_error_differential(send, control=control, true_case=true_case,
                                      false_case=false_case, trials=3, scope_guard=scope_guard)


def replay_idor(send, *, identity_a, identity_b, resource_request, owned_by_a,
                expected_owner_marker, scope_guard):
    from security_analyzer.verification.verification_toolbox import authorization_matrix_check
    return authorization_matrix_check(
        send, identity_a=identity_a, identity_b=identity_b,
        resource_request=resource_request, owned_by_a=owned_by_a,
        expected_owner_marker=expected_owner_marker,
        scope_guard=scope_guard,
    )


def replay_open_redirect(send, *, request, expected_external_host, scope_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_open_redirect")
    resp = send(request)
    location = getattr(resp, "headers", {}).get("Location", "")
    from urllib.parse import urlsplit
    try:
        confirmed = (urlsplit(location).hostname or "").lower() == str(expected_external_host).lower() and resp.status_code in (301, 302, 303, 307, 308)
    except ValueError:
        confirmed = False
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed else VerificationResult.INCONCLUSIVE,
        method="open_redirect", evidence_refs=(location,), control_used="redirect_header_inspection",
    )


def replay_mass_assignment(send, *, request_with_extra_field, baseline_request, field_name, scope_guard):
    return differential_test(send, request_a=baseline_request, request_b=request_with_extra_field,
                            scope_guard=scope_guard)


def replay_path_traversal(send, *, request, known_file_marker, scope_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_path_traversal")
    resp = send(request)
    confirmed = known_file_marker.encode() in getattr(resp, "content", b"")
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed else VerificationResult.INCONCLUSIVE,
        method="path_traversal", evidence_refs=(known_file_marker,), control_used="known_file_marker_match",
    )


def replay_csrf(send, *, state_changing_request_without_token, state_change_proven=False, scope_guard, approval_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_csrf")
    _require_approval_guard(approval_guard, method="replay_csrf")
    resp = send(state_changing_request_without_token)
    confirmed = 200 <= resp.status_code < 300 and state_change_proven
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed else VerificationResult.INCONCLUSIVE,
        method="csrf", evidence_refs=(str(resp.status_code),), control_used="token_omitted_request",
    )


def replay_session_fixation(send, *, pre_auth_session_id, post_auth_session_id,
                            authentication_transition_proven=False, scope_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_session_fixation")
    confirmed = pre_auth_session_id == post_auth_session_id and authentication_transition_proven is True
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed else VerificationResult.INCONCLUSIVE,
        method="session_fixation", evidence_refs=(pre_auth_session_id,),
        control_used="session_id_identity_check",
    )


def replay_race_condition(send, *, concurrent_requests_fn, expected_single_success, scope_guard, approval_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_race_condition")
    _require_approval_guard(approval_guard, method="replay_race_condition")
    results = concurrent_requests_fn()
    successes = sum(1 for r in results if 200 <= r.status_code < 300)
    confirmed = successes > expected_single_success
    return VerificationOutcome(
        result=VerificationResult.INCONCLUSIVE,
        method="race_condition", evidence_refs=(str(successes),),
        control_used="concurrent_request_success_count",
    )


def replay_workflow_step_skipping(send, *, skip_step_request, final_state_check, scope_guard, approval_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_workflow_step_skipping")
    _require_approval_guard(approval_guard, method="replay_workflow_step_skipping")
    send(skip_step_request)
    reached_final = final_state_check()
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if reached_final else VerificationResult.INCONCLUSIVE,
        method="workflow_step_skipping", evidence_refs=(), control_used="post_skip_final_state_check",
    )


register(ReplayMethodSpec("nosql_injection", replay_nosql_injection, "boolean true/false differential"))
register(ReplayMethodSpec("open_redirect", replay_open_redirect, "redirect Location header inspection"))
register(ReplayMethodSpec("mass_assignment", replay_mass_assignment, "extra-field differential"))
register(ReplayMethodSpec("path_traversal", replay_path_traversal, "known file marker match"))
register(ReplayMethodSpec("csrf", replay_csrf, "token-omitted request"))
register(ReplayMethodSpec("session_fixation", replay_session_fixation, "session id identity check"))
register(ReplayMethodSpec("race_condition", replay_race_condition, "concurrent request success count"))
register(ReplayMethodSpec("workflow_step_skipping", replay_workflow_step_skipping, "post-skip final state check"))
register(ReplayMethodSpec("sql_injection", replay_sql_injection, "stable boolean true/false differential"))
register(ReplayMethodSpec("idor_bola", replay_idor, "cross-identity owned-resource marker check"))

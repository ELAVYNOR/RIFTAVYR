"""Reflected/stored XSS replay: marker injection + browser execution check."""
from __future__ import annotations

from security_analyzer.verification.replay_methods import ReplayMethodSpec, register
from security_analyzer.verification.verification_toolbox import (
    VerificationOutcome,
    VerificationResult,
)


def replay_xss(send, browser_check, *, marker: str, request: dict, scope_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_xss")
    resp = send(request)
    execution_context = browser_check(resp, marker)
    confirmed = bool(execution_context)
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if confirmed else VerificationResult.INCONCLUSIVE,
        method="xss_browser_execution",
        evidence_refs=(marker,),
        control_used="harmless_marker_browser_execution_check",
        telemetry={"execution_context": execution_context},
    )


register(ReplayMethodSpec("reflected_xss", replay_xss, "harmless marker + browser execution check"))
register(ReplayMethodSpec("stored_xss", replay_xss, "harmless marker + browser execution check on later view"))

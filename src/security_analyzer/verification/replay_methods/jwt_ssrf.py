"""JWT flaws and SSRF replay methods (Step 3.3)."""
from __future__ import annotations

import json

from security_analyzer.verification.replay_methods import ReplayMethodSpec, register
from security_analyzer.verification.verification_toolbox import (
    VerificationOutcome,
    VerificationResult,
    out_of_band_confirmation,
)


def replay_jwt_flaws(send, *, forged_token_request, decode_fn, unauthorized_access_proven=False, scope_guard) -> VerificationOutcome:
    from security_analyzer.verification.verification_toolbox import _require_scope_guard
    _require_scope_guard(scope_guard, method="replay_jwt_flaws")
    resp = send(forged_token_request)
    accepted = 200 <= resp.status_code < 300 and unauthorized_access_proven
    return VerificationOutcome(
        result=VerificationResult.CONFIRMED if accepted else VerificationResult.INCONCLUSIVE,
        method="jwt_flaws", evidence_refs=(json.dumps(decode_fn(forged_token_request)),),
        control_used="forged_or_alg_confused_token_acceptance",
    )


def replay_ssrf(register_callback, check_callback, *, timeout_sec, scope_guard) -> VerificationOutcome:
    return out_of_band_confirmation(register_callback, check_callback, timeout_sec=timeout_sec,
                                    scope_guard=scope_guard)


register(ReplayMethodSpec("jwt_flaws", replay_jwt_flaws, "forged/alg-confused token acceptance"))
register(ReplayMethodSpec("ssrf", replay_ssrf, "out-of-band callback"))

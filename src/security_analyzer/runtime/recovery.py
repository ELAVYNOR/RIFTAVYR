
"""Startup recovery helpers for persisted sandbox sessions."""
from __future__ import annotations


async def recover_runtime_sessions(runtime) -> list[dict]:
    """Reconcile persisted session metadata with Docker without restarting code."""
    return await runtime.recover()


def validated_resume_plan(workspace, *, config: dict, scope_fingerprint: str) -> dict:
    """Validate checkpoint, artifact hashes, scope and config; never bypasses scope checks."""
    from security_analyzer.runtime.durability.recovery_validator import validate_recovery
    from security_analyzer.runtime.durability.workflow_state import config_fingerprint
    strict = bool((config.get("durability") or {}).get("strict_config", False))
    decision = validate_recovery(workspace, config_fp=config_fingerprint(config),
                                 scope_fp=scope_fingerprint, strict_config=strict)
    return {"allowed": decision.allowed, "legacy": decision.legacy,
            "reasons": decision.reasons, "warnings": decision.warnings, "plan": decision.plan}

"""Per-task turn/phase budgets driven by class + model capability (Step 2.3).

Replaces the fixed "8 turns per specialist" constant with a budget computed
from the hypothesis class complexity and the model's measured capability
profile (core/model_capabilities.py).
"""
from __future__ import annotations

from dataclasses import dataclass

from ai_agent.models.capabilities import ModelCapabilityProfile

_CLASS_COMPLEXITY = {
    "idor_bola": 1.0, "sql_injection": 1.4, "xss": 1.2, "ssrf": 1.3,
    "business_logic": 1.8, "auth_session_lifecycle": 1.5, "default": 1.0,
    "jwt_auth": 1.4, "graphql": 1.4, "oauth_sso_saml": 1.6, "race_condition": 1.5,
    "deserialization": 1.4, "file_upload": 1.2, "ssti": 1.3, "xxe": 1.2,
    "nosql_injection": 1.3,
}


def skill_turn_limits(skills: list[str], *, base_cap: int, global_turns: int) -> dict[str, int]:
    """Scale per-skill turn caps by the complexity of their primary class."""
    from ai_agent.engine.intelligence.skill_loader import _CLASS_SKILL_BUNDLES

    primary: dict[str, float] = {}
    for category, bundle in _CLASS_SKILL_BUNDLES.items():
        if bundle:
            primary[bundle[0]] = max(
                primary.get(bundle[0], 1.0), _CLASS_COMPLEXITY.get(category, 1.0)
            )
    cap = max(1, int(base_cap))
    global_cap = max(1, int(global_turns))
    return {
        skill: max(1, min(global_cap, round(cap * primary.get(skill, 1.0))))
        for skill in skills
    }


PHASES = ("understand", "test", "verify", "report")


@dataclass(frozen=True, slots=True)
class TaskBudget:
    total_turns: int
    phase_turns: dict[str, int]
    stall_after_no_progress_turns: int = 3


def compute_task_budget(category: str, profile: ModelCapabilityProfile) -> TaskBudget:
    complexity = _CLASS_COMPLEXITY.get(category, _CLASS_COMPLEXITY["default"])
    base = 16 if not profile.measured else max(16, min(48, profile.output_limit // 512))
    total = max(12, round(base * complexity))
    weights = {"understand": 0.2, "test": 0.4, "verify": 0.3, "report": 0.1}
    phase_turns = {p: max(1, round(total * w)) for p, w in weights.items()}
    return TaskBudget(total_turns=total, phase_turns=phase_turns)


@dataclass
class FinishGate:
    """A specialist may not end without one of these three outcomes recorded."""
    has_confirmed_finding: bool = False
    has_refutation_with_evidence: bool = False
    has_recorded_open_gap: bool = False

    def allows_finish(self) -> bool:
        return self.has_confirmed_finding or self.has_refutation_with_evidence or self.has_recorded_open_gap


class StallDetector:
    def __init__(self, *, stall_after_turns: int = 3) -> None:
        self._stall_after = stall_after_turns
        self._turns_without_new_evidence = 0

    def record_turn(self, *, new_evidence_found: bool) -> bool:
        """Returns True when the caller should change approach or hand off."""
        self._turns_without_new_evidence = 0 if new_evidence_found else self._turns_without_new_evidence + 1
        return self._turns_without_new_evidence >= self._stall_after

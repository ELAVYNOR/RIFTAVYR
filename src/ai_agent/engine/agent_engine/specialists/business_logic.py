from __future__ import annotations

from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist
from ai_agent.engine.agent_engine.specialists.contracts import SpecialistSpec

SPEC = SpecialistSpec(
    agent_id='business_logic_specialist',
    role='Business Logic Specialist',
    categories=frozenset(['business_logic', 'workflow_bypass', 'race_condition', 'price_manipulation']),
    profile_ids=('business_logic',),
    allowed_tools=frozenset(['evidence_read', 'memory_read', 'memory_write', 'http_probe']),
    instructions=(
        "Investigate workflow, state and value-handling flaws. Follow the task assessment_mode instruction; "
        "never perform destructive actions or bypass approval controls."
    ),
    evidence_scopes=frozenset(['reconciled', 'exploitation', 'graph']),
)


class BusinessLogicSpecialist(BaseSpecialist):
    spec = SPEC

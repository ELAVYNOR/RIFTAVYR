from __future__ import annotations

from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist
from ai_agent.engine.agent_engine.specialists.contracts import SpecialistSpec

SPEC = SpecialistSpec(
    agent_id='authorization_specialist',
    role='Authorization Specialist',
    categories=frozenset(['broken_access_control', 'idor', 'authorization', 'bola', 'bfla', 'missing_authorization']),
    profile_ids=('authorization_idor',),
    allowed_tools=frozenset(['evidence_read', 'memory_read', 'memory_write', 'source_inspection', 'http_probe']),
    instructions='Investigate object-level and function-level authorization using identity contrast. Preserve identity context.',
    evidence_scopes=frozenset(['reconciled', 'exploitation', 'source', 'graph']),
)


class AuthorizationSpecialist(BaseSpecialist):
    spec = SPEC

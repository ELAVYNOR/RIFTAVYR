from __future__ import annotations

from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist
from ai_agent.engine.agent_engine.specialists.contracts import SpecialistSpec

SPEC = SpecialistSpec(
    agent_id='authentication_specialist',
    role='Authentication Specialist',
    categories=frozenset(['broken_authentication', 'session_management', 'authentication', 'jwt', 'oauth', 'missing_authentication']),
    profile_ids=('authentication', 'jwt_oauth'),
    allowed_tools=frozenset(['evidence_read', 'memory_read', 'memory_write', 'source_inspection', 'http_probe']),
    instructions='Investigate login, session lifecycle, token validation and unauthenticated access to protected functions.',
    evidence_scopes=frozenset(['reconciled', 'exploitation', 'source', 'graph']),
)


class AuthenticationSpecialist(BaseSpecialist):
    spec = SPEC

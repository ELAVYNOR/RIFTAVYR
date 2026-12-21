from __future__ import annotations

from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist
from ai_agent.engine.agent_engine.specialists.contracts import SpecialistSpec

SPEC = SpecialistSpec(
    agent_id='api_security_specialist',
    role='API Security Specialist',
    categories=frozenset(['api_exposure', 'exposed_api_specification', 'graphql_introspection', 'mass_assignment', 'excessive_data_exposure', 'api_security']),
    profile_ids=('api_security',),
    allowed_tools=frozenset(['evidence_read', 'memory_read', 'memory_write', 'http_probe', 'scanner_gateway']),
    instructions='Investigate REST/GraphQL exposure, schema leakage, mass assignment and rate-limit gaps.',
    evidence_scopes=frozenset(['reconciled', 'exploitation', 'graph']),
)


class ApiSecuritySpecialist(BaseSpecialist):
    spec = SPEC

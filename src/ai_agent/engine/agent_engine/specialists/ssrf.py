from __future__ import annotations

from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist
from ai_agent.engine.agent_engine.specialists.contracts import SpecialistSpec

SPEC = SpecialistSpec(
    agent_id='ssrf_specialist',
    role='SSRF Specialist',
    categories=frozenset(['server_side_request_forgery', 'ssrf']),
    profile_ids=('ssrf',),
    allowed_tools=frozenset(['evidence_read', 'memory_read', 'memory_write', 'source_inspection', 'http_probe']),
    instructions='Investigate server-side URL fetching, redirect handling and destination allow-lists. Never contact out-of-scope hosts.',
    evidence_scopes=frozenset(['reconciled', 'exploitation', 'source', 'graph']),
)


class SsrfSpecialist(BaseSpecialist):
    spec = SPEC

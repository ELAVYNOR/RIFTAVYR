from __future__ import annotations

from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist
from ai_agent.engine.agent_engine.specialists.contracts import SpecialistSpec

SPEC = SpecialistSpec(
    agent_id='xss_specialist',
    role='XSS Specialist',
    categories=frozenset(['cross_site_scripting']),
    profile_ids=('xss',),
    allowed_tools=frozenset(['evidence_read', 'memory_read', 'memory_write', 'source_inspection', 'http_probe', 'browser_capture']),
    instructions='Investigate reflected, stored and DOM script injection by output context. Do not classify SQL or command injection.',
    evidence_scopes=frozenset(['reconciled', 'exploitation', 'source', 'graph']),
)


class XssSpecialist(BaseSpecialist):
    spec = SPEC

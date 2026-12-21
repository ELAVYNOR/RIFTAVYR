from __future__ import annotations

from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist
from ai_agent.engine.agent_engine.specialists.contracts import SpecialistSpec

SPEC = SpecialistSpec(
    agent_id='injection_specialist',
    role='Injection Specialist',
    categories=frozenset(['sql_injection', 'command_injection', 'path_traversal', 'ssti', 'code_injection', 'xxe']),
    profile_ids=('sql_injection', 'command_injection', 'path_traversal', 'ssti', 'xxe'),
    allowed_tools=frozenset(['evidence_read', 'memory_read', 'memory_write', 'source_inspection', 'http_probe']),
    instructions='Investigate injection of untrusted data into interpreters (SQL, OS, template, XML, file paths). Classify only injection classes; never label XSS.',
    evidence_scopes=frozenset(['reconciled', 'exploitation', 'source', 'graph']),
)


class InjectionSpecialist(BaseSpecialist):
    spec = SPEC

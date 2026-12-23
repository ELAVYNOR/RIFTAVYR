from __future__ import annotations

from ai_agent.engine import host as _engine_host

api_security = _engine_host.load("agent_engine.specialists", "api_security")
authentication = _engine_host.load("agent_engine.specialists", "authentication")
authorization = _engine_host.load("agent_engine.specialists", "authorization")
business_logic = _engine_host.load("agent_engine.specialists", "business_logic")
injection = _engine_host.load("agent_engine.specialists", "injection")
ssrf = _engine_host.load("agent_engine.specialists", "ssrf")
xss = _engine_host.load("agent_engine.specialists", "xss")
from ai_agent.engine.agent_engine.specialists.base import BaseSpecialist  # noqa: E402

PROFILE_BY_ID = _engine_host.load("intelligence.specialist_profiles", "PROFILE_BY_ID")


class SpecialistRegistry:
    def __init__(self) -> None:
        self._by_id: dict[str, BaseSpecialist] = {}
        self._by_category: dict[str, str] = {}

    def register(self, specialist: BaseSpecialist) -> None:
        spec = specialist.spec
        if spec.agent_id in self._by_id:
            raise ValueError(f"duplicate specialist {spec.agent_id}")
        missing = [p for p in spec.profile_ids if p not in PROFILE_BY_ID]
        if missing:  # extend the existing profile catalog; never invent parallel profiles
            raise ValueError(f"{spec.agent_id}: unknown profiles {missing}")
        for cat in spec.categories:
            if cat in self._by_category:
                raise ValueError(f"category {cat} already owned by {self._by_category[cat]}")
            self._by_category[cat] = spec.agent_id
        self._by_id[spec.agent_id] = specialist

    def get(self, agent_id: str) -> BaseSpecialist | None:
        return self._by_id.get(agent_id)

    def for_category(self, category: str) -> BaseSpecialist | None:
        agent = self._by_category.get(category)
        return self._by_id.get(agent) if agent else None

    def all(self) -> list[BaseSpecialist]:
        return [self._by_id[k] for k in sorted(self._by_id)]


def default_registry() -> SpecialistRegistry:
    reg = SpecialistRegistry()
    for cls in (injection.InjectionSpecialist, xss.XssSpecialist, authentication.AuthenticationSpecialist,
                authorization.AuthorizationSpecialist, ssrf.SsrfSpecialist, api_security.ApiSecuritySpecialist,
                business_logic.BusinessLogicSpecialist):
        reg.register(cls())
    return reg

from browser.contracts.capabilities import (
    CAPABILITY_NAMES,
    CapabilityDeclaration,
    CapabilitySupport,
)
from browser.contracts.errors import ProviderUnavailable
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus


class UnavailableApplicationAdapter:
    """Truthful placeholder until an approved integration is verified."""

    def __init__(self, application_id: str, reason: str) -> None:
        self.application_id = application_id
        self.reason = reason
        self.initialized = False

    async def initialize(self) -> None:
        self.initialized = True

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(False, self.reason, ConnectionStatus.UNAVAILABLE)

    async def connect(self) -> ConnectionStatus:
        return ConnectionStatus.UNAVAILABLE

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        raise ProviderUnavailable(self.reason)

    async def close(self) -> None:
        self.initialized = False


def unverified_capabilities(reason: str) -> tuple[CapabilityDeclaration, ...]:
    return tuple(
        CapabilityDeclaration(name, CapabilitySupport.UNKNOWN, evidence=reason)
        for name in CAPABILITY_NAMES
    )

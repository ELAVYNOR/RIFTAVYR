import inspect
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from browser.contracts.errors import ConfigurationError
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus, IntegrationStatus


@dataclass(frozen=True, slots=True)
class ProviderHealth:
    available: bool
    detail: str | None = None
    status: ConnectionStatus = ConnectionStatus.DISCONNECTED


@dataclass(frozen=True, slots=True)
class ApplicationDescriptor:
    application_id: str
    display_name: str
    integration_status: IntegrationStatus = IntegrationStatus.UNVERIFIED
    connection_modes: tuple[str, ...] = ("subscription",)
    enabled: bool = True

    @property
    def provider_id(self) -> str:
        return self.application_id


@runtime_checkable
class ProviderAdapter(Protocol):
    async def initialize(self) -> None: ...
    async def health_check(self) -> ProviderHealth: ...
    async def connect(self) -> ConnectionStatus: ...
    async def generate(self, request: BrowserRequest) -> BrowserResponse: ...
    async def close(self) -> None: ...


ADAPTER_METHODS = ("initialize", "health_check", "connect", "generate", "close")


def assert_adapter_contract(adapter: Any) -> None:
    for name in ADAPTER_METHODS:
        method = getattr(adapter, name, None)
        if method is None or not inspect.iscoroutinefunction(method):
            raise ConfigurationError(f"Adapter must implement async method: {name}")

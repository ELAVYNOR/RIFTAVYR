from browser.contracts.errors import ConfigurationError
from browser.contracts.providers import (
    ApplicationDescriptor,
    ProviderAdapter,
    assert_adapter_contract,
)


class ApplicationRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, ProviderAdapter] = {}
        self._descriptors: dict[str, ApplicationDescriptor] = {}

    def register(
        self, descriptor: ApplicationDescriptor, adapter: ProviderAdapter, *, replace: bool = False
    ) -> None:
        key = descriptor.application_id.strip().lower()
        if not key:
            raise ConfigurationError("Application ID cannot be empty")
        assert_adapter_contract(adapter)
        if key in self._adapters and not replace:
            raise ConfigurationError(f"Application already registered: {key}")
        self._adapters[key] = adapter
        self._descriptors[key] = descriptor

    def has(self, application_id: str) -> bool:
        return application_id.strip().lower() in self._adapters

    def get(self, application_id: str) -> ProviderAdapter:
        key = application_id.strip().lower()
        try:
            return self._adapters[key]
        except KeyError as exc:
            raise ConfigurationError(f"Unknown browser application: {key}") from exc

    def descriptor(self, application_id: str) -> ApplicationDescriptor:
        key = application_id.strip().lower()
        try:
            return self._descriptors[key]
        except KeyError as exc:
            raise ConfigurationError(f"Unknown browser application: {key}") from exc

    def list(self) -> tuple[ApplicationDescriptor, ...]:
        return tuple(self._descriptors.values())

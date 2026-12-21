from browser.contracts.capabilities import CapabilityDeclaration, CapabilitySupport
from browser.contracts.errors import ConfigurationError, UnsupportedCapability


class CapabilityRegistry:
    def __init__(self) -> None:
        self._items: dict[str, dict[str, CapabilityDeclaration]] = {}

    def register(
        self, provider_id: str, capability: CapabilityDeclaration, *, replace: bool = False
    ) -> None:
        provider = provider_id.strip().lower()
        name = capability.name.strip()
        if not provider or not name:
            raise ConfigurationError("Provider and capability names are required")
        if capability.support is not CapabilitySupport.UNKNOWN and not (
            capability.evidence and capability.verified_at
        ):
            raise ConfigurationError(f"Capability '{name}' needs evidence and verified_at")
        bucket = self._items.setdefault(provider, {})
        if name in bucket and not replace:
            raise ConfigurationError(f"Capability already registered: {provider}.{name}")
        bucket[name] = capability

    def register_many(
        self,
        provider_id: str,
        capabilities: tuple[CapabilityDeclaration, ...],
        *,
        replace: bool = False,
    ) -> None:
        for capability in capabilities:
            self.register(provider_id, capability, replace=replace)

    def get(self, provider_id: str, capability_name: str) -> CapabilityDeclaration | None:
        return self._items.get(provider_id.strip().lower(), {}).get(capability_name)

    def list(self, provider_id: str) -> tuple[CapabilityDeclaration, ...]:
        return tuple(self._items.get(provider_id.strip().lower(), {}).values())

    def require(self, provider_id: str, capability_name: str) -> CapabilityDeclaration:
        declaration = self.get(provider_id, capability_name)
        if declaration is None or declaration.support is not CapabilitySupport.SUPPORTED:
            raise UnsupportedCapability(
                f"{provider_id} does not have verified support for: {capability_name}"
            )
        return declaration

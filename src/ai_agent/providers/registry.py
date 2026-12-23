"""Provider registry: factories per provider kind, availability tracking and lifecycle."""
from __future__ import annotations

import asyncio
import os
from typing import Callable, Mapping, Sequence

from ai_agent.contracts.providers import ModelProvider, ProviderSpec
from ai_agent.core.errors import ProviderUnavailableError, RegistryError

__all__ = ["ProviderFactory", "ProviderRegistry"]

ProviderFactory = Callable[[ProviderSpec, Mapping[str, str]], ModelProvider]


class ProviderRegistry:
    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env: Mapping[str, str] = os.environ if env is None else env
        self._factories: dict[str, ProviderFactory] = {}
        self._providers: dict[str, ModelProvider] = {}
        self._specs: dict[str, ProviderSpec] = {}
        self.unavailable: dict[str, str] = {}

    def register_factory(self, kind: str, factory: ProviderFactory, *, replace: bool = False) -> None:
        if kind in self._factories and not replace:
            raise RegistryError(f"provider factory for kind {kind!r} already registered")
        self._factories[kind] = factory

    def configure(self, specs: Sequence[ProviderSpec]) -> None:
        names = [spec.name for spec in specs]
        if len(names) != len(set(names)):
            raise RegistryError("duplicate provider names")

        for spec in specs:
            spec.validate()

        for spec in specs:
            self._specs[spec.name] = spec
            if not spec.enabled:
                self.unavailable[spec.name] = "disabled"
                continue
            reason = self._build(spec)
            if reason and spec.required:
                raise ProviderUnavailableError(f"required provider {spec.name!r} unavailable: {reason}")

    def _build(self, spec: ProviderSpec) -> str:
        factory = self._factories.get(spec.kind)
        if factory is None:
            reason = f"no factory registered for kind {spec.kind!r}"
        else:
            try:
                # AI Agent provider instances are metadata-only QITO handles.
                # No API credential is resolved or passed across this boundary.
                self._providers[spec.name] = factory(spec, {})
                self.unavailable.pop(spec.name, None)
                return ""
            except Exception as exc:  # noqa: BLE001 - factory failures make the provider unavailable, never crash startup
                reason = f"factory failed: {type(exc).__name__}"
        self.unavailable[spec.name] = reason
        return reason

    def seal(self, wrap: Callable[[ModelProvider], ModelProvider]) -> dict[str, ModelProvider]:
        """Replace every held provider with ``wrap(provider)`` and return originals to the caller (QITO)."""
        raw, self._providers = dict(self._providers), {name: wrap(provider) for name, provider in self._providers.items()}
        return raw

    def get(self, name: str) -> ModelProvider | None:
        return self._providers.get(name)

    def spec(self, name: str) -> ProviderSpec | None:
        return self._specs.get(name)

    def names(self) -> list[str]:
        return list(self._providers)

    async def health(self) -> dict[str, bool]:
        async def probe(provider: ModelProvider) -> bool:
            try:
                return bool(await asyncio.wait_for(provider.health(), 10))
            except Exception:  # noqa: BLE001
                return False
        items = list(self._providers.items())
        results = await asyncio.gather(*(probe(p) for _, p in items))
        return {name: ok for (name, _), ok in zip(items, results, strict=False)}

    async def aclose(self) -> None:
        providers, self._providers = list(self._providers.values()), {}
        await asyncio.gather(*(p.aclose() for p in providers), return_exceptions=True)

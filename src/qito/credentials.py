"""QITO-owned API credential resolution.

Only the environment variable name is stored in settings.yaml. Secret values are
resolved at runtime and are never logged or included in configuration objects.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from riftavyr_local import environment

from .runtime_config import AIExecutionSettings


class CredentialResolutionError(RuntimeError):
    """Raised when the configured API credential cannot be resolved."""


@dataclass(slots=True)
class CredentialResolver:
    settings: AIExecutionSettings
    environ: Mapping[str, str] = field(default_factory=environment, repr=False)

    def resolve(self, provider: str) -> str:
        if not self.settings.enabled:
            raise CredentialResolutionError("AI execution is disabled in config/settings.yaml")
        if self.settings.transport != "api":
            raise CredentialResolutionError(
                "API credentials cannot be resolved while ai.transport is not 'api'"
            )
        configured_provider = self.settings.api.provider.strip().lower()
        if not configured_provider or provider.strip().lower() != configured_provider:
            raise CredentialResolutionError(
                f"provider {provider!r} is not the QITO-configured API provider"
            )
        env_name = self.settings.api.api_key_env
        value = str(self.environ.get(env_name, "")).strip()
        if not value:
            raise CredentialResolutionError(
                f"API credential environment variable {env_name!r} is not set"
            )
        return value


__all__ = ["CredentialResolutionError", "CredentialResolver"]

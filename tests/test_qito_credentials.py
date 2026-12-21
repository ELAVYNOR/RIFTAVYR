from __future__ import annotations

from dataclasses import replace

import pytest

from qito.credentials import CredentialResolutionError, CredentialResolver
from qito.runtime_config import AIExecutionSettings, APITransportSettings


def _settings(**kwargs):
    return AIExecutionSettings(
        enabled=kwargs.get("enabled", True),
        transport=kwargs.get("transport", "api"),
        api=APITransportSettings(
            provider=kwargs.get("provider", "openai"),
            model="gpt-4o",
            base_url="https://api.openai.com/v1",
            api_key_env=kwargs.get("api_key_env", "RIFTAVYR_LLM_API_KEY"),
        ),
    )


def test_qito_resolves_only_configured_provider_secret():
    resolver = CredentialResolver(_settings(), {"RIFTAVYR_LLM_API_KEY": "secret-value"})
    assert resolver.resolve("openai") == "secret-value"


def test_qito_rejects_unconfigured_provider():
    resolver = CredentialResolver(_settings(), {"RIFTAVYR_LLM_API_KEY": "secret-value"})
    with pytest.raises(CredentialResolutionError, match="configured API provider"):
        resolver.resolve("anthropic")


def test_qito_rejects_missing_secret_without_fallback():
    resolver = CredentialResolver(_settings(), {"OPENAI_API_KEY": "other-secret"})
    with pytest.raises(CredentialResolutionError, match="RIFTAVYR_LLM_API_KEY"):
        resolver.resolve("openai")


def test_qito_does_not_resolve_api_secret_in_browser_mode():
    resolver = CredentialResolver(_settings(transport="browser"), {"RIFTAVYR_LLM_API_KEY": "secret-value"})
    with pytest.raises(CredentialResolutionError, match="not 'api'"):
        resolver.resolve("openai")


def test_qito_does_not_resolve_secret_when_ai_disabled():
    resolver = CredentialResolver(_settings(enabled=False), {"RIFTAVYR_LLM_API_KEY": "secret-value"})
    with pytest.raises(CredentialResolutionError, match="disabled"):
        resolver.resolve("openai")

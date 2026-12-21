"""Single owner of provider connection, credential and endpoint-trust resolution.

Consuming projects pass their own `ai` mapping and (optionally) an environment; they never
re-implement provider routing, key lookup or host trust.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from ai_agent.core.errors import ConfigurationError
from ai_agent.models.provider_catalog import LOCAL_HOSTS, PROVIDERS, allowed_ai_hosts, resolve_custom_host

__all__ = ["ConnectionConfigError", "AI_OPTION_KEYS", "resolve_api_key", "resolve_triage_api_key", "resolve_connection",
           "validate_ai_options", "check_host_trust", "validate_endpoint"]

logger = logging.getLogger(__name__)

AI_OPTION_KEYS = frozenset({
    "enabled", "transport", "provider", "base_url", "api_key", "api_key_env", "model", "triage", "triage_model",
    "dedupe_model", "approval_model", "max_budget_usd", "max_turns", "engine",
    "budget_policy", "pause_timeout_sec", "auto_compact", "allowed_hosts",
})
_HOST_RE = re.compile(r"(?i)(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|\[[0-9a-f:]{2,45}\])")
_HOST_ALIASES = {"api.openrouter.ai": "openrouter"}


class ConnectionConfigError(ConfigurationError, ValueError):
    """Invalid AI connection configuration (also a ValueError for legacy callers)."""


def _environ(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def _get(env: Mapping[str, str], name: str) -> str:
    return str(env.get(name, "") or "").strip()


def resolve_api_key(ai: Mapping[str, Any], provider: str, env: Mapping[str, str] | None = None) -> tuple[str, str]:
    """Resolve the referenced environment variable; retain literal support only for injected legacy mappings."""
    env = _environ(env)
    configured_env = str(ai.get("api_key_env") or "").strip()
    names = [configured_env] if configured_env else []
    names.append("RIFTAVYR_LLM_API_KEY")
    spec = PROVIDERS.get(provider)
    if spec and spec.key_env:
        names.append(spec.key_env)
    if provider == "together":
        names.append("TOGETHER_API_KEY")
    for name in names:
        if _get(env, name):
            return _get(env, name), name
    # Legacy programmatic callers may still pass a connection mapping. The new
    # settings.yaml parser rejects literal api_key fields, so repository config
    # cannot persist a secret. Phase 2 removes this compatibility path entirely.
    literal = str(ai.get("api_key") or "").strip()
    return (literal, "legacy-injected") if literal else ("", "")


def resolve_triage_api_key(provider: str, env: Mapping[str, str] | None = None) -> str:
    """Credential lookup for the lightweight triage client (local providers may use a generic key)."""
    env = _environ(env)
    spec = PROVIDERS.get(provider)
    env_var = spec.key_env if spec and spec.key_env else ""
    key = _get(env, env_var) if env_var else ""
    if not key and provider == "together":
        key = _get(env, "TOGETHER_API_KEY")
    if not key and provider == "local":
        key = _get(env, "RIFTAVYR_LLM_API_KEY")
    return key


def resolve_connection(ai: Any, env: Mapping[str, str] | None = None) -> tuple[dict | None, str]:
    """Compatibility resolver for API settings loaded from QITO's settings.yaml."""
    ai = ai or {}
    if not isinstance(ai, Mapping):
        return None, "invalid ai configuration"
    if ai.get("transport", "api") == "browser":
        return None, "browser transport selected; QITO browser transport registration is pending"
    if ai.get("transport", "api") != "api":
        return None, "ai.transport must be api or browser"
    flag = ai.get("enabled", "auto")
    if flag in (False, "false", "off"):
        return None, "disabled in riftavyr.yaml"
    if flag not in (True, "true", "on", "auto"):
        return None, "invalid ai.enabled setting"
    provider = str(ai.get("provider") or "").strip().lower()
    base_url = str(ai.get("base_url") or "").strip()
    if not provider:
        try:
            host = (urlsplit(base_url).hostname or "").lower().rstrip(".") if base_url else ""
        except ValueError:
            host = ""
        provider = _HOST_ALIASES.get(host) or next(
            (name for name, spec in PROVIDERS.items()
             if spec.default_base_url and urlsplit(spec.default_base_url).hostname == host), "custom")
    spec = PROVIDERS.get(provider)
    if spec is None:
        return None, f"unknown ai.provider '{provider}'"
    base_url = (base_url or spec.default_base_url).rstrip("/")
    key, _source = resolve_api_key(ai, provider, env)
    model = str(ai.get("model") or "").strip()
    if not key:
        return None, "no api_key"
    if not model or model == "your-model-name":
        return None, "no model"
    try:
        parsed = urlsplit(base_url)
        valid_url = (parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username
                     and not parsed.password and not parsed.query and not parsed.fragment)
    except ValueError:
        valid_url = False
    if not valid_url:
        return None, "base_url missing or not HTTPS"
    litellm_id = model if "/" in model and provider != "custom" else f"{spec.litellm_prefix}{model}"
    return {"key": key, "model": model, "base_url": base_url, "provider": provider,
            "litellm_id": litellm_id}, f"model={model}"


def validate_ai_options(ai: Mapping[str, Any]) -> dict:
    """Validate non-budget AI options; legacy budget keys are ignored."""
    unknown = sorted(set(ai) - AI_OPTION_KEYS)
    if unknown:
        logger.warning("riftavyr.yaml ai: ignoring unknown keys: %s", ", ".join(unknown))
    legacy = sorted(set(ai) & {"max_budget_usd", "budget_policy", "pause_timeout_sec"})
    if legacy:
        logger.warning("riftavyr.yaml ai: ignoring legacy budget keys: %s; usage is measured by QITO and never limited",
                       ", ".join(legacy))
    compact = ai.get("auto_compact", True)
    if not isinstance(compact, bool):
        raise ConnectionConfigError("ai.auto_compact must be true or false")
    hosts = ai.get("allowed_hosts", [])
    if not isinstance(hosts, list) or any(not isinstance(h, str) or not _HOST_RE.fullmatch(h.strip()) for h in hosts):
        raise ConnectionConfigError("ai.allowed_hosts must be a list of literal hostnames")
    return {"auto_compact": compact}


def check_host_trust(provider: str, base_url: str, extra_allowed_hosts: tuple[str, ...] = ()) -> str | None:
    """Return a human-readable problem if the endpoint host is not trusted for the provider, else None."""
    host = (urlsplit(base_url).hostname or "").lower().rstrip(".")
    if not host:
        return "ai.base_url has no hostname"
    spec = PROVIDERS.get(provider)
    if provider == "custom":
        trusted = resolve_custom_host(provider, tuple(extra_allowed_hosts))
    else:
        trusted = frozenset(spec.hosts if spec else ())
    if provider == "local":
        trusted = LOCAL_HOSTS
    if host not in trusted:
        return (f"AI endpoint host {host!r} is not in the trusted provider registry "
                f"(core/ai_provider_registry.py). If this is deliberate, set "
                f"ai.provider: custom and list the host explicitly under ai.allowed_hosts.")
    if urlsplit(base_url).scheme != "https" and host not in LOCAL_HOSTS:
        return "AI provider endpoint must use HTTPS"
    return None


def validate_endpoint(endpoint_url: str, extra_allowed_hosts: list[str] | None = None) -> str:
    """Only known provider hosts or loopback endpoints may receive prompt data."""
    try:
        parsed = urlsplit(endpoint_url.strip())
        port = parsed.port
    except (AttributeError, ValueError) as exc:
        raise ConnectionConfigError(f"Malformed AI triage endpoint_url: {type(exc).__name__}") from exc
    host = (parsed.hostname or "").lower().rstrip(".")
    trusted = allowed_ai_hosts()
    extras = {str(i).strip().lower().rstrip(".") for i in (extra_allowed_hosts or []) if str(i).strip()}
    if not extras.issubset(trusted):
        raise ConnectionConfigError("AI triage allowed_hosts may only contain built-in trusted provider hosts")
    if parsed.scheme.lower() not in {"https", "http"} or not host or parsed.username is not None \
            or parsed.password is not None:
        raise ConnectionConfigError("AI triage endpoint must be an absolute HTTP(S) URL without embedded credentials")
    if parsed.fragment or parsed.query:
        raise ConnectionConfigError("AI triage endpoint_url must not contain a query string or fragment")
    if host not in trusted:
        raise ConnectionConfigError(f"AI triage endpoint host {host!r} is not trusted")
    if host in LOCAL_HOSTS:
        if parsed.scheme.lower() != "http":
            raise ConnectionConfigError("Loopback AI endpoints must use HTTP")
        if port is not None and not 1 <= port <= 65535:
            raise ConnectionConfigError("Invalid local AI endpoint port")
    else:
        if parsed.scheme.lower() != "https":
            raise ConnectionConfigError("Remote AI triage endpoints must use HTTPS")
        if port not in (None, 443):
            raise ConnectionConfigError("Remote AI triage endpoint must use standard HTTPS port 443")
    return endpoint_url.strip()

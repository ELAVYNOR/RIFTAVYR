"""Single source of truth for AI provider metadata (Step 1.1).

Replaces the duplicated provider knowledge that used to live separately in
core/easy_config.py, security_analyzer/ai/triage.py and the agent engine's
LiteLLM routing. Every one of those now imports PROVIDERS/ALLOWED_AI_HOSTS
from here instead of keeping its own copy.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ProviderSpec:
    name: str
    hosts: tuple[str, ...]            # all hostnames this provider is trusted to use
    default_base_url: str
    litellm_prefix: str               # prefix used to build the litellm model id
    triage_provider: str | None       # provider id used by the lightweight triage client
    key_env: str | None               # environment variable holding the API key
    api_style: str = "chat-completions"   # "chat-completions" | "responses" | "native"
    supports_tool_calls: bool = True
    supports_json_mode: bool = True
    known_context_window: int | None = None
    known_output_limit: int | None = None


PROVIDERS: dict[str, ProviderSpec] = {
    "openai": ProviderSpec(
        "openai", ("api.openai.com",), "https://api.openai.com/v1", "",
        "openai", "OPENAI_API_KEY",
    ),
    "openrouter": ProviderSpec(
        "openrouter", ("openrouter.ai", "api.openrouter.ai"),
        "https://openrouter.ai/api/v1", "openrouter/", "openrouter", "OPENROUTER_API_KEY",
    ),
    "groq": ProviderSpec(
        "groq", ("api.groq.com",), "https://api.groq.com/openai/v1", "groq/",
        "groq", "GROQ_API_KEY",
    ),
    "gemini": ProviderSpec(
        "gemini", ("generativelanguage.googleapis.com",),
        "https://generativelanguage.googleapis.com/v1beta", "gemini/", "gemini",
        "GEMINI_API_KEY", api_style="native",
    ),
    # 1.1 fix: api.meta.ai is now a first-class Meta host, alongside the
    # existing api.llama.com. Both are trusted; neither is removed.
    "meta": ProviderSpec(
        "meta", ("api.llama.com", "api.meta.ai"),
        "https://api.llama.com/compat/v1", "openai/", "meta", "META_API_KEY",
    ),
    "anthropic": ProviderSpec(
        "anthropic", ("api.anthropic.com",), "https://api.anthropic.com/v1", "anthropic/",
        "anthropic", "ANTHROPIC_API_KEY", api_style="native",
    ),
    "deepseek": ProviderSpec(
        "deepseek", ("api.deepseek.com",), "https://api.deepseek.com", "deepseek/",
        "deepseek", "DEEPSEEK_API_KEY",
    ),
    "mistral": ProviderSpec(
        "mistral", ("api.mistral.ai",), "https://api.mistral.ai/v1", "mistral/",
        "mistral", "MISTRAL_API_KEY",
    ),
    "together": ProviderSpec(
        "together", ("api.together.ai", "api.together.xyz"),
        "https://api.together.ai/v1", "together_ai/", "together", "TOGETHERAI_API_KEY",
    ),
    "xai": ProviderSpec(
        "xai", ("api.x.ai",), "https://api.x.ai/v1", "xai/", "xai", "XAI_API_KEY",
    ),
    "custom": ProviderSpec(
        "custom", (), "", "openai/", None, None,
    ),
}

# Hosts that are always trusted regardless of provider (loopback / local models).
LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


def allowed_ai_hosts() -> frozenset[str]:
    """Every hostname any registered provider is trusted to talk to, plus loopback.

    This is what security_analyzer/ai/triage.py's _ALLOWED_AI_HOSTS and the agent
    engine's model router must both read from, so Meta (or any future
    provider) only has to be added in one place.
    """
    hosts: set[str] = set(LOCAL_HOSTS)
    for spec in PROVIDERS.values():
        hosts.update(spec.hosts)
    return frozenset(hosts)


def provider_for_host(host: str) -> str | None:
    """Reverse lookup used by preflight / config validation."""
    host = (host or "").lower().rstrip(".")
    for name, spec in PROVIDERS.items():
        if host in spec.hosts:
            return name
    return None


def resolve_custom_host(provider: str, extra_allowed_hosts: tuple[str, ...]) -> frozenset[str]:
    """Custom hosts must be an explicit, documented opt-in (Step 1.1 safety rule).

    `extra_allowed_hosts` only ever widens trust for the literal hosts the
    operator wrote into riftavyr.yaml; it can never implicitly trust an
    arbitrary internet host, and every one of them must already resolve to a
    provider or be marked custom explicitly.
    """
    if provider != "custom":
        return frozenset()
    return frozenset(h.lower().rstrip(".") for h in extra_allowed_hosts)

"""Provider-aware model capabilities and conservative token accounting.

LiteLLM supplies model metadata/tokenizers where available. QITO retains a
conservative UTF-8 estimate as a safety floor; estimates are never presented
as provider-reported usage.
"""
from __future__ import annotations

import json
from typing import Any, Sequence

from .adapters.hooks import get_override, resolve_limits, resolve_profile
from .context.tokens import estimate_tokens
from .contracts import ProviderCapabilities

_DEFAULT_WINDOW = 32_000
_DEFAULT_OUTPUT = 8_192

_PROVIDER_ALIASES = {
    "azure": "openai",
    "azure_openai": "openai",
    "azure-openai": "openai",
    "azure_ai": "openai",
    "azure-ai": "openai",
    "google": "gemini",
    "google_vertex_ai": "gemini",
    "vertex_ai": "gemini",
    "vertexai": "gemini",
    "together": "together_ai",
    "fireworks": "fireworks_ai",
    "fireworks.ai": "fireworks_ai",
    "ollama_chat": "ollama",
    "llamacpp": "llama_cpp",
    "llama.cpp": "llama_cpp",
    "lm-studio": "lm_studio",
    "perplexity_ai": "perplexity",
    "x.ai": "xai",
    "amazon_bedrock": "bedrock",
    "aws_bedrock": "bedrock",
    "open_router": "openrouter",
    "z.ai": "zai",
    "fireworks_ai": "fireworks_ai",
}

# prompt_caching means the provider has a documented cache mechanism. Only
# Anthropic currently receives explicit cache-control request arguments here;
# OpenAI/Gemini/DeepSeek caching is provider-managed and must not be injected.
_CAPS: dict[str, ProviderCapabilities] = {
    "openai": ProviderCapabilities("openai", True, True),
    "anthropic": ProviderCapabilities("anthropic", True, True),
    "gemini": ProviderCapabilities("gemini", True, True),
    "openrouter": ProviderCapabilities("openrouter", False, True),
    "deepseek": ProviderCapabilities("deepseek", True, True),
    "groq": ProviderCapabilities("groq", False, True),
    "mistral": ProviderCapabilities("mistral", False, True),
    "together_ai": ProviderCapabilities("together_ai", False, True),
    "fireworks_ai": ProviderCapabilities("fireworks_ai", False, True),
    "xai": ProviderCapabilities("xai", False, True),
    "meta": ProviderCapabilities("meta", False, True),
    "cohere": ProviderCapabilities("cohere", False, True),
    "perplexity": ProviderCapabilities("perplexity", False, True),
    "bedrock": ProviderCapabilities("bedrock", False, True),
    "ollama": ProviderCapabilities("ollama", False, True, local=True),
    "llama_cpp": ProviderCapabilities("llama_cpp", False, True, local=True),
    "lm_studio": ProviderCapabilities("lm_studio", False, True, local=True),
    "deepinfra": ProviderCapabilities("deepinfra", False, True),
    "zai": ProviderCapabilities("zai", False, True),
    "novita": ProviderCapabilities("novita", False, True),
    "cerebras": ProviderCapabilities("cerebras", False, True),
    "replicate": ProviderCapabilities("replicate", False, True),
    "nvidia_nim": ProviderCapabilities("nvidia_nim", False, True),
    "sambanova": ProviderCapabilities("sambanova", False, True),
    "hyperbolic": ProviderCapabilities("hyperbolic", False, True),
    "nebius": ProviderCapabilities("nebius", False, True),
}


def normalize_provider(provider: str | None, model: str = "") -> str:
    """Normalize provider aliases; infer from the model if provider is absent/unknown."""
    explicit = (provider or "").strip().lower().replace(" ", "_")
    explicit = _PROVIDER_ALIASES.get(explicit, explicit)
    if explicit in _CAPS:
        return explicit
    inferred = detect_provider(model)
    if inferred in _CAPS:
        return inferred
    return explicit or inferred or "custom"


def _model_identifier(model: str) -> str:
    value = (model or "").strip()
    for wrapper in ("litellm/", "any-llm/"):
        if value.lower().startswith(wrapper):
            value = value[len(wrapper):]
            break
    return value


def detect_provider(model: str) -> str:
    value = _model_identifier(model)
    low = value.lower()
    head = low.split("/", 1)[0]
    head = _PROVIDER_ALIASES.get(head, head)
    if head in _CAPS:
        return head
    if any(hint in low for hint in ("claude", "anthropic")):
        return "anthropic"
    if any(hint in low for hint in ("gemini", "vertex")):
        return "gemini"
    if any(hint in low for hint in ("gpt-", "chatgpt", "o1", "o3", "o4")):
        return "openai"
    if "deepseek" in low:
        return "deepseek"
    if "llama" in low and "/" not in value:
        return "ollama"
    return head if "/" in value else "custom"


class ProviderAdapter:
    def __init__(self, model: str, provider: str = "") -> None:
        self.model = _model_identifier(model)
        self.provider = normalize_provider(provider, self.model)

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _CAPS.get(self.provider, ProviderCapabilities(self.provider or "custom"))

    @property
    def prompt_cache_strategy(self) -> str:
        # Claude's explicit cache-control breakpoints are a model capability,
        # not a provider-name capability. Claude can be routed through Anthropic,
        # OpenRouter, Vertex AI, or Bedrock. The Agent Engine input builder makes
        # the final safety decision: it injects LiteLLM-only breakpoint arguments
        # only for model identifiers that actually route through LiteLLM, and
        # separately excludes unsupported/unmapped Bedrock routes.
        if "claude" in self.model.lower() or "anthropic" in self.model.lower():
            return "explicit_breakpoints"
        if self.provider in {"openai", "gemini", "deepseek"}:
            return "provider_managed"
        if self.provider == "openrouter":
            return "upstream_dependent"
        return "none"

    def count_tokens_with_source(self, text: str) -> dict[str, Any]:
        """Return a safety count and separately expose provider-tokenizer output."""
        if not text:
            return {"tokens": 0, "provider_tokens": None, "estimate_tokens": 0,
                    "source": "empty"}
        conservative = estimate_tokens(text)
        provider_count: int | None = None
        try:
            import litellm

            litellm.suppress_debug_info = True
            value = litellm.token_counter(model=self.model, text=text)
            if type(value) is int and value >= 0:
                provider_count = value
        except Exception:  # noqa: BLE001 - tokenizer availability can be transient/provider-specific
            provider_count = None
        if provider_count is None:
            return {"tokens": conservative, "provider_tokens": None,
                    "estimate_tokens": conservative, "source": "conservative_estimate"}
        return {"tokens": max(provider_count, conservative),
                "provider_tokens": provider_count, "estimate_tokens": conservative,
                "source": "litellm_tokenizer_with_safety_floor"}

    def count_tokens(self, text: str) -> int:
        return int(self.count_tokens_with_source(text)["tokens"])

    def count_request_tokens(self, messages: Sequence[Any], *, instructions: str = "",
                             tools_text: str = "") -> int:
        """Estimate visible request data, not provider-reported usage.

        Wire-format framing and multimodal tokenization vary by provider.
        Count all serialized message fields, including tool arguments and
        non-text parts, without rewriting content or sending a provider request.
        """
        total = self.count_tokens(instructions) + self.count_tokens(tools_text)
        for message in messages:
            if isinstance(message, dict):
                message = {k: v for k, v in message.items() if k != "_qito_optimized"}
            payload = json.dumps(message, ensure_ascii=False, separators=(",", ":"), default=str)
            total += self.count_tokens(payload)
        return total

    def context_window(self) -> int:
        # Unknown/custom identifiers must not inherit a huge global fallback
        # and accidentally disable compaction.
        ovr = get_override()
        if ovr and ovr.get("context_window"):
            return int(ovr["context_window"])
        if self.provider == "custom":
            return _DEFAULT_WINDOW
        limits = resolve_limits(self.model)
        if limits and limits.get("known"):
            try:
                value = int(limits.get("context_window") or 0)
                if value > 0:
                    return value
            except Exception:  # noqa: BLE001, S110
                pass
        profile = resolve_profile(self.model)
        if profile:
            try:
                value = int(profile.get("context_window") or 0)
                if value > 0:
                    return value
            except Exception:  # noqa: BLE001, S110
                pass
        return _DEFAULT_WINDOW

    def output_limit(self) -> int:
        ovr = get_override()
        if ovr and ovr.get("output_limit"):
            return int(ovr["output_limit"])
        if self.provider != "custom":
            limits = resolve_limits(self.model)
            if limits and limits.get("known"):
                try:
                    value = int(limits.get("output_limit") or 0)
                    if value > 0:
                        return value
                except Exception:  # noqa: BLE001, S110
                    pass
        profile = resolve_profile(self.model)
        if profile:
            try:
                value = int(profile.get("output_limit") or 0)
                if value > 0:
                    return value
            except Exception:  # noqa: BLE001, S110
                pass
        return _DEFAULT_OUTPUT

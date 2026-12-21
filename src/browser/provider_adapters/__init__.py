from browser.contracts.capabilities import CapabilityDeclaration
from browser.contracts.providers import ProviderAdapter
from browser.provider_adapters.base import UnavailableApplicationAdapter
from browser.provider_adapters.chatgpt import CAPABILITIES as CHATGPT_CAPABILITIES
from browser.provider_adapters.chatgpt import DESCRIPTOR as CHATGPT_DESCRIPTOR
from browser.provider_adapters.gemini import CAPABILITIES as GEMINI_CAPABILITIES
from browser.provider_adapters.gemini import DESCRIPTOR as GEMINI_DESCRIPTOR
from browser.provider_adapters.gemini import GeminiAdapter
from browser.registry import ApplicationRegistry, CapabilityRegistry


def register_builtin_applications(
    applications: ApplicationRegistry,
    capabilities: CapabilityRegistry,
    chatgpt: ProviderAdapter | None = None,
    *,
    chatgpt_capabilities: tuple[CapabilityDeclaration, ...] | None = None,
) -> None:
    applications.register(
        CHATGPT_DESCRIPTOR,
        chatgpt
        if chatgpt is not None
        else UnavailableApplicationAdapter("chatgpt", "ChatGPT adapter not configured"),
    )
    capabilities.register_many(
        CHATGPT_DESCRIPTOR.application_id,
        CHATGPT_CAPABILITIES if chatgpt_capabilities is None else chatgpt_capabilities,
    )
    applications.register(GEMINI_DESCRIPTOR, GeminiAdapter())
    capabilities.register_many(GEMINI_DESCRIPTOR.application_id, GEMINI_CAPABILITIES)

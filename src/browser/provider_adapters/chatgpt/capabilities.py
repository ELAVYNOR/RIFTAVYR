from browser.contracts.capabilities import (
    CAPABILITY_NAMES,
    CapabilityDeclaration,
    CapabilitySupport,
)
from browser.contracts.providers import ApplicationDescriptor
from browser.contracts.states import IntegrationStatus

DESCRIPTOR = ApplicationDescriptor(
    application_id="chatgpt",
    display_name="ChatGPT",
    integration_status=IntegrationStatus.UNVERIFIED,
)

_DOCS = "https://developers.openai.com/siwc/token-sharing-open-source"
_DECLARED = {
    "text_generation": CapabilitySupport.SUPPORTED,
    "streaming": CapabilitySupport.SUPPORTED,
    "conversation_continuation": CapabilitySupport.SUPPORTED,
    "usage_reporting": CapabilitySupport.SUPPORTED,
    "cancellation": CapabilitySupport.SUPPORTED,
}
CAPABILITIES = tuple(
    CapabilityDeclaration(
        name,
        _DECLARED.get(name, CapabilitySupport.UNKNOWN),
        evidence=_DOCS,
        verified_at="2026-12-16" if name in _DECLARED else None,
    )
    for name in CAPABILITY_NAMES
)

_BROWSER_DECLARED = {
    "text_generation": CapabilitySupport.SUPPORTED,
    "conversation_continuation": CapabilitySupport.SUPPORTED,
    "attachments": CapabilitySupport.SUPPORTED,
    "streaming": CapabilitySupport.UNSUPPORTED,
    "structured_output": CapabilitySupport.UNSUPPORTED,
    "usage_reporting": CapabilitySupport.UNSUPPORTED,
    "cancellation": CapabilitySupport.UNSUPPORTED,
}

_BROWSER_EVIDENCE = (
    "Verified against BrowserChatGPTAdapter and ChatGPTUIClient: completed-answer "
    "capture, mapped conversation continuation, attachment-upload confirmation, "
    "and no provider token-usage or cancellation interface."
)

BROWSER_CAPABILITIES = tuple(
    CapabilityDeclaration(
        name,
        _BROWSER_DECLARED.get(name, CapabilitySupport.UNKNOWN),
        evidence=_BROWSER_EVIDENCE if name in _BROWSER_DECLARED else None,
        verified_at="2026-12-17" if name in _BROWSER_DECLARED else None,
        verified_version="riftavyr-browser-ui",
    )
    for name in CAPABILITY_NAMES
)

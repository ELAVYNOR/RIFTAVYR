from browser.contracts.capabilities import (
    CAPABILITY_NAMES,
    CapabilityDeclaration,
    CapabilitySupport,
)
from browser.contracts.providers import ApplicationDescriptor
from browser.provider_adapters.gemini.integration import GEMINI_SUBSCRIPTION

DESCRIPTOR = ApplicationDescriptor(
    application_id="gemini",
    display_name="Gemini",
    integration_status=GEMINI_SUBSCRIPTION.status,
)
CAPABILITIES = tuple(
    CapabilityDeclaration(
        name,
        CapabilitySupport.UNSUPPORTED,
        evidence=GEMINI_SUBSCRIPTION.references[0],
        verified_at=GEMINI_SUBSCRIPTION.checked_on.isoformat(),
    )
    for name in CAPABILITY_NAMES
)

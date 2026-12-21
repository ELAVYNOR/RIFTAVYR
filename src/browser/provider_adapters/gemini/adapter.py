from browser.contracts.errors import IntegrationNotAvailable
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.provider_adapters.base import UnavailableApplicationAdapter
from browser.provider_adapters.gemini.integration import GEMINI_SUBSCRIPTION, IntegrationReport


class GeminiAdapter(UnavailableApplicationAdapter):
    """Holds no credentials, makes no network calls and never falls back to the API key."""

    def __init__(self) -> None:
        super().__init__("gemini", GEMINI_SUBSCRIPTION.reason)

    def integration_report(self) -> IntegrationReport:
        return GEMINI_SUBSCRIPTION

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        raise IntegrationNotAvailable(self.reason)

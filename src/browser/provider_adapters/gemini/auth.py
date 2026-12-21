from browser.authentication.auth_status import AuthState, AuthStatus
from browser.authentication.oauth_client import OAuthConfig
from browser.provider_adapters.gemini.integration import REASON


class GeminiAuthStrategy:
    provider_id = "gemini"

    def availability(self) -> AuthStatus | None:
        return AuthStatus(self.provider_id, AuthState.INTEGRATION_NOT_AVAILABLE, REASON)

    def oauth_config(self) -> OAuthConfig | None:
        return None

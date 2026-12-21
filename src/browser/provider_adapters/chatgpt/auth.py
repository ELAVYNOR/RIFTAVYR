from browser.authentication.auth_status import AuthStatus
from browser.authentication.oauth_client import OAuthConfig
from browser.config.settings import BrowserSettings
from browser.contracts.errors import SecretStoreError
from browser.security.secret_manager import SecretManager

ISSUER = "https://auth.openai.com"
AUTHORIZE_URL = f"{ISSUER}/api/accounts/authorize"
TOKEN_URL = f"{ISSUER}/api/accounts/oauth/token"
REVOKE_URL = f"{ISSUER}/api/accounts/oauth/revoke"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
RESOURCE = "https://api.openai.com/v1"
FIRST_CLIENT_ID = "dynamic_agent_client"
USAGE_SCOPE = "chatgpt.tokens.use.direct"
IDENTITY_SCOPES = ("openid", "profile", "email")
USAGE_SCOPES = ("offline_access", "resource.invoke", USAGE_SCOPE)
REGISTRATION = "chatgpt:registration"


class ChatGPTAuthStrategy:
    provider_id = "chatgpt"

    def __init__(self, settings: BrowserSettings, secrets: SecretManager) -> None:
        self._settings = settings
        self._secrets = secrets

    def availability(self) -> AuthStatus | None:
        return None

    def oauth_config(self, redirect_uri: str = "http://127.0.0.1/auth/callback") -> OAuthConfig:
        try:
            saved = self._secrets.load_record(REGISTRATION)
        except SecretStoreError:
            saved = {}
        return OAuthConfig(
            provider_id=self.provider_id,
            client_id=saved.get("client_id", FIRST_CLIENT_ID),
            authorize_url=AUTHORIZE_URL,
            token_url=TOKEN_URL,
            redirect_uri=redirect_uri,
            scopes=IDENTITY_SCOPES + USAGE_SCOPES,
            required_scopes=(USAGE_SCOPE,),
            revoke_url=saved.get("revoke_url", REVOKE_URL),
            issuer=ISSUER,
            extra_params=(("resource", RESOURCE),),
        )

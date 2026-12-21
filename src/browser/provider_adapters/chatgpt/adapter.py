import asyncio
import webbrowser
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from browser.authentication.auth_manager import AuthManager
from browser.authentication.auth_status import AuthState, AuthStatus
from browser.config.settings import BrowserSettings
from browser.contracts.errors import (
    AuthenticationRequired,
    AuthorizationDenied,
    ConfigurationError,
    ExecutionTimeout,
    InsufficientScope,
    PolicyBlocked,
    ResponseIncomplete,
    ResponseInvalid,
    SecretStoreError,
    UnsupportedCapability,
)
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus, ExecutionStatus
from browser.contracts.streaming import BrowserStreamEvent
from browser.provider_adapters.chatgpt import transport
from browser.provider_adapters.chatgpt.auth import (
    FIRST_CLIENT_ID,
    REGISTRATION,
    USAGE_SCOPE,
    ChatGPTAuthStrategy,
)
from browser.provider_adapters.chatgpt.login import ChatGPTLogin
from browser.security.secret_manager import SecretManager


def _completed_text(body: dict[str, Any]) -> str:
    direct = body.get("output_text")
    if isinstance(direct, str) and direct:
        return direct
    parts: list[str] = []
    output = body.get("output")
    if not isinstance(output, list):
        return ""
    for item in output:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        content = item.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "output_text":
                value = part.get("text")
            elif part.get("type") == "refusal":
                value = part.get("refusal") or part.get("text")
            else:
                continue
            if isinstance(value, str):
                parts.append(value)
    return "".join(parts)


class ChatGPTAdapter:
    def __init__(
        self,
        settings: BrowserSettings,
        auth: AuthManager,
        secrets: SecretManager,
        *,
        http: httpx.AsyncClient | None = None,
        open_url: Callable[[str], object] = webbrowser.open,
    ) -> None:
        self._settings = settings
        self._auth = auth
        self._secrets = secrets
        self._strategy = ChatGPTAuthStrategy(settings, secrets)
        self._injected = http
        self._client: httpx.AsyncClient | None = http
        self._open_url = open_url
        self._authorization_pending = False
        self._plan_usage_denied = False
        self._application_eligible: bool | None = None
        self._blocked_reason: str | None = None

    async def initialize(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=30.0)

    async def close(self) -> None:
        if self._client is not None and self._injected is None:
            await self._client.aclose()
            self._client = None

    async def health_check(self) -> ProviderHealth:
        status = self._status()
        if status.state is AuthState.CONNECTED and USAGE_SCOPE in status.scopes:
            return ProviderHealth(True, None, ConnectionStatus.CONNECTED)
        if status.state in {
            AuthState.INTEGRATION_NOT_AVAILABLE,
            AuthState.SECRET_STORE_UNAVAILABLE,
        }:
            return ProviderHealth(False, status.detail, ConnectionStatus.UNAVAILABLE)
        return ProviderHealth(False, status.detail, ConnectionStatus.AUTHENTICATION_REQUIRED)

    async def connect(self) -> ConnectionStatus:
        health = await self.health_check()
        if health.status is not ConnectionStatus.AUTHENTICATION_REQUIRED:
            return health.status
        self._authorization_pending = True
        try:
            await ChatGPTLogin(
                self._strategy,
                self._secrets,
                agent_name=self._settings.browser_chatgpt_agent_name,
                http=self._http(),
                open_url=self._open_url,
            ).run()
            self._auth.authorization_restored("chatgpt")
        except InsufficientScope:
            self._plan_usage_denied = True
            self._blocked_reason = "ChatGPT plan-use permission was not granted during sign-in"
            raise
        except AuthorizationDenied:
            self._blocked_reason = "ChatGPT sign-in or consent was denied"
            raise
        finally:
            self._authorization_pending = False
        self._plan_usage_denied = False
        self._blocked_reason = None
        self._application_eligible = None
        return (await self.health_check()).status

    async def list_models(self) -> tuple[str, ...]:
        self._require_plan_scope()
        token = await self._auth.get_access_token("chatgpt")
        if USAGE_SCOPE not in self._status().scopes:
            raise InsufficientScope("ChatGPT plan usage permission is missing")
        return await transport.list_models(self._http(), token)

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        final: BrowserResponse | None = None
        async for event in self.stream(request):
            if event.type == "response.completed":
                final = event.response
        if final is None:
            raise ResponseIncomplete("ChatGPT stream ended without a completed response")
        return final

    async def stream(self, request: BrowserRequest) -> AsyncIterator[BrowserStreamEvent]:
        self._require_plan_scope()
        model = request.model or self._settings.browser_model
        if not model:
            raise ConfigurationError("A model is required; choose one from list_models()")
        if request.output_requirements:
            raise UnsupportedCapability("output_requirements are not supported for chatgpt")
        payload: dict[str, Any] = {
            "model": model,
            "input": [
                {"role": message.role, "content": message.content}
                for message in request.messages
                if message.role != "system"
            ],
            "store": False,
            "stream": True,
        }
        instructions = "\n\n".join(
            message.content for message in request.messages if message.role == "system"
        )
        if instructions:
            payload["instructions"] = instructions
        if not payload["input"]:
            raise ConfigurationError("At least one non-system message is required")

        started = datetime.now(UTC)
        text_parts: list[str] = []
        try:
            async with asyncio.timeout(request.timeout_seconds):
                token = await self._auth.get_access_token("chatgpt")
                if USAGE_SCOPE not in self._status().scopes:
                    raise InsufficientScope("ChatGPT plan usage permission is missing")
                async for item in transport.iter_response(self._http(), token, payload):
                    if item["type"] == "text.delta":
                        delta = item["delta"]
                        text_parts.append(delta)
                        yield BrowserStreamEvent(type="text.delta", delta=delta)
                        continue
                    body = item["response"]
                    streamed_text = "".join(text_parts)
                    completed_text = _completed_text(body)
                    if streamed_text and completed_text and streamed_text != completed_text:
                        raise ResponseInvalid(
                            "ChatGPT stream does not match the completed response"
                        )
                    text = streamed_text or completed_text
                    if not text:
                        raise ResponseIncomplete("ChatGPT returned no text")
                    if not streamed_text:
                        text_parts.append(text)
                        yield BrowserStreamEvent(type="text.delta", delta=text)
                    usage = body.get("usage") or {}
                    response = BrowserResponse(
                        request_id=request.request_id,
                        correlation_id=request.correlation_id,
                        provider="chatgpt",
                        text=text,
                        status=ExecutionStatus.COMPLETED,
                        finish_reason="stop",
                        input_tokens=usage.get("input_tokens"),
                        output_tokens=usage.get("output_tokens"),
                        started_at=started,
                        metadata={
                            "model": model,
                            "provider_response_id": body.get("id"),
                        },
                    )
                    self._application_eligible = True
                    self._blocked_reason = None
                    yield BrowserStreamEvent(type="response.completed", response=response)
        except TimeoutError:
            raise ExecutionTimeout("ChatGPT request timed out; outcome unknown") from None
        except PolicyBlocked as exc:
            self._blocked_reason = str(exc)
            raise

    def integration_status(self) -> dict[str, Any]:
        auth = self._status()
        try:
            registration = self._secrets.load_record(REGISTRATION)
        except SecretStoreError:
            registration = {}
        registered_client = str(registration.get("client_id", ""))
        registered = bool(registered_client and registered_client != FIRST_CLIENT_ID)
        authenticated = auth.state is AuthState.CONNECTED
        plan_authorized = USAGE_SCOPE in auth.scopes
        plan_eligible = (
            "eligible"
            if self._application_eligible is True
            else "not_authorized"
            if self._plan_usage_denied
            else "unverified"
        )
        blocked = bool(self._blocked_reason) or auth.state in {
            AuthState.EXPIRED,
            AuthState.REVOKED,
            AuthState.REAUTHORIZATION_REQUIRED,
        }
        unavailable = auth.state in {
            AuthState.INTEGRATION_NOT_AVAILABLE,
            AuthState.SECRET_STORE_UNAVAILABLE,
        }
        return {
            "registered": registered,
            "configured": not unavailable,
            "authorization_pending": self._authorization_pending,
            "authenticated": authenticated,
            "plan_authorized": plan_authorized,
            "plan_eligible": plan_eligible,
            "application_eligible": (
                "eligible"
                if self._application_eligible is True
                else "blocked"
                if self._application_eligible is False
                else "unverified"
            ),
            "healthy": authenticated and USAGE_SCOPE in auth.scopes,
            "operational": self._application_eligible is True,
            "blocked": blocked,
            "blocked_reason": self._blocked_reason or (auth.detail if blocked else None),
            "unavailable": unavailable,
        }

    def _status(self) -> AuthStatus:
        return self._auth.status("chatgpt")

    def _require_plan_scope(self) -> None:
        status = self._status()
        if status.state is not AuthState.CONNECTED:
            raise AuthenticationRequired("ChatGPT must be authenticated before provider requests")
        if USAGE_SCOPE not in status.scopes:
            raise InsufficientScope("ChatGPT plan usage permission is missing; sign in again")

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            raise ConfigurationError("ChatGPT adapter is not initialized")
        return self._client

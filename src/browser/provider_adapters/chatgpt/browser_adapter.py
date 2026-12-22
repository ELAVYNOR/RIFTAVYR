from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from browser.browser_methods.input_delivery import BrowserSubmissionReceipt
from browser.contracts.errors import (
    ConfigurationError,
    ExecutionTimeout,
    ResponseIncomplete,
    ResponseInvalid,
)
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus, ExecutionStatus


@dataclass(frozen=True, slots=True)
class BrowserInteractionResult:
    text: str
    provider_conversation_id: str | None = None
    model: str | None = None
    finish_reason: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)


class ChatGPTBrowserClient(Protocol):
    async def initialize(self) -> None: ...

    async def health_check(self) -> ProviderHealth: ...

    def integration_status(self) -> dict[str, Any]: ...

    async def connect(self) -> ConnectionStatus: ...

    async def send_input(self, request: BrowserRequest) -> BrowserSubmissionReceipt: ...

    async def receive_output(
        self, request: BrowserRequest, receipt: BrowserSubmissionReceipt | None = None
    ) -> BrowserInteractionResult: ...

    async def submit_and_capture(self, request: BrowserRequest) -> BrowserInteractionResult: ...

    async def lookup_response(self, request: BrowserRequest) -> BrowserInteractionResult | None: ...

    async def close(self) -> None: ...


class BrowserChatGPTAdapter:
    """Provider adapter that delegates ChatGPT website interaction to a browser client.

    The browser client owns Playwright details. This adapter translates its completed
    interaction result into the provider-neutral BrowserResponse contract.
    """

    application_id = "chatgpt"
    execution_mode = "browser"

    def __init__(self, client: ChatGPTBrowserClient) -> None:
        self._client = client
        self._initialized = False

    async def initialize(self) -> None:
        await self._client.initialize()
        self._initialized = True

    async def health_check(self) -> ProviderHealth:
        if not self._initialized:
            return ProviderHealth(
                False,
                "ChatGPT login is required in the persistent browser profile",
                ConnectionStatus.AUTHENTICATION_REQUIRED,
            )
        return await self._client.health_check()

    def integration_status(self) -> dict[str, Any]:
        return self._client.integration_status()

    async def connect(self) -> ConnectionStatus:
        if not self._initialized:
            await self.initialize()
        return await self._client.connect()

    async def send_input(self, request: BrowserRequest) -> BrowserSubmissionReceipt:
        self._validate_request(request)
        sender = getattr(self._client, "send_input", None)
        if sender is None:
            raise ConfigurationError("Browser client does not expose independent input delivery")
        try:
            receipt = await sender(request)
        except TimeoutError:
            raise ExecutionTimeout(
                "ChatGPT browser input delivery timed out; provider outcome is unknown"
            ) from None
        if not isinstance(receipt, BrowserSubmissionReceipt):
            raise ResponseInvalid(
                "ChatGPT browser client returned an unsupported submission receipt"
            )
        return receipt

    async def receive_output(
        self,
        request: BrowserRequest,
        receipt: BrowserSubmissionReceipt | None = None,
    ) -> BrowserResponse:
        self._validate_request(request)
        receiver = getattr(self._client, "receive_output", None)
        if receiver is None:
            raise ConfigurationError("Browser client does not expose independent output capture")
        started_at = datetime.now(UTC)
        try:
            result = await receiver(request, receipt)
        except TimeoutError:
            raise ExecutionTimeout("ChatGPT browser response capture timed out") from None
        return self._to_response(request, result, started_at=started_at)

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        self._validate_request(request)
        started_at = datetime.now(UTC)
        try:
            result = await self._client.submit_and_capture(request)
        except TimeoutError:
            raise ExecutionTimeout(
                "ChatGPT browser request timed out; provider outcome is unknown"
            ) from None
        return self._to_response(request, result, started_at=started_at)

    async def lookup_response(self, request: BrowserRequest) -> BrowserResponse | None:
        """Observe an already-submitted turn without sending another prompt."""
        self._validate_request(request)
        try:
            result = await self._client.lookup_response(request)
        except TimeoutError:
            raise ExecutionTimeout(
                "Timed out while checking the existing ChatGPT response"
            ) from None
        if result is None:
            return None
        return self._to_response(request, result, started_at=None)

    def _validate_request(self, request: BrowserRequest) -> None:
        if not self._initialized:
            raise ConfigurationError(
                "BrowserChatGPTAdapter.initialize() must be called before execution"
            )
        if request.provider.strip().lower() != self.application_id:
            raise ConfigurationError(
                f"BrowserChatGPTAdapter cannot handle provider: {request.provider}"
            )
        if not request.messages or request.messages[-1].role != "user":
            raise ConfigurationError("A ChatGPT browser request must end with a user message")

    def _to_response(
        self,
        request: BrowserRequest,
        result: BrowserInteractionResult,
        *,
        started_at: datetime | None,
    ) -> BrowserResponse:
        if not isinstance(result, BrowserInteractionResult):
            raise ResponseInvalid("ChatGPT browser client returned an unsupported result type")
        if not isinstance(result.text, str) or not result.text.strip():
            raise ResponseIncomplete(
                "ChatGPT browser interaction completed without an assistant response"
            )

        metadata: dict[str, Any] = {
            "execution_mode": self.execution_mode,
            **dict(result.metadata),
        }
        if metadata.get("response_completed") is not True:
            raise ResponseIncomplete("ChatGPT browser response was not explicitly marked complete")
        response_hash = metadata.get("response_sha256")
        if not isinstance(response_hash, str) or len(response_hash) != 64:
            raise ResponseInvalid("ChatGPT browser response is missing its SHA-256 integrity hash")
        if not all(character in "0123456789abcdef" for character in response_hash):
            raise ResponseInvalid("ChatGPT browser response integrity hash is malformed")
        if response_hash != hashlib.sha256(result.text.encode("utf-8")).hexdigest():
            raise ResponseInvalid("ChatGPT browser response content does not match its integrity hash")
        if metadata.get("response_character_count") != len(result.text):
            raise ResponseInvalid("ChatGPT browser response length does not match its metadata")
        if result.provider_conversation_id:
            metadata["provider_conversation_id"] = result.provider_conversation_id
        if result.model:
            metadata["model"] = result.model

        return BrowserResponse(
            request_id=request.request_id,
            correlation_id=request.correlation_id,
            provider=self.application_id,
            text=result.text,
            status=ExecutionStatus.COMPLETED,
            finish_reason=result.finish_reason,
            started_at=started_at,
            metadata=metadata,
        )

    async def close(self) -> None:
        if self._initialized:
            await self._client.close()
            self._initialized = False

"""QITO-owned adapter for the authenticated browser gateway.

The adapter exposes the browser package only behind QITO's ModelTransport contract.
QITO configuration chooses this transport; browser settings cannot switch to HTTP.
"""
from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import AsyncIterator

from browser.browser_gateway import BrowserGateway
from browser.config.settings import BrowserSettings
from browser.contracts.requests import BrowserMessage, BrowserRequest
from browser.contracts.states import ExecutionStatus
from riftavyr_local import browser_dir

from .intake import browser_attachment_prompt
from .runtime_config import AIExecutionSettings
from .transport import TransportChunk, TransportError, TransportReply, TransportRequest, validated_task_package


class BrowserGatewayTransport:
    def __init__(self, settings: AIExecutionSettings) -> None:
        self._settings = settings
        from .governance import browser_run
        profile = settings.browser.profile
        browser_settings = BrowserSettings(
            browser_application=settings.browser.provider,
            browser_model=None,  # Never inherit a legacy model override from browser .env.
            browser_chatgpt_mode="browser",
            browser_account_id=profile,
            browser_headless=settings.browser.headless,
            browser_data_dir=browser_dir(profile, scoped_run=browser_run()),
        )
        self._gateway = BrowserGateway(browser_settings)
        self._initialized = False
        self._initialize_lock = asyncio.Lock()

    async def _ensure_initialized(self) -> None:
        if self._initialized:
            return
        async with self._initialize_lock:
            if not self._initialized:
                await self._gateway.initialize()
                self._initialized = True

    def _browser_request(self, request: TransportRequest) -> BrowserRequest:
        package = validated_task_package(request)
        if package.execution.transport != "browser":
            raise TransportError("task package transport does not match the configured browser transport")
        if package.execution.provider != self._settings.browser.provider:
            raise TransportError("task-package provider does not match QITO's configured browser provider")
        if any(item.get("role") not in {"system", "user", "assistant"}
               or not isinstance(item.get("content"), str) for item in package.messages):
            raise TransportError("ChatGPT browser transport requires system/user/assistant messages with text content")
        if not request.task_json_path:
            raise TransportError("browser request is missing its final JSON attachment")
        path = Path(request.task_json_path)
        try:
            if path.suffix.lower() != ".json" or path.read_bytes() != request.serialized_package:
                raise TransportError("browser attachment does not match the validated task package")
        except OSError as exc:
            raise TransportError("browser JSON attachment is unavailable") from exc
        prompt = browser_attachment_prompt(package)
        return BrowserRequest(
            request_id=package.request_id,
            correlation_id=request.correlation_id or package.request_id,
            provider=package.execution.provider,
            model=None,
            account_id=self._settings.browser.profile,
            conversation_id=package.conversation_id,
            messages=(BrowserMessage(role="user", content=prompt),),
            attachments=(str(path.resolve()),),
            timeout_seconds=float(request.timeout_sec or 120.0),
            metadata={"transport": "qito-browser", "task_sha256": hashlib.sha256(request.serialized_package).hexdigest()},
        )

    @staticmethod
    def _completed_reply(request: TransportRequest, browser_request: BrowserRequest, response) -> TransportReply:
        if response.request_id != browser_request.request_id or response.correlation_id != browser_request.correlation_id:
            raise TransportError("browser response identity does not match the submitted request")
        if response.provider != browser_request.provider:
            raise TransportError("browser response provider does not match the selected provider")
        if response.status is not ExecutionStatus.COMPLETED:
            raise TransportError(
                f"ChatGPT browser request ended with status {response.status.value}",
                retryable=response.status in {
                    ExecutionStatus.PROVIDER_UNAVAILABLE,
                    ExecutionStatus.RATE_LIMITED,
                    ExecutionStatus.TIMEOUT,
                },
            )
        text = response.text
        if not isinstance(text, str) or not text.strip():
            raise TransportError("browser returned empty response text")
        metadata = dict(getattr(response, "metadata", {}) or {})
        if metadata.get("submission_confirmed") is not True or metadata.get("completion_verified") is not True:
            raise TransportError("browser did not verify submission and completion")
        if tuple(metadata.get("submitted_attachment_names") or ()) != tuple(Path(p).name for p in browser_request.attachments):
            raise TransportError("browser did not confirm the JSON attachment")
        prompt_hash = hashlib.sha256(browser_request.messages[-1].content.encode("utf-8")).hexdigest()
        if metadata.get("submitted_prompt_sha256") != prompt_hash:
            raise TransportError("browser response does not match the submitted prompt")
        if metadata.get("response_sha256") != hashlib.sha256(text.encode("utf-8")).hexdigest():
            raise TransportError("browser response integrity check failed")
        if metadata.get("response_character_count") != len(text):
            raise TransportError("browser response length does not match capture")
        return TransportReply(
            text=text,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            cost_usd=response.cost_usd,
            model=str(metadata.get("model") or request.model),
            finish_reason=response.finish_reason or "stop",
            raw={"browser_request_id": response.request_id,
                 "browser_correlation_id": response.correlation_id,
                 "provider_metadata": metadata},
        )

    async def generate(self, request: TransportRequest) -> TransportReply:
        browser_request = self._browser_request(request)
        await self._ensure_initialized()
        response = await self._gateway.generate(browser_request)
        return self._completed_reply(request, browser_request, response)

    async def stream(self, request: TransportRequest) -> AsyncIterator[TransportChunk]:
        browser_request = self._browser_request(request)
        await self._ensure_initialized()
        completed = None
        async for event in self._gateway.stream(browser_request):
            if event.type == "response.completed" and event.response is not None:
                if completed is not None:
                    raise TransportError("browser returned multiple completion events")
                completed = self._completed_reply(request, browser_request, event.response)
        if completed is None:
            raise TransportError("browser stream ended without a verified completed response")
        # Browser deltas can be partial; the completed capture is authoritative.
        yield TransportChunk(text=completed.text, input_tokens=completed.input_tokens,
                             output_tokens=completed.output_tokens, cost_usd=completed.cost_usd,
                             finish_reason=completed.finish_reason, model=completed.model,
                             raw=completed.raw)

    async def aclose(self) -> None:
        if self._initialized:
            await self._gateway.shutdown()
            self._initialized = False


__all__ = ["BrowserGatewayTransport"]

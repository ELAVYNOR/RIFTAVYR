from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Locator, Page
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from browser.browser_manager.context_manager import ManagedContext, ProfileMode
from browser.browser_manager.engine import BrowserEngine
from browser.browser_methods.input_delivery import BrowserSubmissionReceipt, InputDelivery
from browser.browser_methods.output_capture import MESSAGE_SNAPSHOT_JS, USER_TEXT_JS, OutputCapture
from browser.config.settings import BrowserSettings, get_settings
from browser.contracts.errors import (
    AuthenticationRequired,
    BrowserUIChanged,
    ComposerNotFound,
    ConversationMappingMissing,
    HumanVerificationRequired,
    PageUnavailable,
    RateLimited,
    ResponseIncomplete,
    ResponseInterrupted,
    SubmissionNotConfirmed,
    UnsupportedCapability,
)
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserRequest
from browser.contracts.states import ConnectionStatus
from browser.provider_adapters.chatgpt.browser_adapter import BrowserInteractionResult
from browser.storage.database import Database
from browser.storage.submission_store import StoredSubmission, SubmissionStore

CHATGPT_HOME = "https://chatgpt.com/"
CHATGPT_ORIGINS = (
    "https://chatgpt.com",
    "https://chat.openai.com",
    "https://auth.openai.com",
    "https://auth0.openai.com",
    "https://accounts.google.com",
    "https://appleid.apple.com",
    "https://login.microsoftonline.com",
)

COMPOSER_SELECTORS = (
    'textarea[data-testid="prompt-textarea"]',
    '[contenteditable="true"][data-testid="prompt-textarea"]',
    "#prompt-textarea",
    '[contenteditable="true"][role="textbox"]',
)
SEND_SELECTORS = (
    'button[data-testid="send-button"]',
    'button[aria-label="Send prompt"]',
    'button[aria-label="Send"]',
)
ASSISTANT_SELECTOR = '[data-message-author-role="assistant"]'
USER_SELECTOR = '[data-message-author-role="user"]'
MESSAGE_SELECTOR = "[data-message-author-role]"
STOP_SELECTORS = (
    'button[data-testid="stop-button"]',
    'button[aria-label*="Stop generating" i]',
    'button[aria-label*="Stop" i]',
)
COMPLETE_SELECTORS = (
    'button[data-testid="regenerate-button"]',
    'button[aria-label*="Regenerate" i]',
    'button[title*="Regenerate" i]',
)
CHALLENGE_TEXT = (
    "verify you are human",
    "complete the security check",
    "unusual activity",
    "security challenge",
)
RATE_LIMIT_TEXT = (
    "you've reached the current usage limit",
    "you have reached your usage limit",
    "too many requests",
    "please try again later",
)
INTERRUPTED_TEXT = (
    "there was an error generating a response",
    "network error",
    "response was interrupted",
    "continue generating",
)

OUTSIDE_TEXT_SCRIPT = """(selector) => {
    const clone = document.body ? document.body.cloneNode(true) : null;
    if (!clone) return '';
    clone.querySelectorAll(selector).forEach(node => node.remove());
    clone.querySelectorAll('script,style,noscript,template').forEach(node => node.remove());
    return clone.textContent || '';
}"""

RESPONSE_STATE_SCRIPT = """(args) => {
    const normalize = value => (value || '').replace(/\\s+/g, ' ').trim();
    const inMessage = node => !!node.closest(args.messageSelector);
    const outside = (() => {
        const clone = document.body ? document.body.cloneNode(true) : null;
        if (!clone) return '';
        clone.querySelectorAll(args.messageSelector).forEach(node => node.remove());
        clone.querySelectorAll('script,style,noscript,template').forEach(node => node.remove());
        return (clone.textContent || '').replace(/\\s+/g, ' ').toLowerCase();
    })();
    if (args.challengeText.some(term => outside.includes(term))) {
        return {state: 'verification_required'};
    }
    if (args.rateLimitText.some(term => outside.includes(term))) {
        return {state: 'rate_limited'};
    }

    const nodes = [...document.querySelectorAll(args.messageSelector)];
    const users = nodes.filter(node =>
        node.getAttribute('data-message-author-role') === 'user'
    );
    const userOrdinal = args.userOrdinal;
    const matchedUser = args.userMessageId
        ? users.find(node =>
            (node.getAttribute('data-message-id') || node.id) === args.userMessageId)
        : users[userOrdinal];
    if (!matchedUser || normalize((""" + USER_TEXT_JS + """)(matchedUser)) !== normalize(args.prompt)) {
        return false;
    }

    const matchedUserOrdinal = users.indexOf(matchedUser);
    const userPosition = nodes.indexOf(matchedUser);
    const nextUserPosition = matchedUserOrdinal + 1 < users.length
        ? nodes.indexOf(users[matchedUserOrdinal + 1])
        : nodes.length;
    const assistants = nodes.slice(userPosition + 1, nextUserPosition).filter(node =>
        node.getAttribute('data-message-author-role') === 'assistant');
    if (!assistants.length) return false;

    const assistant = assistants[assistants.length - 1];
    const answer = (assistant.innerText || '').trim();
    const alerts = [...document.querySelectorAll('[role="alert"]')]
        .filter(node => !inMessage(node))
        .map(node => node.textContent || '').join(' ').toLowerCase();
    if (args.interruptedText.some(term => alerts.includes(term))) {
        return {state: 'interrupted'};
    }

    const generating = args.stopSelectors.some(selector =>
        document.querySelector(selector)
    );
    const completionControl = args.completeSelectors.some(selector =>
        document.querySelector(selector)
    );
    if (answer && !generating && completionControl) {
        return {state: 'complete'};
    }
    return false;
}"""


@dataclass(slots=True)
class _AccountSession:
    engine: BrowserEngine
    managed: ManagedContext
    pages: dict[str, Page] = field(default_factory=dict)
    managed_key: str = "default"
    thread_ids: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _PreparedSubmission:
    receipt: BrowserSubmissionReceipt
    prompt: str
    prompt_metadata: dict[str, Any]
    provider_conversation_id: str | None
    requested_model: str | None
    page: Page


class ChatGPTUIClient:
    """Playwright UI client that never attempts to solve verification challenges."""

    def __init__(
        self,
        settings: BrowserSettings | None = None,
        *,
        engine_factory: Callable[..., BrowserEngine] = BrowserEngine,
    ) -> None:
        self._settings = settings or get_settings()
        self._engine_factory = engine_factory
        self._sessions: dict[str, _AccountSession] = {}
        self._account_locks: dict[str, asyncio.Lock] = {}
        self._conversation_locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._authenticated_accounts: set[str] = set()
        self._initialized = False
        self._account_id = (getattr(self._settings, "browser_account_id", "default") or "default").strip()
        self._input_delivery = InputDelivery()
        self._output_capture = OutputCapture()
        self._submission_database = Database(
            self._settings.browser_data_dir / "database" / "browser.db"
        )
        self._submission_store = SubmissionStore(self._submission_database)

    async def initialize(self) -> None:
        """Start the persistent ChatGPT session and inspect readiness.

        Authentication and provider-side verification states are reported by
        ``health_check`` so the browser remains available for interactive sign-in.
        """
        await self._submission_database.initialize()
        self._initialized = True
        await self.initialize_account(self._account_id)

    async def initialize_account(self, account_id: str) -> ProviderHealth:
        if not account_id or not account_id.strip():
            raise ValueError("account_id must be non-empty")
        account_id = account_id.strip()
        session = await self._get_session(account_id)
        page = await self._get_or_create_page(session, account_id)
        try:
            await self._open_chatgpt(page, CHATGPT_HOME)
            await self._raise_for_blocking_state(page)
            if await self._find_composer(page) is None:
                self._authenticated_accounts.discard(account_id)
                return ProviderHealth(
                    False, "ChatGPT composer is unavailable", ConnectionStatus.UNAVAILABLE
                )
            self._authenticated_accounts.add(account_id)
            return ProviderHealth(True, None, ConnectionStatus.CONNECTED)
        except AuthenticationRequired as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.AUTHENTICATION_REQUIRED)
        except HumanVerificationRequired as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.POLICY_BLOCKED)
        except RateLimited as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.UNAVAILABLE)
        except (PageUnavailable, BrowserUIChanged, PlaywrightError) as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.UNAVAILABLE)

    async def health_check(self, account_id: str | None = None) -> ProviderHealth:
        account_id = account_id or self._account_id
        session = self._sessions.get(account_id)
        if session is None:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(
                False, "ChatGPT browser session is not initialized", ConnectionStatus.DISCONNECTED
            )
        try:
            if not session.engine.connected:
                self._authenticated_accounts.discard(account_id)
                return ProviderHealth(
                    False,
                    "ChatGPT browser process is not running",
                    ConnectionStatus.DISCONNECTED,
                )
            page = self._first_live_page(session)
            if page is None:
                self._authenticated_accounts.discard(account_id)
                return ProviderHealth(
                    False, "ChatGPT page is not open", ConnectionStatus.DISCONNECTED
                )
            await self._raise_for_blocking_state(page)
            if await self._find_composer(page) is None:
                self._authenticated_accounts.discard(account_id)
                return ProviderHealth(
                    False, "ChatGPT composer is unavailable", ConnectionStatus.UNAVAILABLE
                )
            self._authenticated_accounts.add(account_id)
            return ProviderHealth(True, None, ConnectionStatus.CONNECTED)
        except AuthenticationRequired as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.AUTHENTICATION_REQUIRED)
        except HumanVerificationRequired as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.POLICY_BLOCKED)
        except RateLimited as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.UNAVAILABLE)
        except (PageUnavailable, BrowserUIChanged, PlaywrightError) as exc:
            self._authenticated_accounts.discard(account_id)
            return ProviderHealth(False, str(exc), ConnectionStatus.UNAVAILABLE)

    async def connect(self) -> ConnectionStatus:
        if not self._initialized:
            await self.initialize()
        health = await self.health_check()
        return health.status

    def integration_status(self) -> dict[str, Any]:
        authenticated = self._account_id in self._authenticated_accounts
        return {
            "registered": False,
            "configured": True,
            "authorization_pending": False,
            "authenticated": authenticated,
            "plan_authorized": False,
            "plan_eligible": "not_applicable",
            "application_eligible": "unverified",
            "healthy": authenticated,
            "operational": authenticated,
            "blocked": False,
            "blocked_reason": None,
            "unavailable": False,
        }

    async def send_input(self, request: BrowserRequest) -> BrowserSubmissionReceipt:
        """Submit one task and persist its receipt without waiting for model output."""
        self._validate_browser_request(request)
        conversation_key = request.conversation_id or request.request_id
        lock = self._conversation_locks.setdefault(
            (request.account_id, conversation_key), asyncio.Lock()
        )
        async with lock, asyncio.timeout(request.timeout_seconds):
            prepared = await self._send_input_locked(request)
            return prepared.receipt

    async def receive_output(
        self,
        request: BrowserRequest,
        receipt: BrowserSubmissionReceipt | None = None,
    ) -> BrowserInteractionResult:
        """Capture the response associated with an existing persisted submission."""
        self._validate_browser_request(request)
        conversation_key = request.conversation_id or request.request_id
        lock = self._conversation_locks.setdefault(
            (request.account_id, conversation_key), asyncio.Lock()
        )
        async with lock, asyncio.timeout(request.timeout_seconds):
            stored = await self._submission_store.get(request.request_id)
            if stored is None:
                raise SubmissionNotConfirmed(
                    "No persisted submission receipt exists for this request"
                )
            persisted = stored.receipt
            if (
                persisted.correlation_id != request.correlation_id
                or persisted.account_id != request.account_id
                or stored.conversation_key != conversation_key
                or not persisted.submitted
            ):
                raise SubmissionNotConfirmed("Submission receipt does not match this browser task")
            if receipt is not None and receipt != persisted:
                raise SubmissionNotConfirmed(
                    "Provided submission receipt does not match persisted receipt"
                )
            result = await self._receive_output_locked(request, persisted, stored)
            if result is None:
                raise ResponseIncomplete("ChatGPT has not completed the submitted response")
            return result

    async def submit_and_capture(self, request: BrowserRequest) -> BrowserInteractionResult:
        """Compatibility orchestration over independent input and output delivery."""
        self._validate_browser_request(request)
        conversation_key = request.conversation_id or request.request_id
        lock = self._conversation_locks.setdefault(
            (request.account_id, conversation_key), asyncio.Lock()
        )
        async with lock, asyncio.timeout(request.timeout_seconds):
            prepared = await self._send_input_locked(request)
            stored = await self._submission_store.get(request.request_id)
            if stored is None:
                raise SubmissionNotConfirmed("Submission receipt was not persisted")
            result = await self._receive_output_locked(
                request,
                prepared.receipt,
                stored,
                prompt=prepared.prompt,
                prompt_metadata=prepared.prompt_metadata,
                provider_conversation_id=prepared.provider_conversation_id,
                requested_model=prepared.requested_model,
                page=prepared.page,
            )
            if result is None:
                raise ResponseIncomplete("ChatGPT has not completed the submitted response")
            return result

    @staticmethod
    def _validate_browser_request(request: BrowserRequest) -> None:
        if not request.provider or request.provider.strip().lower() != "chatgpt":
            raise PageUnavailable("ChatGPT UI client only supports the chatgpt provider")
        if not request.messages or request.messages[-1].role != "user":
            raise BrowserUIChanged("Browser requests must end with a user message")

    async def _send_input_locked(self, request: BrowserRequest) -> _PreparedSubmission:
        if not self._initialized:
            raise PageUnavailable("ChatGPT UI client is not initialized")
        conversation_key = request.conversation_id or request.request_id
        if request.account_id not in self._sessions:
            await self.initialize_account(request.account_id)
        session = await self._get_session(request.account_id)
        remote_id = self._known_thread_id(session, request)
        self._validate_history_mapping(request, remote_id)
        page = await self._get_or_create_page(session, conversation_key, remote_id=remote_id)
        await self._open_chatgpt(
            page, f"https://chatgpt.com/c/{remote_id}" if remote_id else CHATGPT_HOME
        )
        await self._raise_for_blocking_state(page)
        composer = await self._find_composer(page)
        if composer is None:
            raise ComposerNotFound("ChatGPT message composer was not found")
        self._authenticated_accounts.add(request.account_id)

        requested_model = request.model or self._settings.browser_model
        if requested_model:
            await self._select_model(page, requested_model)
        has_prior_dialogue = any(
            message.role in {"user", "assistant"} for message in request.messages[:-1]
        )
        prompt, prompt_metadata = self._build_prompt(request, continuing=has_prior_dialogue)
        user_before = await page.locator(USER_SELECTOR).count()
        send = await self._find_send_button(page)
        receipt = await self._input_delivery.deliver(
            page=page,
            composer=composer,
            send_button=send,
            prompt=prompt,
            attachment_paths=request.attachments,
            request_id=request.request_id,
            correlation_id=request.correlation_id,
            account_id=request.account_id,
            user_message_count_before=user_before,
            is_textarea=self._is_textarea,
            normalize_text=self._normalize_message_text,
            confirm_submission=self._confirm_submission,
            attachment_sha256=request.metadata.get("task_sha256"),
        )
        provider_conversation_id = self._thread_id_from_url(page.url) or remote_id
        if request.conversation_id and provider_conversation_id:
            session.thread_ids[request.conversation_id] = provider_conversation_id
            session.pages[request.conversation_id] = page
        await self._submission_store.save(
            receipt,
            conversation_key=conversation_key,
            provider_conversation_id=provider_conversation_id,
        )
        return _PreparedSubmission(
            receipt=receipt,
            prompt=prompt,
            prompt_metadata=prompt_metadata,
            provider_conversation_id=provider_conversation_id,
            requested_model=requested_model,
            page=page,
        )

    async def _receive_output_locked(
        self,
        request: BrowserRequest,
        receipt: BrowserSubmissionReceipt,
        stored: StoredSubmission,
        *,
        prompt: str | None = None,
        prompt_metadata: dict[str, Any] | None = None,
        provider_conversation_id: str | None = None,
        requested_model: str | None = None,
        page: Page | None = None,
        wait_for_completion: bool = True,
    ) -> BrowserInteractionResult | None:
        if not self._initialized:
            raise PageUnavailable("ChatGPT UI client is not initialized")
        has_prior_dialogue = any(
            message.role in {"user", "assistant"} for message in request.messages[:-1]
        )
        expected_prompt, expected_metadata = self._build_prompt(
            request, continuing=has_prior_dialogue
        )
        expected_hash = hashlib.sha256(expected_prompt.encode("utf-8")).hexdigest()
        if expected_hash != receipt.prompt_sha256:
            raise SubmissionNotConfirmed(
                "Request prompt does not match persisted submission receipt"
            )
        if tuple(Path(p).name for p in request.attachments) != receipt.attachment_names:
            raise SubmissionNotConfirmed("Request attachments do not match persisted submission receipt")
        prompt = prompt or expected_prompt
        prompt_metadata = prompt_metadata or expected_metadata
        session = await self._get_session(request.account_id)
        provider_conversation_id = (
            provider_conversation_id
            or stored.provider_conversation_id
            or self._known_thread_id(session, request)
        )
        if page is None:
            if not provider_conversation_id:
                raise ConversationMappingMissing(
                    "Submitted task has no provider conversation mapping"
                )
            page = await self._get_or_create_page(
                session, stored.conversation_key, remote_id=provider_conversation_id
            )
            await self._open_chatgpt(page, f"https://chatgpt.com/c/{provider_conversation_id}")
        if wait_for_completion:
            await self._wait_for_completed_answer(page, prompt, receipt)
        else:
            state = await page.evaluate(
                RESPONSE_STATE_SCRIPT, self._response_state_args(prompt, receipt)
            )
            if not isinstance(state, dict) or state.get("state") != "complete":
                return None
        await self._raise_for_blocking_state(page)
        captured = await self._output_capture.extract(page, prompt, receipt)
        if stored.state == "completed" and (
            stored.response_sha256 != captured.sha256
            or stored.response_character_count != captured.character_count
        ):
            raise ResponseIncomplete(
                "Recaptured response does not match the stored completion receipt"
            )
        await self._submission_store.mark_completed(
            request.request_id,
            response_sha256=captured.sha256,
            response_character_count=captured.character_count,
        )
        parsed = urlsplit(page.url)
        return self._interaction_result(
            captured.text,
            provider_conversation_id,
            requested_model or request.model or self._settings.browser_model,
            {
                "capture_source": "chatgpt_ui",
                "conversation_path": parsed.path,
                "account_id": request.account_id,
                "application_conversation_id": request.conversation_id,
                "request_id": request.request_id,
                "correlation_id": request.correlation_id,
                "submission_confirmed": True,
                "submitted_prompt_sha256": receipt.prompt_sha256,
                "submitted_attachment_names": list(receipt.attachment_names),
                "submitted_at": receipt.submitted_at.isoformat(),
                **self._output_capture.metadata(captured),
                **prompt_metadata,
            },
        )

    @staticmethod
    def _normalize_message_text(value: str) -> str:
        return " ".join(value.split())

    @classmethod
    def _correlated_assistant_index(
        cls,
        messages: list[dict[str, str]],
        prompt: str,
        user_message_count_before: int | None = None,
        user_message_id: str | None = None,
    ) -> int | None:
        """Return assistant ordinal associated with the submitted user turn."""
        user_positions = [
            index for index, message in enumerate(messages) if message.get("role") == "user"
        ]
        if not user_positions:
            return None

        if user_message_id:
            matching_positions = [
                index
                for index in user_positions
                if messages[index].get("messageId") == user_message_id
            ]
            if len(matching_positions) != 1:
                return None
            user_position = matching_positions[0]
            user_ordinal = user_positions.index(user_position)
        else:
            user_ordinal = (
                len(user_positions) - 1
                if user_message_count_before is None
                else user_message_count_before
            )
            if user_ordinal < 0 or user_ordinal >= len(user_positions):
                return None
            user_position = user_positions[user_ordinal]
        user_text = messages[user_position].get("text", "")
        if cls._normalize_message_text(user_text) != cls._normalize_message_text(prompt):
            return None

        next_user_position = (
            user_positions[user_ordinal + 1]
            if user_ordinal + 1 < len(user_positions)
            else len(messages)
        )
        assistant_positions = [
            index
            for index, message in enumerate(messages)
            if user_position < index < next_user_position and message.get("role") == "assistant"
        ]
        if not assistant_positions:
            return None

        target_position = assistant_positions[-1]
        return sum(
            1 for message in messages[:target_position] if message.get("role") == "assistant"
        )

    async def _message_snapshot(self, page: Page) -> list[dict[str, str]]:
        snapshot: list[dict[str, str]] = await page.locator(MESSAGE_SELECTOR).evaluate_all(
            MESSAGE_SNAPSHOT_JS
        )
        return snapshot

    @staticmethod
    def _response_state_args(prompt: str, receipt: BrowserSubmissionReceipt) -> dict[str, Any]:
        return {
            "messageSelector": MESSAGE_SELECTOR,
            "prompt": prompt,
            "userOrdinal": receipt.user_message_count_before,
            "userMessageId": receipt.provider_user_message_id,
            "stopSelectors": list(STOP_SELECTORS),
            "completeSelectors": list(COMPLETE_SELECTORS),
            "interruptedText": list(INTERRUPTED_TEXT),
            "challengeText": list(CHALLENGE_TEXT),
            "rateLimitText": list(RATE_LIMIT_TEXT),
        }

    async def close(self) -> None:
        sessions, self._sessions = tuple(self._sessions.values()), {}
        failures: list[Exception] = []
        for session in sessions:
            try:
                await session.engine.shutdown()
            except Exception as exc:  # noqa: BLE001
                failures.append(exc)
        self._account_locks.clear()
        self._conversation_locks.clear()
        self._authenticated_accounts.clear()
        if failures:
            raise PageUnavailable(
                f"{len(failures)} ChatGPT browser session(s) failed to shut down"
            ) from failures[0]

    async def _get_session(self, account_id: str) -> _AccountSession:
        existing = self._sessions.get(account_id)
        if existing is not None:
            return existing
        lock = self._account_locks.setdefault(account_id, asyncio.Lock())
        async with lock:
            existing = self._sessions.get(account_id)
            if existing is not None:
                return existing
            engine = self._engine_factory(
                self._settings.browser_data_dir,
                headless=self._settings.browser_headless,
                application_id="chatgpt",
                account_id=account_id,
                allowed_origins=CHATGPT_ORIGINS,
            )
            try:
                await engine.start(persistent_profile=True)
                managed = await engine.create_context(ProfileMode.PERSISTENT)
            except BaseException:
                await engine.shutdown()
                raise
            session = _AccountSession(engine, managed, managed_key=account_id)
            self._sessions[account_id] = session
            return session

    async def _get_or_create_page(
        self, session: _AccountSession, key: str, *, remote_id: str | None = None
    ) -> Page:
        page = session.pages.get(key)
        if page is not None and not page.is_closed():
            return page
        if key == getattr(session, "managed_key", self._account_id):
            page = self._first_live_page(session)
            if page is not None:
                session.pages[key] = page
                page.set_default_timeout(0)
                return page
        page = await session.managed.new_page()
        page.set_default_timeout(0)
        session.pages[key] = page
        if remote_id:
            await self._open_chatgpt(page, f"https://chatgpt.com/c/{remote_id}")
        return page

    @staticmethod
    def _first_live_page(session: _AccountSession) -> Page | None:
        for page in session.pages.values():
            if not page.is_closed():
                return page
        for page in session.managed.context.pages:
            if not page.is_closed():
                return page
        return None

    async def _open_chatgpt(self, page: Page, url: str) -> None:
        if page.is_closed():
            raise PageUnavailable("ChatGPT browser page was closed")
        try:
            current, target = urlsplit(page.url), urlsplit(url)
            if (
                current.scheme == target.scheme
                and current.netloc == target.netloc
                and current.path == target.path
            ):
                return
            response = await page.goto(url, wait_until="domcontentloaded", timeout=0)
            if response is not None and response.status >= 400:
                raise PageUnavailable(f"ChatGPT page returned HTTP {response.status}")
        except PageUnavailable:
            raise
        except PlaywrightError as exc:
            raise PageUnavailable("ChatGPT website could not be opened") from exc

    async def _raise_for_blocking_state(self, page: Page) -> None:
        if page.is_closed():
            raise PageUnavailable("ChatGPT browser page was closed")
        url = page.url.lower()
        if any(part in url for part in ("/auth/login", "/login", "signin")):
            raise AuthenticationRequired(
                "ChatGPT login is required in the persistent browser profile"
            )
        body = await self._body_text(page)
        normalized = " ".join(body.casefold().split())
        if self._has_challenge_frame(page) or any(term in normalized for term in CHALLENGE_TEXT):
            raise HumanVerificationRequired(
                "ChatGPT requires a human verification step in the browser"
            )
        if any(term in normalized for term in RATE_LIMIT_TEXT):
            raise RateLimited("ChatGPT account usage limit reached", retryable=False)
        if "log in" in normalized and await self._find_composer(page) is None:
            raise AuthenticationRequired(
                "ChatGPT login is required in the persistent browser profile"
            )
        if "something went wrong" in normalized and await self._find_composer(page) is None:
            raise PageUnavailable("ChatGPT displayed a page error")

    async def _body_text(self, page: Page) -> str:
        try:
            return str(await page.evaluate(OUTSIDE_TEXT_SCRIPT, MESSAGE_SELECTOR))
        except PlaywrightError:
            return ""

    @staticmethod
    def _has_challenge_frame(page: Page) -> bool:
        for frame in page.frames:
            frame_url = str(frame.url).lower()
            if frame_url and any(word in frame_url for word in ("captcha", "challenge")):
                return True
        return False

    async def _find_composer(self, page: Page) -> Locator | None:
        for selector in COMPOSER_SELECTORS:
            locator = page.locator(selector).last
            if await self._visible(locator):
                return locator
        locator = page.get_by_role("textbox", name=re.compile("message|prompt", re.I)).last
        if await self._visible(locator):
            return locator
        return None

    async def _find_send_button(self, page: Page) -> Locator | None:
        for selector in SEND_SELECTORS:
            locator = page.locator(selector).last
            if await self._visible(locator):
                return locator
        for name in ("Send prompt", "Send"):
            locator = page.get_by_role("button", name=name, exact=True).last
            if await self._visible(locator):
                return locator
        return None

    @staticmethod
    async def _visible(locator: Locator) -> bool:
        try:
            if await locator.count() == 0:
                return False
            visible: bool = bool(await locator.is_visible())
            return visible
        except PlaywrightError:
            return False

    @staticmethod
    async def _is_textarea(locator: Locator) -> bool:
        try:
            is_textarea: bool = bool(
                await locator.evaluate("(element) => element.tagName === 'TEXTAREA'")
            )
            return is_textarea
        except PlaywrightError:
            return False

    async def _select_model(self, page: Page, model: str) -> None:
        menu = page.get_by_role("button", name=re.compile("model", re.I)).last
        if not await self._visible(menu):
            raise UnsupportedCapability(
                f"ChatGPT UI does not expose a model selector for requested model: {model}"
            )
        await menu.click()
        choice = page.get_by_role("option", name=re.compile(re.escape(model), re.I)).last
        if not await self._visible(choice):
            choice = page.get_by_role("menuitem", name=re.compile(re.escape(model), re.I)).last
        if not await self._visible(choice):
            raise UnsupportedCapability(
                f"Requested model is not available in the ChatGPT UI: {model}"
            )
        await choice.click()

    async def _confirm_submission(self, page: Page, user_before: int, prompt: str) -> None:
        try:
            await page.wait_for_function(
                """({selector, previous, prompt}) => {
                    const normalize = value => (value || '').replace(/\\s+/g, ' ').trim();
                    const users = [...document.querySelectorAll(selector)];
                    return users.length > previous &&
                        normalize((""" + USER_TEXT_JS + """)(users[previous])) === normalize(prompt);
                }""",
                arg={
                    "selector": USER_SELECTOR,
                    "previous": user_before,
                    "prompt": prompt,
                },
                timeout=0,
            )
        except PlaywrightTimeoutError as exc:
            raise SubmissionNotConfirmed(
                "ChatGPT did not confirm submission of the exact prompt"
            ) from exc

    async def _wait_for_completed_answer(
        self, page: Page, prompt: str, receipt: BrowserSubmissionReceipt
    ) -> Locator:
        try:
            state_handle = await page.wait_for_function(
                RESPONSE_STATE_SCRIPT,
                arg=self._response_state_args(prompt, receipt),
                timeout=0,
            )
            state = await state_handle.json_value()
        except PlaywrightTimeoutError as exc:
            raise ResponseIncomplete(
                "ChatGPT did not expose a reliable response-completion state"
            ) from exc

        state_name = state.get("state") if isinstance(state, dict) else None
        if state_name == "verification_required":
            raise HumanVerificationRequired(
                "ChatGPT requires a human verification step in the browser"
            )
        if state_name == "rate_limited":
            raise RateLimited("ChatGPT account usage limit reached", retryable=False)
        if state_name == "interrupted":
            raise ResponseInterrupted("ChatGPT response was interrupted")
        if state_name != "complete":
            raise ResponseIncomplete("ChatGPT response completion could not be established")

        snapshot = await self._message_snapshot(page)
        assistant_index = self._correlated_assistant_index(
            snapshot,
            prompt,
            receipt.user_message_count_before,
            receipt.provider_user_message_id,
        )
        if assistant_index is None:
            raise ResponseIncomplete(
                "No completed assistant message was correlated with the submitted prompt"
            )
        assistants = page.locator(ASSISTANT_SELECTOR)
        if await assistants.count() <= assistant_index:
            raise ResponseIncomplete("Correlated assistant message disappeared before extraction")
        return assistants.nth(assistant_index)

    async def lookup_response(self, request: BrowserRequest) -> BrowserInteractionResult | None:
        """Find a completed response for a persisted submission without resending it."""
        if not self._initialized:
            raise PageUnavailable("ChatGPT UI client is not initialized")
        if request.provider.strip().lower() != "chatgpt":
            return None
        if not request.messages or request.messages[-1].role != "user":
            return None

        conversation_key = request.conversation_id or request.request_id
        lock_key = (request.account_id, conversation_key)
        lock = self._conversation_locks.setdefault(lock_key, asyncio.Lock())

        async with lock, asyncio.timeout(request.timeout_seconds):
            stored_submission = await self._submission_store.get(request.request_id)
            if (
                stored_submission is None
                or stored_submission.receipt.correlation_id != request.correlation_id
                or stored_submission.receipt.account_id != request.account_id
                or stored_submission.conversation_key != conversation_key
                or not stored_submission.receipt.submitted
                or stored_submission.state not in {"submitted", "completed"}
            ):
                return None

            session = await self._get_session(request.account_id)
            known_remote_id = self._known_thread_id(session, request)
            stored_remote_id = stored_submission.provider_conversation_id
            if known_remote_id and stored_remote_id and known_remote_id != stored_remote_id:
                return None
            remote_id = stored_remote_id or known_remote_id
            if not remote_id:
                return None

            page = await self._get_or_create_page(session, conversation_key, remote_id=remote_id)
            await self._open_chatgpt(page, f"https://chatgpt.com/c/{remote_id}")
            await self._raise_for_blocking_state(page)

            has_prior_dialogue = any(
                message.role in {"user", "assistant"} for message in request.messages[:-1]
            )
            prompt, prompt_metadata = self._build_prompt(request, continuing=has_prior_dialogue)
            receipt = stored_submission.receipt
            expected_hash = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
            if expected_hash != receipt.prompt_sha256:
                raise SubmissionNotConfirmed(
                    "Request prompt does not match persisted submission receipt"
                )
            if tuple(Path(p).name for p in request.attachments) != receipt.attachment_names:
                raise SubmissionNotConfirmed("Request attachments do not match persisted submission receipt")
            await self._raise_for_blocking_state(page)
            state = await page.evaluate(
                RESPONSE_STATE_SCRIPT, self._response_state_args(prompt, receipt)
            )
            if not isinstance(state, dict) or state.get("state") != "complete":
                return None

            captured = await self._output_capture.extract(page, prompt, receipt)
            if stored_submission.state == "completed" and (
                stored_submission.response_sha256 != captured.sha256
                or stored_submission.response_character_count != captured.character_count
            ):
                raise ResponseIncomplete(
                    "Recaptured response does not match the stored completion receipt"
                )
            await self._submission_store.mark_completed(
                request.request_id,
                response_sha256=captured.sha256,
                response_character_count=captured.character_count,
            )
            answer = captured.text

            parsed = urlsplit(page.url)
            return self._interaction_result(
                answer,
                self._thread_id_from_url(page.url) or remote_id,
                request.model or self._settings.browser_model,
                {
                    "capture_source": "chatgpt_ui_reconciliation",
                    "account_id": request.account_id,
                    "application_conversation_id": request.conversation_id,
                    "request_id": request.request_id,
                    "correlation_id": request.correlation_id,
                    "submission_confirmed": True,
                    "submitted_prompt_sha256": receipt.prompt_sha256,
                    "submitted_attachment_names": list(receipt.attachment_names),
                    "submitted_at": receipt.submitted_at.isoformat(),
                    **self._output_capture.metadata(captured),
                    "recovered_existing_response": True,
                    "conversation_path": parsed.path,
                    **prompt_metadata,
                },
            )

    @staticmethod
    def _known_thread_id(session: _AccountSession, request: BrowserRequest) -> str | None:
        supplied = request.metadata.get("provider_conversation_id")
        if isinstance(supplied, str) and supplied:
            return supplied
        if request.conversation_id:
            return session.thread_ids.get(request.conversation_id)
        return None

    @staticmethod
    def _validate_history_mapping(request: BrowserRequest, remote_id: str | None) -> None:
        prior_turns = request.messages[:-1]
        has_prior_dialogue = any(message.role in {"user", "assistant"} for message in prior_turns)
        if request.conversation_id and has_prior_dialogue and not remote_id:
            raise ConversationMappingMissing(
                "This application conversation has history but no ChatGPT thread mapping"
            )

    @staticmethod
    def _build_prompt(request: BrowserRequest, *, continuing: bool) -> tuple[str, dict[str, Any]]:
        user_text = request.messages[-1].content
        metadata: dict[str, Any] = {}
        if not continuing:
            system_text = "\n\n".join(
                message.content for message in request.messages if message.role == "system"
            )
            if system_text:
                user_text = (
                    "Instructions for this conversation:\n"
                    f"{system_text}\n\n"
                    "User message:\n"
                    f"{user_text}"
                )
                metadata["system_message_mapping"] = "prepended_to_first_user_message"
        if request.output_requirements:
            user_text += "\n\nOutput requirements (follow these requirements):\n" + json.dumps(
                request.output_requirements, ensure_ascii=False, sort_keys=True
            )
            metadata["output_requirements_mapping"] = "appended_to_user_prompt"
        return user_text, metadata

    @staticmethod
    def _thread_id_from_url(url: str) -> str | None:
        match = re.search(r"/c/([a-zA-Z0-9_-]+)", urlsplit(url).path)
        return match.group(1) if match else None

    @staticmethod
    def _interaction_result(
        text: str,
        provider_conversation_id: str | None,
        model: str | None,
        metadata: dict[str, Any],
    ) -> BrowserInteractionResult:
        return BrowserInteractionResult(
            text=text,
            provider_conversation_id=provider_conversation_id,
            model=model,
            finish_reason="stop",
            metadata=metadata,
        )

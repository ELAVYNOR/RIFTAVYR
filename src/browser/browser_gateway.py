import asyncio
import contextlib
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from browser.authentication.auth_manager import AuthManager
from browser.background_worker import BackgroundJob, BackgroundWorker
from browser.browser_methods.input_delivery import BrowserSubmissionReceipt
from browser.config.settings import BrowserSettings, default_env_file, get_settings
from browser.config.validation import validate_selection
from browser.contracts.capabilities import CapabilityDeclaration
from browser.contracts.errors import ConfigurationError, ResponseInvalid, UnsupportedCapability
from browser.contracts.providers import ProviderAdapter
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus
from browser.contracts.streaming import BrowserStreamEvent
from browser.conversation_manager.conversation_store import ConversationRecord, ConversationStore
from browser.health_monitor.compatibility_health import CompatibilityHealth
from browser.health_monitor.provider_health import ProviderHealthMonitor
from browser.observability import METRICS, classify_failure, configure_logging
from browser.provider_adapters import register_builtin_applications
from browser.provider_adapters.chatgpt.adapter import ChatGPTAdapter
from browser.provider_adapters.chatgpt.auth import ChatGPTAuthStrategy
from browser.provider_adapters.chatgpt.browser_adapter import BrowserChatGPTAdapter
from browser.provider_adapters.chatgpt.capabilities import BROWSER_CAPABILITIES
from browser.provider_adapters.chatgpt.ui_client import ChatGPTUIClient
from browser.provider_adapters.gemini.auth import GeminiAuthStrategy
from browser.recovery.reconciliation import Reconciler, UnresolvedRequest
from browser.recovery.recovery_controller import RecoveryController
from browser.registry.application_registry import ApplicationRegistry
from browser.registry.capability_registry import CapabilityRegistry
from browser.request_handler.dispatcher import Dispatcher
from browser.scheduler.backpressure import ProviderGate
from browser.scheduler.queue import QueueState, RequestQueue
from browser.scheduler.retry_policy import RetryPolicy
from browser.scheduler.scheduler import Scheduler
from browser.security.audit import AuditLog
from browser.security.field_cipher import FieldCipher
from browser.security.permissions import ensure_owner_only, harden_tree
from browser.security.redaction import install_redaction
from browser.security.secret_manager import SecretManager
from browser.storage.database import Database
from browser.storage.retention import RetentionManager


class BrowserGateway:
    def __init__(
        self,
        settings: BrowserSettings | None = None,
        *,
        application_registry: ApplicationRegistry | None = None,
        capability_registry: CapabilityRegistry | None = None,
        auth_manager: AuthManager | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.capability_registry = capability_registry or CapabilityRegistry()
        secrets = SecretManager.from_settings(self.settings)
        self.auth_manager = auth_manager or AuthManager(
            {
                "chatgpt": ChatGPTAuthStrategy(self.settings, secrets),
                "gemini": GeminiAuthStrategy(),
            },
            secrets,
            lock_dir=self.settings.state_dir,
        )
        if application_registry is None:
            application_registry = ApplicationRegistry()
            chatgpt_adapter = (
                BrowserChatGPTAdapter(ChatGPTUIClient(self.settings))
                if self.settings.browser_chatgpt_mode == "browser"
                else ChatGPTAdapter(self.settings, self.auth_manager, secrets)
            )
            register_builtin_applications(
                application_registry,
                self.capability_registry,
                chatgpt_adapter,
                chatgpt_capabilities=(
                    BROWSER_CAPABILITIES
                    if self.settings.browser_chatgpt_mode == "browser"
                    else None
                ),
            )
        self.application_registry = application_registry
        self._initialized = False
        self._closing = False
        self._lifecycle_lock = asyncio.Lock()
        self._started: set[str] = set()
        self._database = Database(self.settings.browser_data_dir / "database" / "browser.db")
        self._conversations = ConversationStore(self._database, FieldCipher.from_secrets(secrets))
        self._dispatcher = Dispatcher(self._database, self._conversations)
        self._start_lock = asyncio.Lock()
        self._retention = RetentionManager(self._database)
        self._audit = AuditLog(self.settings.browser_data_dir / "logs" / "audit.jsonl")
        self._gate = ProviderGate()
        self._health = ProviderHealthMonitor()
        self._compatibility = CompatibilityHealth()
        self._reconciler = Reconciler(self._database, self._conversations)
        self._scheduler = Scheduler(
            self._dispatcher,
            RequestQueue(),
            self._gate,
            RetryPolicy(
                self.settings.browser_max_attempts,
                self.settings.browser_backoff_base_seconds,
                self.settings.browser_backoff_max_seconds,
            ),
            self._health,
            self._compatibility,
            RecoveryController(),
            self._database,
        )
        self._worker = BackgroundWorker(
            self._database,
            self._conversations,
            self.generate,
            max_attempts=self.settings.browser_max_attempts,
        )

    @classmethod
    def from_env(cls) -> "BrowserGateway":
        return cls(get_settings())

    @property
    def selected_provider(self) -> str:
        return self.settings.browser_application

    async def initialize(self) -> None:
        async with self._lifecycle_lock:
            if self._initialized:
                return
            if self._closing:
                raise ConfigurationError("BrowserGateway is shutting down")
            install_redaction()
            validate_selection(self.settings, self.application_registry)
            configure_logging(
                self.settings.browser_data_dir / "logs" / "browser.jsonl",
                self.settings.browser_log_level,
            )
            harden_tree(self.settings.browser_data_dir)
            env_path = default_env_file()
            if env_path is not None and env_path.is_symlink():
                raise ConfigurationError("Linked root .env")
            if env_path is not None and env_path.is_file():
                ensure_owner_only(env_path)
            await self._database.initialize()
            if not self._conversations.writable:
                raise ConfigurationError(
                    "No encryption key: enable the OS keyring or set BROWSER_SECRET_STORE_KEY"
                )
            await self._retention.purge_expired(self.settings.browser_retention_days)
            await self._dispatcher.recover_interrupted()
            await self._ensure_started(self.selected_provider)
            self._scheduler.open()
            await self._worker.start()
            self._initialized = True

    async def health_check(self) -> dict[str, Any]:
        provider = await self.get_provider_status(self.selected_provider)
        return {
            "initialized": self._initialized,
            "selected_provider": self.selected_provider,
            "provider": provider,
            "queue": self.get_queue_state(self.selected_provider),
            "background_worker": await self._worker.health(),
            "database_ok": (await self._database.check_integrity() if self._initialized else None),
            "metrics": METRICS.snapshot(),
        }

    def list_providers(self) -> tuple[object, ...]:
        return self.application_registry.list()

    def list_capabilities(self, provider: str) -> tuple[CapabilityDeclaration, ...]:
        self._adapter_for(provider)
        return self.capability_registry.list(provider)

    async def get_provider_status(self, provider: str) -> dict[str, Any]:
        adapter = self._adapter_for(provider)
        health = await adapter.health_check()
        key = provider.strip().lower()
        integration_status = getattr(adapter, "integration_status", None)
        integration = integration_status() if callable(integration_status) else None
        auth_state: str | None
        if getattr(adapter, "execution_mode", None) == "browser":
            auth_state = (
                "connected" if integration and integration.get("authenticated") else "not_connected"
            )
        else:
            auth = self.auth_manager.status(key) if self.auth_manager.has_strategy(key) else None
            auth_state = auth.state.value if auth else None
        snapshot = self._health.snapshot(key)
        return {
            "auth": auth_state,
            "provider": provider.strip().lower(),
            "available": health.available,
            "status": health.status.value,
            "detail": health.detail,
            "blocked_reason": self._gate.blocked_reason(key) or self._compatibility.failure(key),
            "consecutive_failures": snapshot.consecutive_failures,
            "last_error_code": snapshot.last_error_code,
            "failure_category": classify_failure(snapshot.last_error_code),
            "integration": integration,
        }

    async def connect(self, provider: str) -> ConnectionStatus:
        if self._closing:
            raise ConfigurationError("BrowserGateway is shutting down")
        adapter = self._adapter_for(provider)
        await self._ensure_started(provider)
        status = await adapter.connect()
        if status is ConnectionStatus.CONNECTED:
            key = provider.strip().lower()
            self._gate.resume(key)
            await self._worker.resume_provider(key)
        self._audit.record("connect", provider=provider, status=status.value)
        return status

    async def list_models(self, provider: str) -> tuple[str, ...]:
        if self._closing:
            raise ConfigurationError("BrowserGateway is shutting down")
        adapter = self._adapter_for(provider)
        lister = getattr(adapter, "list_models", None)
        if lister is None:
            raise ConfigurationError(f"Model listing is not supported: {provider}")
        await self._ensure_started(provider)
        return tuple(await lister())

    async def disconnect(self, provider: str) -> None:
        if self._closing:
            raise ConfigurationError("BrowserGateway is shutting down")
        adapter = self._adapter_for(provider)
        key = provider.strip().lower()
        if getattr(adapter, "execution_mode", None) != "browser" and self.auth_manager.has_strategy(
            key
        ):
            await self.auth_manager.disconnect(key)
        if key in self._started:
            await adapter.close()
            self._started.discard(key)
        self._audit.record("disconnect", provider=key)

    async def send_input(self, request: BrowserRequest) -> BrowserSubmissionReceipt:
        """Submit a browser task without waiting for its provider response."""
        if self._closing:
            raise ConfigurationError("BrowserGateway is shutting down")
        if not self._initialized:
            raise ConfigurationError("BrowserGateway is not available; initialize it before use")
        adapter = self._adapter_for(request.provider)
        await self._ensure_started(request.provider)
        sender = getattr(adapter, "send_input", None)
        if sender is None:
            raise ConfigurationError(
                f"Provider does not expose independent browser input delivery: {request.provider}"
            )
        receipt = await sender(request)
        if not isinstance(receipt, BrowserSubmissionReceipt):
            raise ResponseInvalid("Provider returned an unsupported browser submission receipt")
        return receipt

    async def receive_output(
        self, request: BrowserRequest, receipt: BrowserSubmissionReceipt | None = None
    ) -> BrowserResponse:
        """Capture the response associated with an existing browser task."""
        if self._closing:
            raise ConfigurationError("BrowserGateway is shutting down")
        if not self._initialized:
            raise ConfigurationError("BrowserGateway is not available; initialize it before use")
        adapter = self._adapter_for(request.provider)
        await self._ensure_started(request.provider)
        receiver = getattr(adapter, "receive_output", None)
        if receiver is None:
            raise ConfigurationError(
                f"Provider does not expose independent browser output capture: {request.provider}"
            )
        response = await receiver(request, receipt)
        if not isinstance(response, BrowserResponse):
            raise ResponseInvalid("Provider returned an unsupported browser response")
        return response

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway.initialize() must be called first")
        adapter = self._adapter_for(request.provider)
        await self._ensure_started(request.provider)
        return await self._scheduler.submit(request, adapter)

    async def stream(self, request: BrowserRequest) -> AsyncIterator[BrowserStreamEvent]:
        """Stream provider-neutral deltas and a final, persisted response event."""
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway.initialize() must be called first")
        adapter = self._adapter_for(request.provider)
        await self._ensure_started(request.provider)
        async with contextlib.aclosing(self._scheduler.stream(request, adapter)) as events:
            async for event in events:
                yield event

    async def enqueue(self, request: BrowserRequest) -> str:
        """Persist an encrypted request for unattended background execution."""
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway.initialize() must be called first")
        self._adapter_for(request.provider)
        return await self._worker.enqueue(request)

    async def get_background_job(
        self,
        request_id: str,
        *,
        provider: str | None = None,
        account_id: str = "default",
    ) -> BackgroundJob | None:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        return await self._worker.get(
            request_id,
            provider=(provider or self.selected_provider).strip().lower(),
            account_id=account_id,
        )

    async def background_worker_health(self) -> dict[str, object]:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        return await self._worker.health()

    async def get_background_result(
        self,
        request_id: str,
        *,
        provider: str | None = None,
        account_id: str = "default",
    ) -> BrowserResponse | None:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        return await self._worker.result(
            request_id,
            provider=(provider or self.selected_provider).strip().lower(),
            account_id=account_id,
        )

    async def get_conversation(
        self, conversation_id: str, *, provider: str | None = None, account_id: str = "default"
    ) -> ConversationRecord | None:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        return await self._conversations.get(
            conversation_id, (provider or self.selected_provider).strip().lower(), account_id
        )

    async def backup(self, destination: Path) -> None:
        """Writes a copy of the database; sensitive fields stay encrypted."""
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        await self._database.backup(destination)
        self._audit.record("backup")

    async def restore(self, source: Path) -> None:
        if self._initialized:
            raise ConfigurationError("Call shutdown() before restore()")
        await self._database.restore(source)
        self._audit.record("restore")

    async def rotate_storage_key(self) -> int:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        count = await self._conversations.rotate_key()
        self._audit.record("rotate_storage_key", records=count)
        return count

    async def delete_conversation(self, conversation_id: str) -> bool:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        removed = await self._retention.delete_conversation(conversation_id)
        self._audit.record("delete_conversation", conversation_id=conversation_id, found=removed)
        return removed

    async def cancel(self, request_id: str) -> None:
        provider = self._dispatcher.active_provider(request_id)
        if provider is None:
            raise ConfigurationError(f"No active request: {request_id}")
        self.capability_registry.require(provider, "cancellation")
        if not self._dispatcher.cancel(request_id):
            raise UnsupportedCapability("Request can no longer be cancelled")

    def get_queue_state(self, provider: str) -> QueueState:
        self._adapter_for(provider)
        return self._scheduler.queue.state(provider.strip().lower())

    async def list_unresolved(self) -> tuple[UnresolvedRequest, ...]:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        return await self._reconciler.list_unresolved()

    async def reconcile(self, request_id: str, *, allow_resend: bool = False) -> str:
        if self._closing or not self._initialized:
            raise ConfigurationError("BrowserGateway is not available")
        entry = await self._reconciler.find(request_id)
        if entry is None:
            raise ConfigurationError(f"No unresolved request: {request_id}")
        await self._ensure_started(entry.provider)
        adapter = self._adapter_for(entry.provider)
        outcome = await self._reconciler.reconcile(entry, adapter, allow_resend=allow_resend)
        await self._worker.reconcile(request_id, outcome)
        self._audit.record("reconcile", request_id=request_id, outcome=outcome)
        return outcome

    async def shutdown(self) -> None:
        async with self._lifecycle_lock:
            if not self._initialized and not self._started and not self._worker.running:
                self._closing = True
                return
            self._closing = True
            failures: list[BaseException] = []
            try:
                await self._worker.stop(self.settings.browser_shutdown_grace_seconds)
            except BaseException as exc:  # noqa: BLE001
                failures.append(exc)
            try:
                await self._scheduler.close(self.settings.browser_shutdown_grace_seconds)
            except BaseException as exc:  # noqa: BLE001
                failures.append(exc)
            for key in tuple(self._started):
                try:
                    await self._adapter_for(key).close()
                except BaseException as exc:  # noqa: BLE001
                    failures.append(exc)
                finally:
                    self._started.discard(key)
            self._initialized = False
            if failures:
                error = RuntimeError(
                    f"BrowserGateway shutdown completed with {len(failures)} cleanup failure(s)"
                )
                error.cleanup_failures = tuple(failures)
                raise error from failures[0]

    async def _ensure_started(self, provider: str) -> None:
        key = provider.strip().lower()
        if self._closing:
            raise ConfigurationError("BrowserGateway is shutting down")
        async with self._start_lock:
            if self._closing:
                raise ConfigurationError("BrowserGateway is shutting down")
            if key not in self._started:
                await self._adapter_for(key).initialize()
                self._started.add(key)

    def _adapter_for(self, provider: str) -> ProviderAdapter:
        return self.application_registry.get(provider.strip().lower())

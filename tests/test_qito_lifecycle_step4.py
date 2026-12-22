"""Focused lifecycle tests for QITO Step 4."""
from __future__ import annotations

import asyncio

import pytest

from ai_agent.integrations.qito.client import QitoContextClient
from qito.transport import TransportRegistry


class _Transport:
    def __init__(self, *, failure: bool = False) -> None:
        self.closed = 0
        self.failure = failure

    async def generate(self, request):  # pragma: no cover - registry contract only
        raise NotImplementedError

    async def aclose(self):
        self.closed += 1
        if self.failure:
            raise RuntimeError("close failed")


def test_registry_closes_unique_transports_once_and_continues_after_failure():
    async def run():
        registry = TransportRegistry()
        shared = _Transport()
        broken = _Transport(failure=True)
        registry.register("one", shared)
        registry.register("two", shared)
        registry.register("three", broken)

        failures = await registry.aclose()
        assert shared.closed == 1
        assert broken.closed == 1
        assert len(failures) == 1
        assert await registry.aclose() == []
        with pytest.raises(RuntimeError, match="registry is closed"):
            registry.register("late", _Transport())

    asyncio.run(run())


def test_qito_client_closes_only_its_owned_controller():
    class Controller:
        def __init__(self):
            self.closed = 0

        async def aclose(self):
            self.closed += 1

    async def run():
        owned = Controller()
        client = QitoContextClient()
        client._controller = owned
        await client.aclose()
        await client.aclose()
        assert owned.closed == 1

        injected = Controller()
        external_client = QitoContextClient(controller=injected)
        await external_client.aclose()
        assert injected.closed == 0

    asyncio.run(run())


def test_qito_client_rejects_use_after_close():
    async def run():
        client = QitoContextClient()
        await client.aclose()
        with pytest.raises(Exception, match="QITO client is closed"):
            client._qito()

    asyncio.run(run())


def test_qito_shutdown_closes_registered_transports_and_is_idempotent():
    from qito.api import QITO

    async def run():
        controller = QITO.__new__(QITO)
        controller._shutdown_lock = asyncio.Lock()
        controller._lifecycle_state = "OPEN"
        controller._active_tasks = set()
        controller._transports = TransportRegistry()
        controller._browser_transport = object()
        controller._configured_transport_ready = True
        transport = _Transport()
        controller._transports.register("browser", transport)

        await controller.aclose()
        await controller.aclose()
        assert transport.closed == 1
        assert controller._lifecycle_state == "CLOSED"
        assert controller._browser_transport is None
        assert controller._configured_transport_ready is False

    asyncio.run(run())


def test_browser_gateway_keeps_initialized_session_after_request():
    from types import SimpleNamespace

    from browser.browser_gateway import BrowserGateway

    async def run():
        gateway = BrowserGateway.__new__(BrowserGateway)
        gateway._initialized = True
        gateway._closing = False
        response = SimpleNamespace(text="response")
        adapter = object()
        gateway._adapter_for = lambda provider: adapter

        async def ensure_started(provider):
            return None

        class Scheduler:
            async def submit(self, request, selected_adapter):
                assert selected_adapter is adapter
                return response

        gateway._ensure_started = ensure_started
        gateway._scheduler = Scheduler()
        result = await gateway.generate(SimpleNamespace(provider="chatgpt"))
        assert result is response
        assert gateway._initialized is True
        assert gateway._closing is False

    asyncio.run(run())


def test_qito_managed_provider_has_no_controller_ownership():
    from ai_agent.integrations.qito.client import QitoManagedProvider

    async def run():
        provider = QitoManagedProvider("chatgpt")
        await provider.aclose()

    asyncio.run(run())


def test_qito_shutdown_cancels_and_awaits_active_execution_tasks():
    from qito.api import QITO

    async def run():
        controller = QITO.__new__(QITO)
        controller._shutdown_lock = asyncio.Lock()
        controller._lifecycle_state = "OPEN"
        controller._active_tasks = set()
        controller._transports = TransportRegistry()
        controller._browser_transport = None
        controller._configured_transport_ready = False
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def active_request():
            task = asyncio.current_task()
            controller._active_tasks.add(task)
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise
            finally:
                controller._active_tasks.discard(task)

        task = asyncio.create_task(active_request())
        await started.wait()
        await controller.aclose()
        assert cancelled.is_set()
        assert task.done()
        assert controller._lifecycle_state == "CLOSED"

    asyncio.run(run())


def test_browser_gateway_reuses_one_started_adapter_until_explicit_shutdown():
    from types import SimpleNamespace

    from browser.browser_gateway import BrowserGateway

    async def run():
        gateway = BrowserGateway.__new__(BrowserGateway)
        gateway._initialized = True
        gateway._closing = False
        gateway._lifecycle_lock = asyncio.Lock()
        gateway._start_lock = asyncio.Lock()
        gateway._started = set()
        gateway.settings = SimpleNamespace(browser_shutdown_grace_seconds=0.1)
        class Worker:
            running = False

            async def stop(self, _grace):
                return None

        gateway._worker = Worker()
        calls = {"initialize": 0, "close": 0, "generate": 0}

        class Adapter:
            async def initialize(self):
                calls["initialize"] += 1

            async def close(self):
                calls["close"] += 1

        adapter = Adapter()
        gateway._adapter_for = lambda _provider: adapter

        class Scheduler:
            async def submit(self, request, selected_adapter):
                calls["generate"] += 1
                assert selected_adapter is adapter
                return SimpleNamespace(request_id=str(calls["generate"]))

            async def close(self, _grace):
                return None

        gateway._scheduler = Scheduler()
        request = SimpleNamespace(provider="chatgpt")
        first = await gateway.generate(request)
        second = await gateway.generate(request)
        assert first.request_id == "1"
        assert second.request_id == "2"
        assert calls["initialize"] == 1
        assert calls["close"] == 0
        assert gateway._initialized is True

        await gateway.shutdown()
        assert calls["close"] == 1
        assert gateway._initialized is False
        assert gateway._closing is True

    asyncio.run(run())


def test_browser_gateway_rejects_new_adapter_start_after_shutdown_begins():
    from browser.browser_gateway import BrowserGateway

    async def run():
        gateway = BrowserGateway.__new__(BrowserGateway)
        gateway._closing = True
        gateway._start_lock = asyncio.Lock()
        with pytest.raises(Exception, match="shutting down"):
            await gateway._ensure_started("chatgpt")

    asyncio.run(run())


def test_background_worker_cancels_children_after_shutdown_grace_expires():
    from browser.background_worker import BackgroundWorker

    async def run():
        worker = BackgroundWorker.__new__(BackgroundWorker)
        worker._task = None
        worker._stopping = asyncio.Event()
        worker._wake = asyncio.Event()
        worker._active = set()
        worker.owner = "test-owner"
        child_started = asyncio.Event()
        child_cancelled = asyncio.Event()

        async def child():
            child_started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                child_cancelled.set()
                raise

        child_task = asyncio.create_task(child())
        worker._active.add(child_task)
        await child_started.wait()

        async def stuck_worker():
            await asyncio.Event().wait()

        worker._task = asyncio.create_task(stuck_worker())
        await worker.stop(0)
        assert child_cancelled.is_set()
        assert child_task.done()
        assert worker._task is None

    asyncio.run(run())


def test_browser_gateway_shutdown_attempts_every_owned_component_after_failure():
    from browser.browser_gateway import BrowserGateway

    async def run():
        gateway = BrowserGateway.__new__(BrowserGateway)
        gateway._initialized = True
        gateway._closing = False
        gateway._lifecycle_lock = asyncio.Lock()
        gateway._started = {"chatgpt", "other"}
        gateway.settings = type("Settings", (), {"browser_shutdown_grace_seconds": 0.1})()
        calls = []

        class Worker:
            running = True

            async def stop(self, _grace):
                calls.append("worker")
                raise RuntimeError("worker cleanup failed")

        class Scheduler:
            async def close(self, _grace):
                calls.append("scheduler")
                raise RuntimeError("scheduler cleanup failed")

        class Adapter:
            async def close(self):
                calls.append("adapter")

        gateway._worker = Worker()
        gateway._scheduler = Scheduler()
        gateway._adapter_for = lambda _provider: Adapter()

        with pytest.raises(RuntimeError, match="cleanup failure") as error:
            await gateway.shutdown()
        assert calls == ["worker", "scheduler", "adapter", "adapter"]
        assert gateway._initialized is False
        assert gateway._started == set()
        assert len(error.value.cleanup_failures) == 2

    asyncio.run(run())


def test_browser_engine_shutdown_releases_profile_lock_even_when_context_cleanup_fails():
    from browser.browser_manager.engine import BrowserEngine

    async def run():
        engine = BrowserEngine.__new__(BrowserEngine)
        events = []
        engine._process = None
        engine.contexts = type("Contexts", (), {
            "take_all_cleanup_paths": lambda self: (),
            "close_all": lambda self: fail_async(),
        })()
        engine.profiles = type("Profiles", (), {
            "remove_temporary": lambda self, _path: None,
            "release_lock": lambda self, _app, _account, _fd: events.append("profile-lock"),
        })()
        engine.application_id = "chatgpt"
        engine.account_id = "default"
        engine._profile_lock_fd = 42

        async def fail_async():
            raise RuntimeError("context close failed")

        async def stop_playwright():
            events.append("playwright")

        engine._stop_playwright = stop_playwright
        with pytest.raises(Exception, match="cleanup failure"):
            await engine.shutdown()
        assert events == ["playwright", "profile-lock"]
        assert engine._profile_lock_fd is None

    asyncio.run(run())


def test_chatgpt_browser_adapter_closes_ui_client_only_on_explicit_close():
    from browser.provider_adapters.chatgpt.browser_adapter import BrowserChatGPTAdapter

    async def run():
        calls = {"close": 0}

        class Client:
            async def close(self):
                calls["close"] += 1

        adapter = BrowserChatGPTAdapter(Client())
        adapter._initialized = True
        await adapter.close()
        assert calls["close"] == 1
        assert adapter._initialized is False

    asyncio.run(run())

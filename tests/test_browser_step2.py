"""Browser regression tests: consolidated step 2."""

from pathlib import Path
from browser.browser_manager.context_manager import ManagedContext
from browser.browser_manager.engine import BrowserEngine
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus
from browser.contracts.states import ExecutionStatus
import pytest
import asyncio
import os
from browser.contracts.errors import BrowserProcessError
from browser.contracts.errors import ProfileLocked
from typing import Any
from browser.browser_manager.context_manager import ProfileMode
from browser.browser_manager.engine import EngineState
from browser.contracts.errors import BrowserContextError
from browser.browser_gateway import BrowserGateway
from browser.config.settings import BrowserSettings
from cryptography.fernet import Fernet
from pydantic import SecretStr
from browser.contracts.requests import BrowserMessage
from browser import BrowserStreamEvent
from browser.contracts.providers import ApplicationDescriptor
from browser.registry.application_registry import ApplicationRegistry
from browser.registry import CapabilityRegistry
from browser.provider_adapters import register_builtin_applications
from test_browser_step1 import isolated_secret_store, settings



# ---- Mock Adapter ----

PAGE = (
    '<input id="in"><button id="go" onclick="document.getElementById(\'out\').textContent='
    "'echo: '+document.getElementById('in').value\">go</button><div id=\"out\"></div>"
)


class MockPageAdapter:
    def __init__(self, data_dir: Path, application_id: str = "mock_app") -> None:
        self.application_id = application_id
        self._engine = BrowserEngine(data_dir, headless=True, application_id=application_id)
        self._managed: ManagedContext | None = None

    async def initialize(self) -> None:
        await self._engine.start()
        self._managed = await self._engine.create_context()

    async def health_check(self) -> ProviderHealth:
        ok = self._engine.connected
        status = ConnectionStatus.CONNECTED if ok else ConnectionStatus.DISCONNECTED
        return ProviderHealth(ok, None, status)

    async def connect(self) -> ConnectionStatus:
        return (
            ConnectionStatus.CONNECTED if self._engine.connected else ConnectionStatus.DISCONNECTED
        )

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        assert self._managed is not None
        page = await self._managed.context.new_page()
        try:
            await page.set_content(PAGE)
            await page.fill("#in", request.messages[-1].content)
            await page.click("#go")
            text = await page.inner_text("#out")
        finally:
            await page.close()
        return BrowserResponse(
            request_id=request.request_id,
            correlation_id=request.correlation_id,
            provider=self.application_id,
            text=text,
            status=ExecutionStatus.COMPLETED,
            finish_reason="stop",
        )

    async def close(self) -> None:
        await self._engine.shutdown()
        self._managed = None


# ---- Browser Engine ----

@pytest.mark.asyncio
async def test_engine_starts_creates_context_and_shuts_down(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="test-app")
    await engine.start()
    managed = await engine.create_context()
    assert managed.context_id
    assert engine.contexts.active_count == 1
    await engine.shutdown()
    assert engine.contexts.active_count == 0


@pytest.mark.asyncio
async def test_engine_shutdown_is_idempotent(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True)
    await engine.shutdown()
    await engine.shutdown()


# ---- Engine Failures ----

async def test_contexts_are_isolated(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    await engine.start()
    first, second = await engine.create_context(), await engine.create_context()
    await first.context.add_cookies([{"name": "a", "value": "1", "url": "http://localhost"}])
    assert await second.context.cookies() == []
    await engine.shutdown()


async def test_concurrent_contexts(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    await engine.start()
    await asyncio.gather(*(engine.create_context() for _ in range(5)))
    assert engine.contexts.active_count == 5
    await engine.shutdown()
    assert engine.contexts.active_count == 0


async def test_recovers_after_browser_crash(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    browser = await engine.start()
    await engine.create_context()
    await browser.close()
    assert not engine.connected
    with pytest.raises(BrowserProcessError):
        await engine.create_context()
    await engine.start()
    assert engine.connected and engine.contexts.active_count == 0
    await engine.shutdown()


async def test_second_engine_on_same_profile_is_rejected(tmp_path: Path) -> None:
    first = BrowserEngine(tmp_path, headless=True, application_id="app")
    await first.start()
    second = BrowserEngine(tmp_path, headless=True, application_id="app")
    with pytest.raises(ProfileLocked):
        await second.start()
    assert first.connected
    await first.shutdown()


@pytest.mark.skipif(os.name != "posix", reason="posix permissions")
async def test_profile_permissions_restrictive(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    await engine.start()
    assert (engine.profiles.profile_path("app").stat().st_mode & 0o777) == 0o700
    await engine.shutdown()
    assert not engine.profiles.lock_path("app").exists()


# ---- Engine Lifecycle ----

COOKIE: Any = {
    "name": "sid",
    "value": "secret-1",
    "url": "https://example.test",
    "expires": 4102444800,
}


def _state(engine: BrowserEngine) -> EngineState:
    return engine.state


def _child_browsers() -> int:
    if not os.path.isdir("/proc"):
        return 0
    count = 0
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry}/stat").read_text()
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
            comm = stat[stat.index("(") + 1 : stat.rindex(")")]
        except (OSError, ValueError, IndexError):
            continue
        if ppid == os.getpid() and ("chrom" in comm or "headless" in comm):
            count += 1
    return count


async def test_repeated_start_shutdown_is_deterministic(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    assert engine.state == EngineState.STOPPED
    for _ in range(3):
        await engine.start()
        assert _state(engine) == EngineState.RUNNING
        await engine.create_context()
        await engine.shutdown()
        assert engine.state is EngineState.STOPPED
        assert engine.contexts.active_count == 0
        assert not engine.profiles.lock_path("app").exists()
    assert _child_browsers() == 0


async def test_async_context_manager_shuts_down(tmp_path: Path) -> None:
    async with BrowserEngine(tmp_path, headless=True, application_id="app") as engine:
        assert engine.connected
    assert engine.state is EngineState.STOPPED


async def test_crash_is_detected_and_state_transitions(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    browser = await engine.start()
    managed = await engine.create_context()
    await browser.close()
    await asyncio.sleep(0.1)
    assert engine.state is EngineState.CRASHED
    assert not managed.alive
    await engine.start()
    assert _state(engine) == EngineState.RUNNING
    assert engine.contexts.active_count == 0
    await engine.shutdown()


async def test_open_context_closes_on_error(tmp_path: Path) -> None:
    async with BrowserEngine(tmp_path, headless=True, application_id="app") as engine:
        with pytest.raises(RuntimeError):
            async with engine.open_context() as managed:
                raise RuntimeError("boom")
        assert not managed.alive and engine.contexts.active_count == 0


async def test_open_context_closes_on_timeout(tmp_path: Path) -> None:
    async with BrowserEngine(tmp_path, headless=True, application_id="app") as engine:
        with pytest.raises(TimeoutError):
            async with engine.open_context(timeout=0.2) as managed:
                await asyncio.sleep(5)
        assert not managed.alive and engine.contexts.active_count == 0


async def test_open_context_closes_on_cancellation(tmp_path: Path) -> None:
    async with BrowserEngine(tmp_path, headless=True, application_id="app") as engine:
        holder: list[object] = []

        async def work() -> None:
            async with engine.open_context(ProfileMode.TEMPORARY) as managed:
                holder.append(managed)
                await asyncio.sleep(30)

        task = asyncio.create_task(work())
        await asyncio.sleep(1.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert engine.contexts.active_count == 0
        assert not engine.profiles.temporary_root.exists() or not list(
            engine.profiles.temporary_root.iterdir()
        )


async def test_context_crash_does_not_affect_other_contexts(tmp_path: Path) -> None:
    async with BrowserEngine(tmp_path, headless=True, application_id="app") as engine:
        first, second = await engine.create_context(), await engine.create_context()
        await first.context.close()
        await asyncio.sleep(0.1)
        assert not first.alive and second.alive
        assert engine.contexts.active_count == 1
        with pytest.raises(BrowserContextError):
            await first.new_page()
        page = await second.new_page()
        assert page in second.pages


async def test_temporary_profile_is_removed_after_close_and_shutdown(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    await engine.start()
    managed = await engine.create_context(ProfileMode.TEMPORARY)
    assert managed.profile_path.exists()
    await engine.close_context(managed)
    assert not managed.profile_path.exists()
    leaked = await engine.create_context(ProfileMode.TEMPORARY)
    await engine.shutdown()
    assert not leaked.profile_path.exists()
    assert _child_browsers() == 0


async def test_authentication_state_stays_in_chromium_managed_profile(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app", account_id="a")
    await engine.start()
    managed = await engine.create_context(ProfileMode.PERSISTENT)
    await managed.context.add_cookies([COOKIE])
    await engine.shutdown()

    profile = engine.profiles.profile_path("app", "a")
    assert profile.exists()
    assert not (profile / "storage-state.json").exists()

    await engine.start()
    again = await engine.create_context(ProfileMode.PERSISTENT)
    restored = await again.context.cookies("https://example.test")
    assert any(cookie.get("name") == COOKIE["name"] for cookie in restored)
    await engine.shutdown()


async def test_persistent_profile_switch_rejects_active_isolated_context(
    tmp_path: Path,
) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app", account_id="a")
    await engine.start()
    await engine.create_context()

    with pytest.raises(BrowserProcessError, match="isolated contexts are active"):
        await engine.create_context(ProfileMode.PERSISTENT)

    assert engine.connected
    await engine.shutdown()


async def test_accounts_cannot_read_each_others_state(tmp_path: Path) -> None:
    a = BrowserEngine(tmp_path, headless=True, application_id="app", account_id="a")
    b = BrowserEngine(tmp_path, headless=True, application_id="app", account_id="b")
    c = BrowserEngine(tmp_path, headless=True, application_id="other", account_id="a")
    await asyncio.gather(a.start(), b.start(), c.start())
    ctx_a = await a.create_context(ProfileMode.PERSISTENT)
    await ctx_a.context.add_cookies([COOKIE])
    for engine in (b, c):
        other = await engine.create_context(ProfileMode.PERSISTENT)
        assert await other.context.cookies() == []
    assert a.profiles.profile_path("app", "a") != b.profiles.profile_path("app", "b")
    await asyncio.gather(a.shutdown(), b.shutdown(), c.shutdown())
    data = tmp_path / "profiles" / "app" / "b"
    assert b"secret-1" not in b"".join(p.read_bytes() for p in data.rglob("*") if p.is_file())


async def test_delete_account_data_requires_stopped_engine(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app", account_id="a")
    await engine.start()
    persistent = await engine.create_context(ProfileMode.PERSISTENT)
    assert persistent.context is engine._process.persistent_context
    assert persistent.context.browser is not None
    assert persistent.context.browser.is_connected()
    await persistent.context.add_cookies([COOKIE])
    with pytest.raises(BrowserProcessError, match="owned by BrowserEngine"):
        await engine.close_context(persistent)
    with pytest.raises(BrowserProcessError):
        engine.delete_account_data()
    await engine.shutdown()
    assert engine.delete_account_data() is True
    assert not engine.profiles.profile_path("app", "a").exists()


@pytest.mark.skipif(os.name != "posix", reason="posix permissions")
async def test_profile_tree_permissions(tmp_path: Path) -> None:
    async with BrowserEngine(tmp_path, headless=True, application_id="app") as engine:
        await engine.create_context(ProfileMode.PERSISTENT)
        for directory in (
            engine.profiles.root,
            engine.profiles.profile_path("app").parent,
            engine.profiles.profile_path("app"),
        ):
            assert (directory.stat().st_mode & 0o077) == 0


@pytest.mark.skipif(
    not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")),
    reason="headed mode needs a display (BLOCKED in headless environments)",
)
async def test_headed_mode_starts(tmp_path: Path) -> None:
    async with BrowserEngine(tmp_path, headless=False, application_id="app") as engine:
        managed = await engine.create_context()
        await managed.new_page()
        assert engine.connected


async def test_failed_start_releases_lock(tmp_path: Path, monkeypatch) -> None:
    from browser.browser_manager import process_manager

    async def fail(self, *, headless: bool):
        raise BrowserProcessError("no browser")

    monkeypatch.setattr(process_manager.BrowserProcessManager, "launch", fail)
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    with pytest.raises(BrowserProcessError):
        await engine.start()
    assert not engine.profiles.lock_path("app").exists()
    assert engine.state is EngineState.STOPPED


# ---- Gateway Auth ----

async def test_gateway_reports_auth_state_without_secret_store(tmp_path: Path) -> None:
    settings = BrowserSettings(_env_file=None, browser_data_dir=tmp_path, browser_headless=True)
    gateway = BrowserGateway(settings)
    await gateway.initialize()
    try:
        status = await gateway.get_provider_status("gemini")
        assert status["auth"] == "integration_not_available"
        chatgpt = await gateway.get_provider_status("chatgpt")
        assert chatgpt["auth"] == "not_connected"
        assert chatgpt["integration"]["configured"] is True
        assert chatgpt["integration"]["authenticated"] is False
        await gateway.disconnect("chatgpt")
    finally:
        await gateway.shutdown()


# ---- Gateway Stream Worker ----

class LocalAdapter:
    def __init__(self) -> None:
        self.initialized = False

    async def initialize(self) -> None:
        self.initialized = True

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(self.initialized, None, ConnectionStatus.CONNECTED)

    async def connect(self) -> ConnectionStatus:
        return ConnectionStatus.CONNECTED

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        return self._response(request, "background result")

    async def stream(self, request: BrowserRequest):
        yield BrowserStreamEvent(type="text.delta", delta="streamed")
        yield BrowserStreamEvent(
            type="response.completed", response=self._response(request, "streamed")
        )

    async def close(self) -> None:
        self.initialized = False

    @staticmethod
    def _response(request: BrowserRequest, text: str) -> BrowserResponse:
        return BrowserResponse(
            request_id=request.request_id,
            correlation_id=request.correlation_id,
            provider=request.provider,
            text=text,
            status=ExecutionStatus.COMPLETED,
            finish_reason="stop",
        )


def make_gateway(tmp_path: Path) -> BrowserGateway:
    registry = ApplicationRegistry()
    registry.register(ApplicationDescriptor("local", "Local"), LocalAdapter())
    settings = BrowserSettings(
        _env_file=None,
        browser_application="local",
        browser_data_dir=tmp_path,
        browser_secret_store_key=SecretStr(Fernet.generate_key().decode("ascii")),
    )
    return BrowserGateway(
        settings,
        application_registry=registry,
        capability_registry=CapabilityRegistry(),
    )


async def test_gateway_streams_and_processes_durable_background_jobs(tmp_path: Path) -> None:
    gateway = make_gateway(tmp_path)
    await gateway.initialize()
    streamed_request = BrowserRequest(
        provider="local", messages=(BrowserMessage(role="user", content="stream"),)
    )
    events = [event async for event in gateway.stream(streamed_request)]
    assert [event.type for event in events] == ["text.delta", "response.completed"]
    assert events[-1].response is not None and events[-1].response.text == "streamed"

    queued_request = BrowserRequest(
        provider="local", messages=(BrowserMessage(role="user", content="queue"),)
    )
    request_id = await gateway.enqueue(queued_request)
    for _ in range(200):
        job = await gateway.get_background_job(request_id)
        if job is not None and job.status.value == "completed":
            break
        await asyncio.sleep(0.01)
    assert job is not None and job.status.value == "completed"
    result = await gateway.get_background_result(request_id)
    assert result is not None and result.text == "background result"
    assert await gateway.get_background_job(request_id, account_id="another") is None
    assert await gateway.get_background_result(request_id, account_id="another") is None
    assert (await gateway.background_worker_health())["running"] is True
    await gateway.shutdown()


# ---- Mock Application ----

def _gateway(tmp_path: Path, application: str = "mock_app"):
    apps, caps = ApplicationRegistry(), CapabilityRegistry()
    register_builtin_applications(apps, caps)
    apps.register(ApplicationDescriptor("mock_app", "Mock"), MockPageAdapter(tmp_path))
    settings = BrowserSettings(
        _env_file=None,
        browser_application=application,
        browser_data_dir=tmp_path,
        browser_secret_store_key=SecretStr(Fernet.generate_key().decode("ascii")),
    )
    return BrowserGateway(settings, application_registry=apps, capability_registry=caps)


async def test_future_application_runs_through_gateway(tmp_path: Path) -> None:
    gateway = _gateway(tmp_path)
    ids = {p.provider_id for p in gateway.list_providers()}
    assert {"mock_app", "chatgpt", "gemini"} <= ids
    await gateway.initialize()
    response = await gateway.generate(
        BrowserRequest(provider="mock_app", messages=(BrowserMessage(role="user", content="hi"),))
    )
    assert response.text == "echo: hi"
    assert response.input_tokens is None
    await gateway.shutdown()


async def test_unavailable_application_is_reported_truthfully(tmp_path: Path) -> None:
    gateway = _gateway(tmp_path, application="chatgpt")
    await gateway.initialize()
    status = await gateway.get_provider_status("chatgpt")
    assert status["available"] is False and status["status"] == "unavailable"
    await gateway.shutdown()

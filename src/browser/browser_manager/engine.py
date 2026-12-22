import asyncio
import contextlib
from collections.abc import AsyncIterator, Collection
from enum import StrEnum
from pathlib import Path

from playwright.async_api import Browser, Playwright, async_playwright
from playwright.async_api._context_manager import PlaywrightContextManager

from browser.browser_manager.context_manager import (
    BrowserContextManager,
    ManagedContext,
    ProfileMode,
)
from browser.browser_manager.navigation_policy import NavigationPolicy
from browser.browser_manager.process_manager import BrowserProcessManager
from browser.browser_manager.profile_manager import ProfileManager
from browser.contracts.errors import BrowserProcessError
from browser.observability import METRICS


class EngineState(StrEnum):
    STOPPED = "stopped"
    RUNNING = "running"
    CRASHED = "crashed"


class BrowserEngine:
    def __init__(
        self,
        data_dir: Path,
        *,
        headless: bool = False,
        application_id: str = "default",
        account_id: str = "default",
        allowed_origins: Collection[str] = (),
    ) -> None:
        self.data_dir = data_dir
        self.policy = NavigationPolicy(allowed_origins)
        self.headless = headless
        self.application_id = application_id
        self.account_id = account_id
        self.profiles = ProfileManager(data_dir)
        self.contexts = BrowserContextManager()
        self._playwright_context: PlaywrightContextManager | None = None
        self._playwright: Playwright | None = None
        self._process: BrowserProcessManager | None = None
        self._profile_lock_fd: int | None = None

    @property
    def connected(self) -> bool:
        return self._process is not None and self._process.connected

    @property
    def state(self) -> EngineState:
        if self._process is None:
            return EngineState.STOPPED
        if self._process.connected:
            return EngineState.RUNNING
        return EngineState.CRASHED

    async def __aenter__(self) -> "BrowserEngine":
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await asyncio.shield(self.shutdown())

    async def start(self, *, persistent_profile: bool = False) -> Browser:
        if self._process is not None and self._process.connected:
            if not persistent_profile or self._process.persistent_context is not None:
                browser = self._process.browser
                if browser is None:
                    raise BrowserProcessError("Browser process has no active browser")
                return browser
            if self.contexts.active_count:
                raise BrowserProcessError(
                    "Cannot switch to a persistent profile while isolated contexts are active"
                )
            await self._process.close()
            self._process = None
            await self._stop_playwright()
        if self._process is not None:
            METRICS.increment("browser_crashes")
            pending = self.contexts.take_all_cleanup_paths()
            self.contexts.forget_all()
            for path in pending:
                self.profiles.remove_temporary(path)
            with contextlib.suppress(Exception):
                await self._process.close()
            self._process = None
        try:
            if self._profile_lock_fd is None:
                self._profile_lock_fd = self.profiles.acquire_lock(
                    self.application_id, self.account_id
                )
                self.profiles.sweep_orphaned_temporary()
            if self._playwright is None:
                self._playwright_context = async_playwright()
                self._playwright = await self._playwright_context.start()
            self._process = BrowserProcessManager(self._playwright)
            profile_path = (
                self.profiles.prepare(self.application_id, self.account_id)
                if persistent_profile
                else None
            )
            if profile_path is None:
                browser = await self._process.launch(headless=self.headless)
            else:
                browser = await self._process.launch(
                    headless=self.headless, user_data_dir=profile_path
                )
            METRICS.increment("browser_starts")
            return browser
        except Exception:
            await self._cleanup_after_start_failure()
            raise

    async def create_context(self, mode: ProfileMode = ProfileMode.EPHEMERAL) -> ManagedContext:
        if mode is ProfileMode.PERSISTENT and self._process is not None:  # noqa: SIM102
            if self._process.persistent_context is None:
                if self.contexts.active_count:
                    raise BrowserProcessError(
                        "Cannot switch to a persistent profile while isolated contexts are active"
                    )
                await self._process.close()
                self._process = None
                await self._stop_playwright()
                await self.start(persistent_profile=True)
        if self._process is None or not self._process.connected or self._process.browser is None:
            raise BrowserProcessError("Browser engine is not running")
        profile = self.profiles.prepare(self.application_id, self.account_id)
        if mode is ProfileMode.PERSISTENT:
            persistent_context = self._process.persistent_context
            if persistent_context is None:
                raise BrowserProcessError(
                    "Persistent profile mode requires start(persistent_profile=True)"
                )
            existing = self.contexts.get_persistent(self.application_id, self.account_id)
            if existing is not None:
                return existing
            return await self.contexts.adopt_persistent(
                persistent_context,
                application_id=self.application_id,
                account_id=self.account_id,
                profile_path=profile,
                policy=self.policy,
            )
        temporary = self.profiles.create_temporary() if mode is ProfileMode.TEMPORARY else None
        try:
            return await self.contexts.create(
                self._process.browser,
                application_id=self.application_id,
                account_id=self.account_id,
                profile_path=profile,
                policy=self.policy,
                mode=mode,
                temporary_dir=temporary,
            )
        except BaseException:
            if temporary is not None:
                self.profiles.remove_temporary(temporary)
            raise

    async def close_context(self, managed: ManagedContext) -> None:
        if managed.mode is ProfileMode.PERSISTENT:
            raise BrowserProcessError(
                "Persistent account contexts are owned by BrowserEngine; "
                "call shutdown() to close them"
            )
        try:
            await self.contexts.close(managed.context_id)
        finally:
            for path in self.contexts.take_cleanup_paths(managed.context_id):
                self.profiles.remove_temporary(path)

    @contextlib.asynccontextmanager
    async def open_context(
        self, mode: ProfileMode = ProfileMode.EPHEMERAL, *, timeout: float | None = None
    ) -> AsyncIterator[ManagedContext]:
        """Yields a context that is always closed, including on timeout or cancellation."""
        managed = await self.create_context(mode)
        try:
            if timeout is None:
                yield managed
            else:
                async with asyncio.timeout(timeout):
                    yield managed
        finally:
            await asyncio.shield(self.close_context(managed))

    def delete_account_data(self) -> bool:
        """Removes this account's persistent browser profile. The engine must be stopped."""
        if self.state is EngineState.RUNNING:
            raise BrowserProcessError("Stop the engine before deleting account data")
        return self.profiles.delete_account(self.application_id, self.account_id)

    async def shutdown(self) -> None:
        if self._process is not None:
            METRICS.increment("browser_shutdowns")
        errors: list[Exception] = []
        pending = self.contexts.take_all_cleanup_paths()
        try:
            await self.contexts.close_all()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        for path in pending:
            self.profiles.remove_temporary(path)
        if self._process is not None:
            try:
                await self._process.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
            self._process = None
        try:
            await self._stop_playwright()
        finally:
            self._release_profile_lock()
        if errors:
            raise BrowserProcessError(f"Browser shutdown had {len(errors)} cleanup failure(s)")

    async def _cleanup_after_start_failure(self) -> None:
        if self._process is not None:
            with contextlib.suppress(Exception):
                await self._process.close()
            self._process = None
        await self._stop_playwright()
        self._release_profile_lock()

    async def _stop_playwright(self) -> None:
        if self._playwright_context is not None:
            context, self._playwright_context = self._playwright_context, None
            playwright, self._playwright = self._playwright, None
            try:
                if playwright is not None:
                    await playwright.stop()
                else:
                    await context.__aexit__(None, None, None)
            except Exception:  # noqa: BLE001,S110
                pass

    def _release_profile_lock(self) -> None:
        if self._profile_lock_fd is not None:
            fd, self._profile_lock_fd = self._profile_lock_fd, None
            self.profiles.release_lock(self.application_id, self.account_id, fd)

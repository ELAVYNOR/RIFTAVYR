import asyncio
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from uuid import uuid4

from playwright.async_api import Browser, BrowserContext, Page

from browser.browser_manager.navigation_policy import NavigationPolicy
from browser.contracts.errors import BrowserContextError

_CONTEXT_OPTIONS = {
    "accept_downloads": False,
    "service_workers": "block",
    "permissions": [],
    "viewport": {"width": 1440, "height": 900},
}


class ProfileMode(StrEnum):
    EPHEMERAL = "ephemeral"
    TEMPORARY = "temporary"
    PERSISTENT = "persistent"


@dataclass(slots=True)
class ManagedContext:
    context_id: str
    application_id: str
    account_id: str
    context: BrowserContext
    profile_path: Path
    mode: ProfileMode = ProfileMode.EPHEMERAL
    closed: bool = False
    crashed_pages: int = 0
    pages: list[Page] = field(default_factory=list)

    @property
    def alive(self) -> bool:
        return not self.closed

    async def new_page(self) -> Page:
        if self.closed:
            raise BrowserContextError("Browser context is closed")
        page = await self.context.new_page()
        self.track_page(page)
        return page

    def track_page(self, page: Page) -> None:
        if page in self.pages:
            return
        self.pages.append(page)
        page.on("crash", lambda _page: self._page_crashed())
        page.on("close", lambda closed: self._page_closed(closed))

    def _page_crashed(self) -> None:
        self.crashed_pages += 1

    def _page_closed(self, page: Page) -> None:
        if page in self.pages:
            self.pages.remove(page)


class BrowserContextManager:
    def __init__(self) -> None:
        self._contexts: dict[str, ManagedContext] = {}
        self._cleanups: dict[str, list[Path]] = {}

    async def adopt_persistent(
        self,
        context: BrowserContext,
        *,
        application_id: str,
        account_id: str,
        profile_path: Path,
        policy: NavigationPolicy | None = None,
    ) -> ManagedContext:
        """Register Chromium's persistent context without exporting authentication state."""
        context_id = str(uuid4())
        try:
            await context.route("**/*", (policy or NavigationPolicy()).guard)
        except Exception as exc:
            raise BrowserContextError(
                "Could not apply navigation policy to persistent profile"
            ) from exc

        managed = ManagedContext(
            context_id=context_id,
            application_id=application_id,
            account_id=account_id,
            context=context,
            profile_path=profile_path,
            mode=ProfileMode.PERSISTENT,
        )
        context.on("close", lambda _ctx: self._on_closed(managed))
        context.on("page", lambda page: managed.track_page(page))
        for page in context.pages:
            managed.track_page(page)
        self._contexts[context_id] = managed
        return managed

    async def create(
        self,
        browser: Browser,
        *,
        application_id: str,
        account_id: str,
        profile_path: Path,
        policy: NavigationPolicy | None = None,
        mode: ProfileMode = ProfileMode.EPHEMERAL,
        temporary_dir: Path | None = None,
    ) -> ManagedContext:
        context_id = str(uuid4())
        if mode is ProfileMode.TEMPORARY and temporary_dir is None:
            raise BrowserContextError("Temporary mode requires a temporary profile directory")

        context: BrowserContext | None = None
        try:
            # Authentication state stays inside the live Chromium context.
            options = dict(_CONTEXT_OPTIONS)
            context = await browser.new_context(**options)  # type: ignore[arg-type]
            await context.route("**/*", (policy or NavigationPolicy()).guard)
        except Exception as exc:
            if context is not None:
                try:
                    await context.close()
                except Exception as close_exc:
                    raise BrowserContextError(
                        "Could not create or clean up isolated browser context"
                    ) from close_exc
            if isinstance(exc, BrowserContextError):
                raise
            raise BrowserContextError(
                f"Could not create isolated context for {application_id}/{account_id}"
            ) from exc

        managed = ManagedContext(
            context_id=context_id,
            application_id=application_id,
            account_id=account_id,
            context=context,
            profile_path=temporary_dir or profile_path,
            mode=mode,
        )
        context.on("close", lambda _ctx: self._on_closed(managed))
        context.on("page", lambda page: managed.track_page(page))
        self._contexts[context_id] = managed
        if temporary_dir is not None:
            self._cleanups[context_id] = [temporary_dir]
        return managed

    def _on_closed(self, managed: ManagedContext) -> None:
        managed.closed = True
        self._contexts.pop(managed.context_id, None)

    async def close(self, context_id: str) -> None:
        managed = self._contexts.pop(context_id, None)
        if managed is None:
            return
        failure: Exception | None = None
        try:
            if not managed.closed:
                await asyncio.shield(managed.context.close())
        except Exception as exc:  # noqa: BLE001
            failure = exc
        finally:
            managed.closed = True
        if failure is not None:
            raise BrowserContextError(f"Could not close context {context_id}") from failure

    def take_cleanup_paths(self, context_id: str) -> list[Path]:
        return self._cleanups.pop(context_id, [])

    def take_all_cleanup_paths(self) -> list[Path]:
        paths = [path for values in self._cleanups.values() for path in values]
        self._cleanups.clear()
        return paths

    def pending_cleanup_paths(self) -> list[Path]:
        return [path for paths in self._cleanups.values() for path in paths]

    async def close_all(self) -> None:
        failures = 0
        for context_id in tuple(self._contexts):
            try:
                await self.close(context_id)
            except Exception:  # noqa: BLE001
                failures += 1
        if failures:
            raise BrowserContextError(f"{failures} browser context(s) failed to close")

    def forget_all(self) -> None:
        for managed in self._contexts.values():
            managed.closed = True
        self._contexts.clear()
        self._cleanups.clear()

    def get(self, context_id: str) -> ManagedContext:
        try:
            return self._contexts[context_id]
        except KeyError as exc:
            raise BrowserContextError(f"Unknown browser context: {context_id}") from exc

    def get_persistent(self, application_id: str, account_id: str) -> ManagedContext | None:
        return next(
            (
                managed
                for managed in self._contexts.values()
                if managed.mode is ProfileMode.PERSISTENT
                and managed.application_id == application_id
                and managed.account_id == account_id
                and managed.alive
            ),
            None,
        )

    @property
    def active_count(self) -> int:
        return len(self._contexts)

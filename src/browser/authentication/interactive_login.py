from collections.abc import Collection
from urllib.parse import urlsplit

from playwright.async_api import Route
from playwright.async_api import TimeoutError as PlaywrightTimeout

from browser.browser_manager.engine import BrowserEngine
from browser.contracts.errors import ConfigurationError


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


class InteractiveLogin:
    """Opens a headed page for the user to sign in; never reads credentials or cookies."""

    def __init__(self, engine: BrowserEngine, *, allowed_origins: Collection[str]) -> None:
        self._engine = engine
        self._origins = frozenset(o.rstrip("/").lower() for o in allowed_origins)
        if not self._origins:
            raise ConfigurationError("At least one allowed origin is required")

    def _check(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" or _origin(url).lower() not in self._origins:
            raise ConfigurationError("Login URL origin is not allowed")

    async def run(self, start_url: str, *, timeout_seconds: float = 600.0) -> bool:
        self._check(start_url)
        if self._engine.headless:
            raise ConfigurationError("Interactive login requires headed mode")
        managed = await self._engine.create_context()
        try:
            page = await managed.context.new_page()

            async def guard(route: Route) -> None:
                request = route.request
                if (
                    request.is_navigation_request()
                    and _origin(request.url).lower() not in self._origins
                ):
                    await route.abort()
                else:
                    await route.continue_()

            await page.route("**/*", guard)
            await page.goto(start_url)
            try:
                await page.wait_for_event("close", timeout=timeout_seconds * 1000)
            except PlaywrightTimeout:
                return False
            return True
        finally:
            await self._engine.contexts.close(managed.context_id)

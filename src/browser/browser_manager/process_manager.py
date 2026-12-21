from pathlib import Path

from playwright.async_api import Browser, BrowserContext, Playwright

from browser.contracts.errors import BrowserProcessError

# No remote debugging port or address is ever passed.
LAUNCH_ARGS = ("--disable-extensions", "--disable-background-networking")


class BrowserProcessManager:
    def __init__(self, playwright: Playwright) -> None:
        self._playwright = playwright
        self._browser: Browser | None = None
        self._persistent_context: BrowserContext | None = None
        self._closing = False
        self.crashed = False

    @property
    def browser(self) -> Browser | None:
        if self._persistent_context is not None:
            return self._persistent_context.browser
        return self._browser

    @property
    def persistent_context(self) -> BrowserContext | None:
        return self._persistent_context

    @property
    def connected(self) -> bool:
        browser = self.browser
        return browser is not None and browser.is_connected()

    async def launch(self, *, headless: bool, user_data_dir: Path | None = None) -> Browser:
        try:
            if user_data_dir is not None:
                user_data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                self._persistent_context = (
                    await self._playwright.chromium.launch_persistent_context(
                        user_data_dir=str(user_data_dir),
                        headless=headless,
                        args=list(LAUNCH_ARGS),
                        accept_downloads=False,
                        service_workers="block",
                        permissions=[],
                        viewport={"width": 1440, "height": 900},
                    )
                )
                browser = self._persistent_context.browser
                if browser is None:
                    raise BrowserProcessError("Persistent Chromium context has no browser process")
            else:
                browser = await self._playwright.chromium.launch(
                    headless=headless,
                    args=list(LAUNCH_ARGS),
                )
                self._browser = browser
        except Exception as exc:
            detail = str(exc).lower()
            if not headless and (any(m in detail for m in ("missing x server", "$display", "xserver", "ozone platform", "headed browser"))):
                raise BrowserProcessError(
                    "Chromium could not start because no display is available; "
                    "set ai.browser.headless: true in config/settings.yaml"
                ) from exc
            if "executable doesn't exist" in detail or "playwright install" in detail:
                raise BrowserProcessError(
                    "Chromium is not installed; run: python -m playwright install chromium"
                ) from exc
            raise BrowserProcessError(f"Chromium could not be launched: {str(exc).splitlines()[0] if str(exc) else type(exc).__name__}") from exc
        browser.on("disconnected", self._on_disconnected)
        return browser

    def _on_disconnected(self, _browser: Browser) -> None:
        if not self._closing:
            self.crashed = True

    async def close(self) -> None:
        browser, self._browser = self._browser, None
        persistent, self._persistent_context = self._persistent_context, None
        self._closing = True
        try:
            if persistent is not None:
                await persistent.close()
            elif browser is not None and browser.is_connected():
                await browser.close()
        except Exception as exc:
            raise BrowserProcessError("Browser process did not close cleanly") from exc
        finally:
            self._closing = False

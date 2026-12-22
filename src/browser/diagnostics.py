import json
import os
import sys
from importlib import metadata
from pathlib import Path
from typing import Any

from playwright.sync_api import sync_playwright

from browser.browser_gateway import BrowserGateway
from browser.config.settings import BrowserSettings, get_settings
from browser.config.validation import validate_selection
from browser.contracts.errors import BrowserError
from browser.security.permissions import is_owner_only

PACKAGES = ("playwright", "pydantic", "pydantic-settings", "httpx", "cryptography", "keyring")


def _dependencies() -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for name in PACKAGES:
        try:
            found[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            found[name] = None
    return found


def _chromium_available() -> bool:
    try:
        with sync_playwright() as playwright:
            return Path(playwright.chromium.executable_path).is_file()
    except Exception:  # noqa: BLE001
        return False


def provider_verdicts(gateway: BrowserGateway, reports: Path) -> dict[str, dict[str, str]]:
    """VERIFIED needs evidence written by a passed authorized live test."""
    verdicts: dict[str, dict[str, str]] = {}
    ids = [d.application_id for d in gateway.application_registry.list()]
    for provider in ids:
        if provider == "gemini":
            verdict, reason = "UNAVAILABLE", "no approved subscription integration"
        elif (reports / f"verified-{provider}.json").is_file():
            verdict, reason = "VERIFIED", "authorized live test passed"
        else:
            verdict, reason = "BLOCKED", "no authorized live test evidence"
        verdicts[provider] = {"verdict": verdict, "reason": reason}
    return verdicts


def collect(settings: BrowserSettings, reports: Path) -> dict[str, Any]:
    gateway = BrowserGateway(settings)
    try:
        validate_selection(settings, gateway.application_registry)
        configuration = "valid"
    except BrowserError as error:
        configuration = str(error)
    provider = gateway.selected_provider
    authentication: str | None = None
    if gateway.auth_manager.has_strategy(provider):
        authentication = gateway.auth_manager.status(provider).state.value
    data_dir = settings.browser_data_dir
    return {
        "python": sys.version.split()[0],
        "python_supported": sys.version_info[:2] == (3, 12),
        "dependencies": _dependencies(),
        "chromium_available": _chromium_available(),
        "configuration": configuration,
        "selected_provider": provider,
        "authentication": authentication,
        "runtime_dir_owner_only": is_owner_only(data_dir),
        "providers": provider_verdicts(gateway, reports),
    }


def main() -> int:
    os.umask(0o077)
    reports = Path("reports")
    report = collect(get_settings(), reports)
    reports.mkdir(exist_ok=True)
    text = json.dumps(report, indent=2)
    (reports / "providers.json").write_text(text + "\n")
    print(text)
    healthy = report["python_supported"] and report["chromium_available"]
    return 0 if healthy and all(report["dependencies"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())

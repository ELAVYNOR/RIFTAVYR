from browser.config.settings import BrowserSettings
from browser.contracts.errors import ConfigurationError
from browser.registry.application_registry import ApplicationRegistry


def validate_selection(settings: BrowserSettings, applications: ApplicationRegistry) -> None:
    application = settings.browser_application
    if not applications.has(application):
        raise ConfigurationError(f"Unknown browser application: {application}")

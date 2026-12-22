from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from browser.config.schema import RuntimeEnvironment
from riftavyr_local import browser_dir, env_path, read_env

PACKAGE_ROOT = Path(__file__).resolve().parents[1]

def default_env_file() -> Path | None:
    try:
        return env_path()
    except FileNotFoundError:
        return None


def default_data_dir() -> Path:
    return browser_dir()


class BrowserSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=None,
        hide_input_in_errors=True,
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @classmethod
    def settings_customise_sources(cls, settings_cls, init_settings, env_settings,
                                   dotenv_settings, file_secret_settings):
        def process():
            values = env_settings()
            values.pop("browser_data_dir", None)
            return values

        def project():
            return {k.lower(): v for k, v in read_env().items()
                    if k.lower() in cls.model_fields and k.lower() != "browser_data_dir"}

        return init_settings, process, project

    browser_env: RuntimeEnvironment = RuntimeEnvironment.DEVELOPMENT
    browser_log_level: str = "INFO"
    browser_data_dir: Path = Field(default_factory=default_data_dir)
    browser_headless: bool = False
    browser_application: str = "chatgpt"
    browser_account_id: str = "default"
    browser_model: str | None = None
    browser_retention_days: int = Field(default=30, ge=0)
    browser_max_attempts: int = Field(default=3, ge=1)
    browser_backoff_base_seconds: float = Field(default=1.0, ge=0)
    browser_backoff_max_seconds: float = Field(default=60.0, ge=0)
    browser_shutdown_grace_seconds: float = Field(default=10.0, ge=0)

    browser_chatgpt_mode: Literal["browser", "http"] = "browser"
    browser_chatgpt_agent_name: str = "RIFTAVYR"
    browser_secret_store_key: SecretStr | None = None

    @field_validator("browser_chatgpt_mode", mode="before")
    @classmethod
    def normalize_chatgpt_mode(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @model_validator(mode="after")
    def validate_configuration(self) -> "BrowserSettings":
        if not self.browser_application.strip():
            raise ValueError("BROWSER_APPLICATION cannot be empty")
        object.__setattr__(self, "browser_application", self.browser_application.strip().lower())
        self.browser_log_level = self.browser_log_level.upper()
        if self.browser_log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("BROWSER_LOG_LEVEL is invalid")
        if self.browser_backoff_max_seconds < self.browser_backoff_base_seconds:
            raise ValueError("BROWSER_BACKOFF_MAX_SECONDS must be >= BROWSER_BACKOFF_BASE_SECONDS")
        object.__setattr__(self, "browser_account_id", self.browser_account_id.strip() or "default")
        if not self.browser_chatgpt_agent_name.strip():
            raise ValueError("BROWSER_CHATGPT_AGENT_NAME cannot be empty")
        if self.browser_model is not None and not self.browser_model.strip():
            object.__setattr__(self, "browser_model", None)
        data_dir = self.browser_data_dir.expanduser().resolve()
        if data_dir.exists() and not data_dir.is_dir():
            raise ValueError("BROWSER_DATA_DIR must be a directory path")
        object.__setattr__(self, "browser_data_dir", data_dir)
        return self

    @property
    def state_dir(self) -> Path:
        return self.browser_data_dir / "state"

    @property
    def profiles_dir(self) -> Path:
        return self.browser_data_dir / "profiles"


def get_settings() -> BrowserSettings:
    return BrowserSettings()

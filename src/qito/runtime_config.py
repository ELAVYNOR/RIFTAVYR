"""QITO-owned runtime configuration for selecting the model transport.

Transport selection is read only from config/settings.yaml. Environment variables
may identify the settings file and hold secrets, but cannot override the selected
transport, provider, model, or browser profile.
"""
from __future__ import annotations

import os
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

import yaml

_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TRANSPORTS = {"api", "browser"}
_PROFILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True, slots=True)
class APITransportSettings:
    provider: str = ""
    model: str = ""
    base_url: str = ""
    api_key_env: str = "RIFTAVYR_LLM_API_KEY"
    input_cost_per_1k: float | None = None
    output_cost_per_1k: float | None = None
    cached_input_cost_per_1k: float | None = None


@dataclass(frozen=True, slots=True)
class BrowserTransportSettings:
    provider: str = "chatgpt"
    profile: str = "default"
    headless: bool = False


@dataclass(frozen=True, slots=True)
class AIExecutionSettings:
    enabled: bool = False
    transport: str = "api"
    api: APITransportSettings = APITransportSettings()
    browser: BrowserTransportSettings = BrowserTransportSettings()
    source: str = ""

    def validate(self) -> "AIExecutionSettings":
        if not isinstance(self.enabled, bool):
            raise ValueError("ai.enabled must be a boolean")
        if self.transport not in _TRANSPORTS:
            raise ValueError("ai.transport must be 'api' or 'browser'")
        for field in ("input_cost_per_1k", "output_cost_per_1k", "cached_input_cost_per_1k"):
            rate = getattr(self.api, field)
            if rate is not None and (isinstance(rate, bool) or not isinstance(rate, (int, float))
                                     or not math.isfinite(rate) or rate < 0):
                raise ValueError(f"ai.api.{field} must be finite and non-negative")
        if self.enabled and self.transport == "api":
            if not self.api.provider.strip():
                raise ValueError("ai.api.provider is required when ai.transport is 'api'")
            if not self.api.model.strip():
                raise ValueError("ai.api.model is required when ai.transport is 'api'")
            if not self.api.base_url.strip():
                raise ValueError("ai.api.base_url is required when ai.transport is 'api'")
            parsed = urlsplit(self.api.base_url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                    or parsed.password or parsed.query or parsed.fragment):
                raise ValueError("ai.api.base_url must be an HTTPS URL without credentials, query, or fragment")
            if not _ENV_NAME.fullmatch(self.api.api_key_env):
                raise ValueError("ai.api.api_key_env must be a valid environment variable name")
        if self.enabled and self.transport == "browser":
            if self.browser.provider != "chatgpt":
                raise ValueError("ai.browser.provider currently supports only 'chatgpt'")
            if not _PROFILE_NAME.fullmatch(self.browser.profile):
                raise ValueError(
                    "ai.browser.profile must be 1-64 characters using letters, numbers, dot, underscore, or hyphen"
                )
            if not isinstance(self.browser.headless, bool):
                raise ValueError("ai.browser.headless must be a boolean")
            if self.browser.profile in {".", ".."}:
                raise ValueError("ai.browser.profile cannot be a path traversal component")
        return self


def _find_settings_path(path: str | Path | None, environ: Mapping[str, str]) -> Path | None:
    if path is not None:
        candidate = Path(path).expanduser().resolve()
        if candidate.is_dir():
            candidate = candidate / "config" / "settings.yaml"
        if not candidate.is_file():
            raise FileNotFoundError(f"QITO settings file not found: {candidate}")
        return candidate

    configured = str(environ.get("RIFTAVYR_SETTINGS_FILE", "")).strip()
    if configured:
        candidate = Path(configured).expanduser()
        if not candidate.is_absolute():
            root = str(environ.get("RIFTAVYR_PROJECT_ROOT", "")).strip()
            candidate = (Path(root).expanduser() if root else Path.cwd()) / candidate
        candidate = candidate.resolve()
        if not candidate.is_file():
            raise FileNotFoundError(f"RIFTAVYR_SETTINGS_FILE points to a missing file: {candidate}")
        return candidate

    project_root = str(environ.get("RIFTAVYR_PROJECT_ROOT", "")).strip()
    if project_root:
        roots = [Path(project_root).expanduser().resolve()]
    else:
        roots = list((Path.cwd().resolve(), *Path.cwd().resolve().parents))
    for root in roots:
        candidate = root / "config" / "settings.yaml"
        if candidate.is_file():
            return candidate.resolve()
    return None


def load_ai_execution_settings(
    path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> AIExecutionSettings:
    """Load QITO's AI transport selection from the single settings.yaml source.

    The loader never reads API-key values. ``api_key_env`` is only a reference to
    a secret that the QITO credential service will resolve in the next phase.
    """
    from riftavyr_local import environment
    env = environment() if environ is None else environ
    selected = _find_settings_path(path, env)
    if selected is None:
        return AIExecutionSettings()
    try:
        document = yaml.safe_load(selected.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"cannot read QITO settings {selected.name}: {type(exc).__name__}") from exc
    if not isinstance(document, Mapping):
        raise ValueError("config/settings.yaml must contain a YAML mapping")

    raw = document.get("ai", {})
    if raw is None:
        raw = {}
    if not isinstance(raw, Mapping):
        raise ValueError("ai must be a mapping in config/settings.yaml")
    unknown = set(raw) - {"enabled", "transport", "api", "browser"}
    if unknown:
        raise ValueError(f"unknown ai setting(s): {', '.join(sorted(map(str, unknown)))}")

    api_raw = raw.get("api") or {}
    browser_raw = raw.get("browser") or {}
    if not isinstance(api_raw, Mapping):
        raise ValueError("ai.api must be a mapping")
    if not isinstance(browser_raw, Mapping):
        raise ValueError("ai.browser must be a mapping")
    api_unknown = set(api_raw) - {"provider", "model", "base_url", "api_key_env",
                                  "input_cost_per_1k", "output_cost_per_1k", "cached_input_cost_per_1k"}
    browser_unknown = set(browser_raw) - {"provider", "profile", "headless"}
    if api_unknown:
        raise ValueError(f"unknown ai.api setting(s): {', '.join(sorted(map(str, api_unknown)))}")
    if browser_unknown:
        raise ValueError(f"unknown ai.browser setting(s): {', '.join(sorted(map(str, browser_unknown)))}")

    result = AIExecutionSettings(
        enabled=raw.get("enabled", False),
        transport=str(raw.get("transport", "api")).strip().lower(),
        api=APITransportSettings(
            provider=str(api_raw.get("provider", "")).strip().lower(),
            model=str(api_raw.get("model", "")).strip(),
            base_url=str(api_raw.get("base_url", "")).strip().rstrip("/"),
            api_key_env=str(api_raw.get("api_key_env", "RIFTAVYR_LLM_API_KEY")).strip(),
            input_cost_per_1k=api_raw.get("input_cost_per_1k"),
            output_cost_per_1k=api_raw.get("output_cost_per_1k"),
            cached_input_cost_per_1k=api_raw.get("cached_input_cost_per_1k"),
        ),
        browser=BrowserTransportSettings(
            provider=str(browser_raw.get("provider", "chatgpt")).strip().lower(),
            profile=str(browser_raw.get("profile", "default")).strip(),
            headless=browser_raw.get("headless", False),
        ),
        source=str(selected),
    )
    return result.validate()


__all__ = ["AIExecutionSettings", "APITransportSettings", "BrowserTransportSettings",
           "load_ai_execution_settings"]

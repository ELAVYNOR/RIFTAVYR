"""Validated proxy-provider configuration for Burp and native capture.

RIFTAVYR owns scope enforcement. This module only selects an observation provider.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

ProviderMode = Literal["auto", "burp", "native"]


def _bool_env(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean")


@dataclass(frozen=True, slots=True)
class ProxyConfig:
    provider: ProviderMode
    burp_enabled: bool
    burp_url: str
    burp_listener: str
    required: bool
    reconnect_enabled: bool

    @classmethod
    def from_env(cls) -> ProxyConfig:
        provider = os.environ.get("RIFTAVYR_PROXY_PROVIDER", "auto").strip().lower()
        if provider not in {"auto", "burp", "native"}:
            raise ValueError("RIFTAVYR_PROXY_PROVIDER must be auto, burp, or native")
        enabled = _bool_env("RIFTAVYR_BURP_ENABLED", True)
        api_url = os.environ.get("RIFTAVYR_BURP_URL", "http://127.0.0.1:1338").strip().rstrip("/")
        listener = os.environ.get("RIFTAVYR_BURP_PROXY", "http://127.0.0.1:8080").strip()
        for name, value in (("RIFTAVYR_BURP_URL", api_url), ("RIFTAVYR_BURP_PROXY", listener)):
            parsed = urlsplit(value)
            if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query or parsed.fragment):
                raise ValueError(f"{name} is not a valid HTTP(S) URL")
            if parsed.scheme == "http" and parsed.hostname not in {
                "127.0.0.1", "localhost", "::1", "host.docker.internal"
            }:
                raise ValueError(f"{name} must use HTTPS when remote")
        return cls(
            provider=provider, burp_enabled=enabled, burp_url=api_url,
            burp_listener=listener,
            required=_bool_env("RIFTAVYR_BURP_REQUIRED", False),
            reconnect_enabled=_bool_env("RIFTAVYR_BURP_RECONNECT_ENABLED", True),
        )

    def use_burp(self) -> bool:
        """Return whether Burp is selected and actually configured.

        A disabled integration must never be selected merely because the
        provider was explicitly set to ``burp``.
        """
        if self.provider == "native" or not self.burp_enabled:
            return False
        return True

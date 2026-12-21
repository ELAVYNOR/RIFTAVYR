"""Readiness check for a user-managed Burp listener and optional bridge."""
from __future__ import annotations

import os
from urllib.parse import urlsplit

from security_analyzer.integrations.proxy.burp_client import BurpBackend


async def check_burp_ready(client: BurpBackend | None = None) -> str:
    """Validate the bridge and return the browser-facing Burp HTTP listener."""
    backend = client or BurpBackend()
    await backend.connect()
    listener = os.environ.get("RIFTAVYR_BURP_PROXY", "http://127.0.0.1:8080")
    parsed = urlsplit(listener)
    if parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("RIFTAVYR_BURP_PROXY must be an HTTP listener URL")
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1", "host.docker.internal"}:
        raise ValueError("Burp browser proxy must be an HTTP loopback listener")
    return listener

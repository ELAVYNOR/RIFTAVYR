"""Static configuration for the standalone preview server."""

from __future__ import annotations

import ipaddress
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
STATIC_DIR = PACKAGE_DIR / "static"
FIXTURE_DIR = PACKAGE_DIR / "fixtures"
DEMO_FIXTURE = FIXTURE_DIR / "demo_state.json"
DEMO_FILES = FIXTURE_DIR / "demo_files.json"
INDEX_FILE = STATIC_DIR / "index.html"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_FIXTURE_BYTES = 512 * 1024
MAX_FILES_FIXTURE_BYTES = 1024 * 1024
MAX_PREVIEW_BYTES = 64 * 1024
MAX_IMAGE_BYTES = 256 * 1024

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}

LOOPBACK_NAMES = frozenset({"localhost"})


def is_loopback_host(host: str) -> bool:
    """Return True only for localhost or a loopback IP literal."""
    candidate = (host or "").strip().strip("[]")
    if candidate.lower() in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def validate_bind_host(host: str) -> str:
    """Reject any bind address that is not loopback."""
    if not is_loopback_host(host):
        raise ValueError(f"Preview server must bind to loopback only, got {host!r}")
    return host

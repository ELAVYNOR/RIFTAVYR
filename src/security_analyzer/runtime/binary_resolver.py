"""Single place to resolve a scanner binary.

Stages must call ``scanner_binary(name)`` instead of ``shutil.which(name)``.
The registry import is lazy so discovery/browser modules can import this file
without creating an import cycle.
"""
from __future__ import annotations

import shutil
import threading

_LOCK = threading.Lock()
_REGISTRY = None
_DEDICATED_OPTIONAL_BINARIES = {
    "jadx": ("jadx",),
    "apktool": ("apktool",),
    "msfconsole": ("msfconsole",),
    "zap.sh": ("zap.sh",),
}


def _shared_registry():
    global _REGISTRY
    with _LOCK:
        if _REGISTRY is None:
            from security_analyzer.runtime.tool_registry import ScannerToolRegistry
            _REGISTRY = ScannerToolRegistry()
        return _REGISTRY


def reset_binary_cache() -> None:
    """Forget cached discovery (used by tests and after installing a tool)."""
    global _REGISTRY
    with _LOCK:
        _REGISTRY = None


def scanner_binary(name: str) -> str | None:
    """Return the absolute binary path for a registered scanner, or None."""
    from security_analyzer.tools.base import ToolNotFoundError

    try:
        _spec, binary = _shared_registry().resolve_binary(name)
    except (FileNotFoundError, LookupError, ValueError, ToolNotFoundError):
        return None
    return binary


def resolve_binary(name: str) -> tuple[str | None, str]:
    """Resolve a fixed dedicated-adapter executable or registered scanner binary."""
    if not isinstance(name, str) or not name:
        return None, "invalid_binary_name"
    candidates = _DEDICATED_OPTIONAL_BINARIES.get(name)
    if candidates is not None:
        binary = next((shutil.which(candidate) for candidate in candidates if shutil.which(candidate)), None)
        return (binary, "") if binary else (None, f"{name} binary is not installed")
    binary = scanner_binary(name)
    return (binary, "") if binary else (None, f"{name} is not in the fixed scanner catalog or is not installed")

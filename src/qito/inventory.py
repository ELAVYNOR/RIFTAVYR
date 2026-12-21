"""Generic integration inventory registry. Applications register their own entries; QITO holds none."""
from __future__ import annotations

GENERATION_CALLS: dict[str, dict[str, str]] = {}  # application -> {call site: routing note}
DOCUMENTED_BYPASS: dict[str, dict[str, str]] = {}  # application -> {module: reason}


def register_inventory(application: str, calls: dict[str, str], bypass: dict[str, str] | None = None) -> None:
    GENERATION_CALLS.setdefault(application, {}).update(calls)
    DOCUMENTED_BYPASS.setdefault(application, {}).update(bypass or {})


def inventory(application: str) -> tuple[dict[str, str], dict[str, str]]:
    return dict(GENERATION_CALLS.get(application, {})), dict(DOCUMENTED_BYPASS.get(application, {}))

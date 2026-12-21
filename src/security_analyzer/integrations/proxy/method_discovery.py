"""Interpret HTTP method-discovery observations without sending probe requests."""
from __future__ import annotations

from typing import Any

_SAFE = {"GET", "HEAD", "OPTIONS"}
_KNOWN = _SAFE | {"POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"}


def analyze_allowed_methods(status_code: int, headers: dict[str, Any]) -> dict[str, Any]:
    if type(status_code) is not int or not 100 <= status_code <= 599:
        raise ValueError("Invalid HTTP status code")
    normalized = {str(k).lower(): str(v) for k, v in headers.items()}
    raw = normalized.get("allow") or normalized.get("access-control-allow-methods") or ""
    methods = sorted({item.strip().upper() for item in raw.split(",")
                      if item.strip().upper() in _KNOWN})
    return {
        "status_code": status_code,
        "advertised_methods": methods,
        "safe_methods": [method for method in methods if method in _SAFE],
        "state_changing_methods": [method for method in methods if method not in _SAFE],
        "trace_advertised": "TRACE" in methods,
        "source_header": "allow" if "allow" in normalized else (
            "access-control-allow-methods" if "access-control-allow-methods" in normalized else None
        ),
        "interpretation": "advertised_only_not_proof_of_server_acceptance",
        "probe_sent": False,
    }

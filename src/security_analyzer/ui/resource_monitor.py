"""Public resource-governor snapshot for RIFTAVYR monitoring."""
from __future__ import annotations

import os
import sys
from typing import Any


def _process_usage() -> dict[str, Any]:
    usage: dict[str, Any] = {}
    try:
        import resource
        stats = resource.getrusage(resource.RUSAGE_SELF)
        rss = float(stats.ru_maxrss)
        if sys.platform != "darwin":
            rss /= 1024.0  # Linux reports KiB; macOS reports bytes.
        else:
            rss /= (1024.0 * 1024.0)
        usage["process_cpu_sec"] = round(float(stats.ru_utime + stats.ru_stime), 3)
        usage["peak_rss_mb"] = round(rss, 2)
    except (ImportError, OSError, AttributeError, ValueError):
        usage["process_cpu_sec"] = None
        usage["peak_rss_mb"] = None
    try:
        usage["system_load_average"] = [round(float(v), 2) for v in os.getloadavg()]
    except (AttributeError, OSError):
        usage["system_load_average"] = None
    return usage


def resource_snapshot(governor) -> dict[str, Any]:
    if governor is None:
        return {"available": False, **_process_usage()}
    snapshot = getattr(governor, "snapshot", None)
    if callable(snapshot):
        data = snapshot()
        return {**(dict(data) if isinstance(data, dict) else {"available": False}),
                **_process_usage()}
    # Compatibility with older governors: expose only bounded counters.
    fields = {
        "requests_used": getattr(governor, "requests_used", None),
        "max_requests": getattr(governor, "max_requests", None),
        "elapsed_sec": getattr(governor, "elapsed_sec", None),
        "max_scan_duration_sec": getattr(governor, "max_scan_duration_sec", None),
        "cancelled": getattr(governor, "cancelled", None),
        "max_processes": getattr(governor, "max_processes", None),
        "max_concurrent_processes": getattr(governor, "max_concurrent_processes", None),
        "max_concurrent_requests": getattr(governor, "max_concurrent_requests", None),
    }
    return {"available": True, **fields, **_process_usage()}

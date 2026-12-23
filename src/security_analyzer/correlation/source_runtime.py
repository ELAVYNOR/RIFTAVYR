"""Heuristic source/runtime links. Correlations are leads, never verified findings."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit


def _norm_path(value):
    if not isinstance(value, str) or not value or "\x00" in value:
        return ""
    path = PurePosixPath(value.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        return ""
    return str(path)


def _safe_route(value):
    if not isinstance(value, str):
        return ""
    text = value
    if text.startswith(("http://", "https://")):
        parsed = urlsplit(text)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    return text.split("?", 1)[0].split("#", 1)[0]


def correlate_source_runtime(source_findings, runtime_observations, *, workspace=None):
    """Correlate every supplied source finding and runtime observation."""
    by_path = {}
    for finding in source_findings:
        item = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        path = _norm_path(item.get("path") or item.get("file_path"))
        if path:
            by_path.setdefault(path, []).append(item)
    correlations = []
    for observation in runtime_observations:
        obs = dict(observation)
        path = _norm_path(obs.get("source_path") or obs.get("file_path"))
        candidates = by_path.get(path, []) if path else []
        route = _safe_route(obs.get("route") or obs.get("endpoint") or "")
        for finding in candidates:
            fingerprint = hashlib.sha256(
                json.dumps([finding.get("fingerprint"), obs.get("observation_id"), route],
                           sort_keys=True, default=str).encode()
            ).hexdigest()
            correlations.append({
                "correlation_id": fingerprint,
                "source_fingerprint": finding.get("fingerprint"),
                "runtime_observation_id": obs.get("observation_id"),
                "source_path": path, "route": route,
                "status": "candidate_requires_independent_verification",
                "verified": False,
                "reason": "A shared source path is a triage hint, not proof of exploitability.",
            })
    result = {"schema_version": 1, "scan_id": getattr(workspace, "scan_id", ""),
              "stage_id": "source_runtime_correlation", "status": "hypothesis_only",
              "count": len(correlations), "correlations": correlations}
    if workspace is not None:
        workspace.write_json_atomic("analysis/source_runtime_correlation.json", result)
    return result


_DYNAMIC = re.compile(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}|[0-9a-fA-F]{24,})$")


def _runtime_pattern(url: str) -> str:
    path = urlsplit(str(url)).path or "/"
    parts = ["{}" if _DYNAMIC.match(part) else part for part in path.split("/")]
    return "/".join(parts).rstrip("/") or "/"


def _safe_runtime_url(url: str, safe_path: str) -> str:
    parsed = urlsplit(str(url))
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = host + (f":{port}" if port is not None else "")
    return f"{parsed.scheme.lower()}://{netloc}{safe_path}"


def _match(route: str, runtime: str) -> bool:
    left, right = route.split("/"), runtime.split("/")
    return len(left) == len(right) and all(
        a == b or a == "{}" or b == "{}" for a, b in zip(left, right, strict=False)
    )


def correlate_routes(routes, findings, endpoints, *, window: int = 120):
    """Link all source routes to all matching runtime endpoints; links remain candidates."""
    runtime = []
    for endpoint in endpoints:
        url = endpoint.get("canonical_url") or endpoint.get("url")
        if url:
            pattern = _runtime_pattern(url)
            runtime.append((pattern, _safe_runtime_url(url, pattern),
                            str(endpoint.get("method", "")).upper()))
    by_file: dict[str, list[dict]] = {}
    for finding in findings:
        by_file.setdefault(str(finding.get("path", "")), []).append(finding)

    correlations, unmatched = [], []
    for route in routes:
        route_method = str(route.get("method", "ANY")).upper()
        route_pattern = str(route.get("route", ""))
        route_path = str(route.get("path", ""))
        route_line = route.get("line")
        hits = [
            (url, method) for pattern, url, method in runtime
            if _match(route_pattern, pattern)
            and (route_method == "ANY" or not method or method == route_method)
        ]
        near = [
            finding for finding in by_file.get(route_path, [])
            if isinstance(route_line, int) and isinstance(finding.get("line"), int)
            and 0 <= finding["line"] - route_line <= window
        ]
        if not hits:
            unmatched.append({"method": route_method, "route": route_pattern,
                              "path": route_path, "line": route_line})
            continue
        for url, _ in hits:
            correlations.append({
                "route": route_pattern, "method": route_method,
                "source_path": route_path, "source_line": route_line,
                "runtime_url": url,
                "source_fingerprints": [finding.get("fingerprint") for finding in near],
                "status": "candidate_requires_independent_verification",
                "verified": False,
            })
    return {
        "correlations": correlations,
        "unmatched_routes": unmatched,
        "correlations_total": len(correlations),
        "unmatched_routes_total": len(unmatched),
        "correlations_truncated": 0,
        "unmatched_routes_truncated": 0,
    }

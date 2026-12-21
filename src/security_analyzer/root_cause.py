"""Dependency-light canonical finding root-cause identity.

This module intentionally imports no application subsystems so verification,
reconciliation and reporting can share one stable identity without cycles.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

_ID_SEGMENT = re.compile(
    r"^(?:[0-9]{1,18}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.I,
)


def _safe_endpoint(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw or len(raw) > 2048:
        return ""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            path = raw.split("?", 1)[0].split("#", 1)[0]
            segments = [
                "{id}" if _ID_SEGMENT.fullmatch(segment) else segment.lower()
                for segment in path.split("/")
            ]
            return "/".join(segments)[:512]
        host = parsed.hostname.lower()
        if ":" in host:
            host = f"[{host}]"
        port = parsed.port
        default = 443 if parsed.scheme == "https" else 80
        netloc = host if port in (None, default) else f"{host}:{port}"
        segments = [
            "{id}" if _ID_SEGMENT.fullmatch(segment) else segment.lower()
            for segment in (parsed.path or "/").split("/")
        ]
        normalized_path = "/".join(segments) or "/"
        return urlunsplit((parsed.scheme.lower(), netloc, normalized_path, "", ""))
    except ValueError:
        return ""


def root_cause_id_for_finding(finding: dict[str, Any]) -> str:
    if not isinstance(finding, dict):
        raise TypeError("finding must be a mapping")
    meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
    explicit = str(meta.get("root_cause_id") or meta.get("source_fingerprint") or "").strip()
    if explicit:
        material = "explicit:" + explicit[:256]
    else:
        location = meta.get("source_location") if isinstance(meta.get("source_location"), dict) else {}
        path = str(location.get("path") or meta.get("source_path") or "").replace("\\", "/")
        line = str(location.get("start_line") or location.get("line") or meta.get("line_number") or "")
        category = str(finding.get("category") or "unknown").lower()
        endpoint = _safe_endpoint(
            meta.get("target_url") or meta.get("url") or meta.get("mutated_url")
            or finding.get("endpoint")
        )
        parameter = str(meta.get("parameter_location") or meta.get("parameter") or finding.get("parameter") or "")
        fallback = str(finding.get("finding_id") or finding.get("title") or "unlocated") if not any(
            (endpoint, parameter, path)
        ) else ""
        material = "|".join((category, endpoint, parameter, path, line, fallback))
    return "rc_" + hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:20]

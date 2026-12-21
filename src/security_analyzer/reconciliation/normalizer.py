from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from security_analyzer.reconciliation.contracts import CATEGORY_ALIASES, HTTP_METHODS, SEVERITY_ALIASES

_CWE_RE = re.compile(r"(?:CWE[-_ ]?)?(\d{1,5})", re.I)


def normalize_severity(value: object) -> str:
    return SEVERITY_ALIASES.get(str(value or "").strip().lower(), "INFO")


def normalize_category(value: object) -> str:
    key = re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_") or "uncategorized"
    return CATEGORY_ALIASES.get(key, key)[:120]


def normalize_cwe(value: object) -> str:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    m = _CWE_RE.search(str(value or ""))
    return f"CWE-{int(m.group(1))}" if m else ""


def normalize_method(value: object) -> str:
    m = str(value or "").strip().upper()
    return m if m in HTTP_METHODS else ""


def normalize_parameter(value: object) -> str:
    return str(value or "").strip()[:256]


def normalize_url(value: object) -> str:
    """Lowercase scheme/host, drop default port and fragment; keep path case and query parameter *names*."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 2048:
        return ""
    try:
        p = urlsplit(raw)
        if p.scheme.lower() not in {"http", "https"} or not p.hostname:
            return raw[:512]
        host = f"[{p.hostname.lower()}]" if ":" in p.hostname else p.hostname.lower()
        default = 443 if p.scheme.lower() == "https" else 80
        netloc = host if p.port in (None, default) else f"{host}:{p.port}"
        names = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
        query = "&".join(f"{n}=" for n in names)
        return urlunsplit((p.scheme.lower(), netloc, p.path or "/", query, ""))
    except ValueError:
        return ""


def url_parameters(value: object) -> list[str]:
    try:
        return sorted({k for k, _ in parse_qsl(urlsplit(str(value or "")).query, keep_blank_values=True)})
    except ValueError:
        return []


def normalize_source_path(value: object) -> str:
    p = str(value or "").replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p[:512]


def normalize_line(value: object) -> int | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None

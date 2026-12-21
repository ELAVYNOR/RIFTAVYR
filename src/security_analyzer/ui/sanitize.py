"""Central display sanitization for untrusted agent and scan telemetry."""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit, urlunsplit

from security_analyzer.utils.redaction import scrub_text

_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_ACCESS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[PRIVATE KEY REDACTED]"),
)
_URL = re.compile(r"https?://[^\s<>'\"]+", re.I)


def _strip_url_query(match: re.Match[str]) -> str:
    raw = match.group(0).rstrip(".,);]")
    suffix = match.group(0)[len(raw):]
    try:
        parsed = urlsplit(raw)
        if parsed.scheme and parsed.hostname:
            host = parsed.hostname
            if parsed.port:
                host = f"{host}:{parsed.port}"
            return urlunsplit((parsed.scheme, host, parsed.path, "", "")) + suffix
    except ValueError:
        pass
    return "[REDACTED_URL]" + suffix


def sanitize_display_text(value: str, *, limit: int = 2000) -> str:
    if not isinstance(value, str):
        return ""
    for key, secret in os.environ.items():
        if len(secret) >= 6 and re.search(r"(?i)(password|passwd|secret|token|cookie|api_?key|storage_key)", key):
            value = value.replace(secret, "[redacted]")
    value = re.sub(r"""(?im)["\']?[\w.-]*(?:cookie|authorization|password|passwd|token|secret|api[_-]?key|storage_key)["\']?\s*[:=][^\r\n]*""",
                   "[redacted]", value)
    text = scrub_text(value[:max(0, limit)])
    text = _URL.sub(_strip_url_query, text)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text[:limit]

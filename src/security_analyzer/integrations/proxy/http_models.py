"""Unified, sanitized HTTP exchange models shared by proxy and agent workflows."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SECRET = re.compile(r"(?:authorization|cookie|token|secret|password|passwd|api.?key|session|csrf|xsrf|credential|otp|jwt)", re.I)
_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailer", "transfer-encoding", "upgrade"}


def sanitize_url(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    query = urlencode([(k, "[REDACTED]" if _SECRET.search(k) else v)
                       for k, v in parse_qsl(parsed.query, keep_blank_values=True)])
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", query, ""))[:4096]


def sanitize_headers(headers: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in list(headers.items())[:128]:
        key = str(name)[:256]
        result[key] = "[REDACTED]" if _SECRET.search(key) else str(value)[:4096]
    return result


@dataclass(frozen=True, slots=True)
class HTTPRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    source: str = "unknown"
    request_id: str | None = None
    identity_id: str | None = None

    def __post_init__(self) -> None:
        method = str(self.method).upper()
        parsed = urlsplit(self.url)
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("Unsupported HTTP method")
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Request URL must be absolute HTTP(S)")
        if parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Request URL cannot contain credentials or fragments")
        if any(ch in self.url for ch in "\r\n\x00"):
            raise ValueError("Request URL contains control characters")
        try:
            parsed.port  # noqa: B018
        except ValueError as exc:
            raise ValueError("Request URL contains an invalid port") from exc
        if len(self.url) > 8192 or len(self.headers) > 128 or len(self.body) > 1024 * 1024:
            raise ValueError("HTTP request exceeds configured bounds")
        for name, value in self.headers.items():
            if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", str(name)):
                raise ValueError("Invalid HTTP header name")
            if "\r" in str(value) or "\n" in str(value):
                raise ValueError("HTTP header values cannot contain line breaks")
        object.__setattr__(self, "method", method)

    @property
    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower().rstrip(".")

    @property
    def path(self) -> str:
        parsed = urlsplit(self.url)
        return parsed.path or "/"

    @property
    def parameter_names(self) -> list[str]:
        return sorted({key for key, _ in parse_qsl(urlsplit(self.url).query, keep_blank_values=True)})

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    @property
    def fingerprint(self) -> str:
        parsed = urlsplit(self.url)
        material = json.dumps({
            "method": self.method, "scheme": parsed.scheme, "host": parsed.netloc.lower(),
            "path": parsed.path or "/", "query_names": sorted(self.parameter_names),
            "query_sha256": hashlib.sha256(parsed.query.encode()).hexdigest(),
            "headers_sha256": hashlib.sha256(json.dumps(sorted((k.lower(), v) for k, v in self.headers.items()), separators=(",", ":")).encode()).hexdigest(),
            "body_sha256": self.body_sha256,
            # The same HTTP request issued by two authenticated identities is
            # not equivalent for authorization testing. Keep replay dedupe
            # isolated per identity without persisting credential values.
            "identity_id": self.identity_id or "anonymous",
        }, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(material).hexdigest()

    def to_dict(self, *, include_body: bool = False) -> dict[str, Any]:
        data = {
            "method": self.method, "url": sanitize_url(self.url),
            "headers": sanitize_headers(self.headers), "body_bytes": len(self.body),
            "body_sha256": self.body_sha256, "source": self.source,
            "request_id": self.request_id, "identity_id": self.identity_id,
            "parameter_names": self.parameter_names, "fingerprint": self.fingerprint,
        }
        if include_body:
            data["body"] = self.body.decode("utf-8", errors="replace")[:8192]
        return data


@dataclass(frozen=True, slots=True)
class HTTPResponse:
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: int | None = None
    truncated: bool = False

    def __post_init__(self) -> None:
        if type(self.status_code) is not int or not 100 <= self.status_code <= 599:
            raise ValueError("Invalid HTTP status code")
        if len(self.body) > 1024 * 1024:
            raise ValueError("HTTP response body exceeds 1 MiB model limit")

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code, "headers": sanitize_headers(self.headers),
            "body_bytes": len(self.body), "body_sha256": self.body_sha256,
            "elapsed_ms": self.elapsed_ms, "truncated": self.truncated,
        }


@dataclass(frozen=True, slots=True)
class HTTPExchange:
    request: HTTPRequest
    response: HTTPResponse | None
    captured_at: str | None = None
    provenance: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request": self.request.to_dict(),
            "response": self.response.to_dict() if self.response else None,
            "captured_at": self.captured_at,
            "provenance": {str(k): str(v)[:256] for k, v in list(self.provenance.items())[:32]},
        }

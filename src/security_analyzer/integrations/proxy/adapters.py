"""Adapters from existing RIFTAVYR browser, Burp and scanner records to HTTPExchange."""
from __future__ import annotations

import base64
import binascii
from typing import Any

from security_analyzer.integrations.proxy.http_models import (
    HTTPExchange,
    HTTPRequest,
    HTTPResponse,
)


def from_browser_exchange(row: dict[str, Any], *, identity_id: str | None = None) -> HTTPExchange:
    if not isinstance(row, dict):
        raise ValueError("Browser exchange must be an object")
    url = str(row.get("sanitized_url") or row.get("url") or "")
    request = HTTPRequest(
        method=str(row.get("method") or "GET"), url=url,
        headers={str(k): str(v) for k, v in (row.get("request_headers") or {}).items()},
        body=b"", source="browser", request_id=str(row.get("exchange_id") or "") or None,
        identity_id=identity_id,
    )
    response = None
    if type(row.get("status_code")) is int:
        response = HTTPResponse(
            status_code=row["status_code"],
            headers={str(k): str(v) for k, v in (row.get("response_headers") or {}).items()},
            body=b"",
        )
    return HTTPExchange(request, response, provenance={"resource_type": str(row.get("resource_type") or "")})


def _decode(value: Any) -> bytes | None:
    if not isinstance(value, str) or len(value) > 3 * 1024 * 1024:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None
    return raw if len(raw) <= 2 * 1024 * 1024 else None


def from_burp_exchange(item: dict[str, Any]) -> HTTPExchange:
    if not isinstance(item, dict):
        raise ValueError("Burp exchange must be an object")
    url = str(item.get("url") or "")
    raw_request = _decode(item.get("request_raw_b64"))
    if not url or raw_request is None:
        raise ValueError("Burp exchange requires a URL and bounded raw request")
    head, separator, body = raw_request.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("Malformed Burp request")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ", 2) if lines else []
    if len(parts) < 2:
        raise ValueError("Malformed Burp request line")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()
    request = HTTPRequest(
        method=parts[0], url=url, headers=headers, body=body,
        source="burp", request_id=str(item.get("id") or "") or None,
    )
    response = None
    raw_response = _decode(item.get("response_raw_b64"))
    if raw_response:
        head, separator, body = raw_response.partition(b"\r\n\r\n")
        if separator:
            lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
            status_parts = lines[0].split(" ", 2) if lines else []
            if len(status_parts) > 1 and status_parts[1].isdigit():
                response_headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        key, value = line.split(":", 1)
                        response_headers[key.strip()] = value.strip()
                response = HTTPResponse(
                    int(status_parts[1]), response_headers, body[:1024 * 1024],
                    truncated=len(body) > 1024 * 1024,
                )
    return HTTPExchange(request, response, str(item.get("time") or "") or None,
                        provenance={"provider": "burp"})


def from_scanner_observation(row: dict[str, Any]) -> HTTPExchange:
    if not isinstance(row, dict):
        raise ValueError("Scanner observation must be an object")
    url = str(row.get("url") or row.get("target") or row.get("endpoint") or "")
    request = HTTPRequest(
        method=str(row.get("method") or "GET"), url=url,
        headers={}, body=b"", source=str(row.get("tool") or "scanner")[:64],
        request_id=str(row.get("execution_id") or row.get("id") or "") or None,
    )
    status = row.get("status_code") or row.get("status")
    response = None
    if type(status) is int and 100 <= status <= 599:
        response = HTTPResponse(status, {}, b"")
    return HTTPExchange(request, response, str(row.get("timestamp") or "") or None,
                        provenance={"tool": str(row.get("tool") or "unknown")[:64]})


def from_requests_response(response: Any, *, source: str = "scoped_http") -> HTTPExchange:
    """Adapt a requests.Response returned by RIFTAVYR's ScopedHttpClient."""
    prepared = getattr(response, "request", None)
    if prepared is None:
        raise ValueError("requests response does not contain its prepared request")
    url = str(getattr(prepared, "url", "") or "")
    body = getattr(prepared, "body", None)
    if isinstance(body, str):
        body = body.encode("utf-8")
    if not isinstance(body, bytes):
        body = b""
    request = HTTPRequest(
        method=str(getattr(prepared, "method", "GET") or "GET"),
        url=url,
        headers={str(k): str(v) for k, v in dict(getattr(prepared, "headers", {}) or {}).items()},
        body=body[:1024 * 1024], source=source,
    )
    raw_response = getattr(response, "content", b"")
    if not isinstance(raw_response, bytes):
        raw_response = bytes(raw_response)
    result = HTTPResponse(
        status_code=int(getattr(response, "status_code", 0)),
        headers={str(k): str(v) for k, v in dict(getattr(response, "headers", {}) or {}).items()},
        body=raw_response[:1024 * 1024],
        elapsed_ms=int(getattr(getattr(response, "elapsed", None), "total_seconds", lambda: 0)() * 1000),
        truncated=len(raw_response) > 1024 * 1024,
    )
    return HTTPExchange(request, result, provenance={"source": source})

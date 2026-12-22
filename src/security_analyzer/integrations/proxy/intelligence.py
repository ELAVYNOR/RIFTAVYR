from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

_SECRET_NAME = re.compile(r"(?:authorization|proxy.?authorization|cookie|set.?cookie|password|passwd|token|secret|api.?key|access.?key|client.?secret|session|csrf|xsrf|credential|private.?key)", re.I)
_SECRET_ASSIGNMENT = re.compile(r'''(?i)(["']?(?:password|passwd|token|secret|api[_-]?key|access[_-]?key|client[_-]?secret|session(?:id)?|csrf|xsrf)["']?\s*[:=]\s*)(["'][^"']*["']|[^& ,;}]+)''')
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_MAX_RAW_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class HistoryFilters:
    host: str | None = None
    url_contains: str | None = None
    path_contains: str | None = None
    method: str | None = None
    status_code: int | None = None
    content_type: str | None = None
    request_contains: str | None = None
    parameter_contains: str | None = None
    response_contains: str | None = None
    header_contains: str | None = None
    since: str | None = None
    until: str | None = None

    def __post_init__(self):
        for name in ("host", "url_contains", "path_contains", "method", "content_type",
                     "request_contains", "response_contains", "header_contains", "since", "until"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or len(value) > 512):
                raise ValueError(f"{name} must be a string of at most 512 characters")
        if self.status_code is not None and (type(self.status_code) is not int or not 100 <= self.status_code <= 599):
            raise ValueError("status_code must be an HTTP status code")
        if self.method is not None and not re.fullmatch(r"[A-Za-z]{1,16}", self.method):
            raise ValueError("method must contain 1-16 letters")
        for value in (self.since, self.until):
            if value:
                _parse_time(value)



def _safe_url(url: str) -> str:
    parsed = urlsplit(url)
    query = urlencode([
        (key, "[REDACTED]" if _SECRET_NAME.search(key) else value)
        for key, value in __import__("urllib.parse", fromlist=["parse_qsl"]).parse_qsl(
            parsed.query, keep_blank_values=True
        )
    ])
    return parsed._replace(query=query, fragment="").geturl()[:2048]


def _parse_time(value: str) -> float:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _decode_b64(value: Any, required: bool = False) -> bytes | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or len(value) > (_MAX_RAW_BYTES * 4 // 3 + 8):
        raise ValueError("Invalid or oversized base64 HTTP message")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Invalid base64 HTTP message") from exc
    if len(raw) > _MAX_RAW_BYTES:
        raise ValueError("HTTP message exceeds 2 MiB")
    return raw


def _parse_headers(raw_head: bytes):
    lines = raw_head.decode("iso-8859-1", errors="replace").split("\r\n")
    start = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if not line or line[:1] in {" ", "\t"} or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if key:
            headers[key] = (headers[key] + ", " if key in headers else "") + value.strip()
    return start, headers


def parse_http_message(raw: bytes | None, response: bool):
    if raw is None:
        return None
    if not isinstance(raw, bytes) or len(raw) > _MAX_RAW_BYTES:
        raise ValueError("HTTP message is invalid or exceeds 2 MiB")
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("Malformed HTTP message: header separator missing")
    start, headers = _parse_headers(head)
    body_text = body.decode("utf-8", errors="replace")
    content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    parts = start.split(" ", 2)
    status = int(parts[1]) if response and len(parts) > 1 and parts[1].isdigit() else None
    return {"start_line": start[:2048], "status_code": status,
            "method": parts[0].upper() if not response and parts else None,
            "headers": headers, "content_type": content_type[:256],
            "body": body, "body_text": body_text,
            "body_bytes": len(body), "body_sha256": hashlib.sha256(body).hexdigest()}


def redact_headers(headers: dict[str, str]):
    return {str(k): ("[REDACTED]" if _SECRET_NAME.search(str(k)) else str(v)[:4096])
            for k, v in headers.items()}


def redact_body(body: bytes, content_type: str, max_chars: int = 12000):
    text = body.decode("utf-8", errors="replace")
    media = content_type.casefold()
    if "json" in media:
        try:
            parsed = json.loads(text)
            def clean(value):
                if isinstance(value, dict):
                    return {str(k): ("[REDACTED]" if _SECRET_NAME.search(str(k)) else clean(v))
                            for k, v in value.items()}
                if isinstance(value, list):
                    return [clean(v) for v in value[:1000]]
                if isinstance(value, str):
                    return _BEARER.sub(r"\1 [REDACTED]", value)
                return value
            text = json.dumps(clean(parsed), ensure_ascii=False)
        except (ValueError, TypeError):
            text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    elif "x-www-form-urlencoded" in media:
        text = urlencode([(k, "[REDACTED]" if _SECRET_NAME.search(k) else v)
                          for k, v in parse_qsl(text, keep_blank_values=True)])
    else:
        text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = _BEARER.sub(r"\1 [REDACTED]", text)
    return {"text": text[:max_chars], "truncated": len(text) > max_chars,
            "original_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def _extract_parameters(url: str, body: bytes, content_type: str) -> dict[str, list[dict[str, str]]]:
    from security_analyzer.utils.redaction import scrub_text

    def safe_value(name: str, value: Any) -> str:
        if _SECRET_NAME.search(name):
            return "[REDACTED]"
        text = scrub_text(str(value))
        text = _BEARER.sub(r"\1 [REDACTED]", text)
        return text[:1024]

    query = [
        {
            "name": key[:256],
            "value": safe_value(key, value),
        }
        for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)[:200]
    ]
    body_params: list[dict[str, str]] = []
    media = (content_type or "").casefold()
    if "x-www-form-urlencoded" in media:
        values = parse_qsl(body.decode("utf-8", errors="replace"), keep_blank_values=True)
        body_params = [
            {
                "name": key[:256],
                "value": safe_value(key, value),
            }
            for key, value in values[:200]
        ]
    elif "json" in media:
        try:
            parsed = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(parsed, dict):
                body_params = [
                    {
                        "name": str(key)[:256],
                        "value": safe_value(str(key), value),
                    }
                    for key, value in list(parsed.items())[:200]
                ]
        except (ValueError, TypeError):
            pass
    return {"query": query, "body": body_params}


async def inspect_exchange(backend: Any, request_id: str, scope_engine: Any,
                           max_body_chars: int = 12000):
    if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
        raise ValueError("Invalid request identifier")
    item = await backend.get_request(request_id)
    if not isinstance(item, dict) or str(item.get("id", "")) != request_id:
        raise ValueError("Backend returned a mismatched request identifier")
    url = str(item.get("url") or "")
    if not url:
        raise PermissionError("Captured exchange has no scope-checkable URL")
    scope_engine.enforce_url(url, check_dns=True)
    if not item.get("request_raw_b64"):
        if item.get("request_raw_available") is False:
            raise NotImplementedError(
                "The selected native history provider stores metadata only; "
                "raw HTTP inspection requires the Burp bridge."
            )
        raise ValueError("Burp bridge did not return the captured raw request")
    req = parse_http_message(_decode_b64(item.get("request_raw_b64"), True), False)
    resp_raw = _decode_b64(item.get("response_raw_b64"))
    resp = parse_http_message(resp_raw, True) if resp_raw else None
    request = {
        "start_line": req["start_line"],
        "method": req["method"],
        "headers": redact_headers(req["headers"]),
        "content_type": req["content_type"],
        "parameters": _extract_parameters(url, req["body"], req["content_type"]),
        "body": redact_body(req["body"], req["content_type"], max_body_chars),
    }
    response = None
    if resp:
        location = next(
            (value for key, value in resp["headers"].items() if key.lower() == "location"),
            None,
        )
        redirect_url = urljoin(url, location) if location else None
        safe_redirect = None
        if redirect_url:
            try:
                scope_engine.enforce_url(redirect_url, check_dns=True)
                safe_redirect = _safe_url(redirect_url)
            except Exception:  # noqa: BLE001
                safe_redirect = "[OUT_OF_SCOPE]"
        response = {
            "start_line": resp["start_line"],
            "status_code": resp["status_code"],
            "headers": redact_headers(resp["headers"]),
            "content_type": resp["content_type"],
            "response_bytes": resp["body_bytes"],
            "is_redirect": bool(resp["status_code"] and 300 <= resp["status_code"] < 400),
            "redirect_location": safe_redirect,
            "body": redact_body(resp["body"], resp["content_type"], max_body_chars),
        }
    timing_ms = next(
        (item.get(key) for key in ("response_time_ms", "elapsed_ms", "duration_ms")
         if isinstance(item.get(key), (int, float)) and not isinstance(item.get(key), bool)),
        None,
    )
    return {
        "request_id": request_id,
        "url": _safe_url(url),
        "captured_at": str(item.get("time") or item.get("timestamp") or "")[:64] or None,
        "timing_ms": timing_ms,
        "request": request,
        "response": response,
        "response_available": response is not None,
    }


def _matches(row: dict, exchange: dict | None, filters: HistoryFilters):
    url = str(row.get("url") or "")
    parsed = urlsplit(url)
    if filters.host and filters.host.casefold() not in (parsed.hostname or "").casefold():
        return False
    if filters.url_contains and filters.url_contains.casefold() not in url.casefold():
        return False
    if filters.path_contains and filters.path_contains.casefold() not in parsed.path.casefold():
        return False
    if filters.method and str(row.get("method") or "").upper() != filters.method.upper():
        return False
    if filters.status_code is not None and row.get("status") != filters.status_code:
        return False

    # Timestamp and summary metadata are searchable without downloading the
    # raw exchange. Deep body/header filters are evaluated after inspection.
    stamp = row.get("time") or row.get("timestamp")
    if filters.since or filters.until:
        try:
            timestamp = _parse_time(str(stamp))
        except (ValueError, TypeError):
            return False
        if filters.since and timestamp < _parse_time(filters.since):
            return False
        if filters.until and timestamp > _parse_time(filters.until):
            return False

    if exchange is None:
        summary_type = str(row.get("content_type") or "")
        return not (filters.content_type and summary_type and filters.content_type.casefold() not in summary_type.casefold())

    req, resp = exchange.get("request") or {}, exchange.get("response") or {}
    types = str(req.get("content_type") or "") + " " + str(resp.get("content_type") or "")
    if filters.content_type and filters.content_type.casefold() not in types.casefold():
        return False
    request_body = req.get("body") if isinstance(req.get("body"), dict) else {}
    response_body = resp.get("body") if isinstance(resp.get("body"), dict) else {}
    request_text = str(request_body.get("text") or req.get("body_text") or "")
    response_text = str(response_body.get("text") or resp.get("body_text") or "")
    request_searchable = f"{req.get('start_line', '')} {request_text}".casefold()
    response_searchable = f"{resp.get('start_line', '')} {response_text}".casefold()
    if filters.request_contains and filters.request_contains.casefold() not in request_searchable:
        return False
    if filters.parameter_contains:
        query_params = " ".join(
            f"{key}={value}" for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        )
        parameter_searchable = f"{query_params} {request_text}".casefold()
        if filters.parameter_contains.casefold() not in parameter_searchable:
            return False
    if filters.response_contains and filters.response_contains.casefold() not in response_searchable:
        return False
    headers = json.dumps({
        "request": req.get("headers", {}),
        "response": resp.get("headers", {}),
    }).casefold()
    return not (filters.header_contains and filters.header_contains.casefold() not in headers)


async def search_history(backend: Any, scope_engine: Any, filters: HistoryFilters,
                         page_size: int = 50, max_results: int = 200,
                         max_inspections: int = 200):
    if type(page_size) is not int or not 1 <= page_size <= 100: raise ValueError("page_size must be 1-100")  # noqa: E701
    if type(max_results) is not int or not 1 <= max_results <= 1000: raise ValueError("max_results must be 1-1000")  # noqa: E701
    if type(max_inspections) is not int or not 1 <= max_inspections <= 1000: raise ValueError("max_inspections must be 1-1000")  # noqa: E701
    page_method = getattr(backend, "list_requests_page", None)
    paginated = callable(page_method)
    offset, cursor, pages, inspected, has_more = 0, None, 0, 0, False
    seen, matched = set(), []
    seen_cursors: set[str] = set()
    pagination_stalled = False
    while len(matched) < max_results and pages < 100:
        pages += 1
        if paginated:
            page = await page_method(limit=page_size, offset=offset, cursor=cursor)
            rows = page.get("requests", []) if isinstance(page, dict) else []
            cursor = page.get("next_cursor") if isinstance(page, dict) else None
            has_more = bool(page.get("has_more")) if isinstance(page, dict) else False
        else:
            if pages > 1: break  # noqa: E701
            rows = await backend.list_requests(limit=page_size, filter_query=None)
            has_more = False
        if not isinstance(rows, list) or len(rows) > page_size: raise ValueError("Invalid history page")  # noqa: E701
        if not rows: break  # noqa: E701
        for row in rows:
            if not isinstance(row, dict): continue  # noqa: E701
            rid, url = str(row.get("id") or row.get("request_id") or ""), str(row.get("url") or "")
            if not rid or rid in seen or not url: continue  # noqa: E701
            seen.add(rid)
            try: scope_engine.enforce_url(url, check_dns=True)  # noqa: E701
            except Exception: continue  # noqa: BLE001,E701,S112
            if not _matches(row, None, filters): continue  # noqa: E701
            needs_exchange = any((
                filters.content_type, filters.request_contains,
                filters.parameter_contains, filters.response_contains, filters.header_contains,
            ))
            exchange = None
            if needs_exchange and inspected < max_inspections:
                try:
                    full = await inspect_exchange(backend, rid, scope_engine)
                    inspected += 1
                    rq, rs = full["request"], full.get("response") or {}
                    exchange = {"request": {"content_type": rq["content_type"],
                                            "body_text": rq["body"]["text"], "headers": rq["headers"]},
                                "response": {"content_type": rs.get("content_type", ""),
                                             "body_text": (rs.get("body") or {}).get("text", ""),
                                             "headers": rs.get("headers", {})}}
                except Exception: continue  # noqa: BLE001,E701,S112
            if not _matches(row, exchange, filters): continue  # noqa: E701
            matched.append({"id": rid, "method": str(row.get("method") or "GET").upper(),
                            "url": _safe_url(url), "status": row.get("status"),
                            "length": row.get("length"), "time": row.get("time")})
            if len(matched) >= max_results: break  # noqa: E701
        if not paginated or not has_more:
            break
        if cursor:
            if cursor in seen_cursors:
                pagination_stalled = True
                break
            seen_cursors.add(cursor)
        else:
            offset += len(rows)
    return {"requests": matched, "count": len(matched), "pages_fetched": pages,
            "pagination_supported": paginated,
            "pagination_complete": bool(paginated and not has_more and not pagination_stalled),
            "inspection_count": inspected,
            "pagination_stalled": pagination_stalled,
            "truncated": len(matched) >= max_results or (not paginated and len(rows) >= page_size)
                        or (paginated and has_more) or pagination_stalled}


def compare_exchange_summaries(original: dict, replay: dict):
    old, new = original.get("response") or {}, replay.get("response") or {}
    old_body, new_body = old.get("body") or {}, new.get("body") or {}
    return {"status_changed": old.get("status_code") != new.get("status_code"),
            "original_status": old.get("status_code"), "replay_status": new.get("status_code"),
            "content_type_changed": old.get("content_type") != new.get("content_type"),
            "body_hash_changed": old_body.get("sha256") != new_body.get("sha256"),
            "original_body_bytes": old_body.get("original_bytes"),
            "replay_body_bytes": new_body.get("original_bytes")}

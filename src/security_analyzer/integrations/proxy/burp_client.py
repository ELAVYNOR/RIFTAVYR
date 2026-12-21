"""Loopback-only client for the optional local RIFTAVYR Burp Extension."""
from __future__ import annotations

import asyncio
import base64
import binascii
import os
import re
from urllib.parse import quote, urlsplit

import requests

from security_analyzer.integrations.proxy.backend import ProxyUnavailable
from security_analyzer.integrations.proxy.pagination import BurpHistoryPaginationMixin

_ID = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")


class BurpBackend(BurpHistoryPaginationMixin):
    def __init__(self, *, base_url: str | None = None, token: str | None = None,
                 timeout: int = 15) -> None:
        self.base_url = (base_url or os.environ.get(
            "RIFTAVYR_BURP_URL", "http://127.0.0.1:1338"
        )).rstrip("/")
        # ``token`` is accepted for backward compatibility but intentionally unused.
        # The bridge is unauthenticated and must bind exclusively to loopback.
        if type(timeout) is not int or not 1 <= timeout <= 60:
            raise ValueError("timeout must be between 1 and 60 seconds")
        self.timeout = timeout
        self.max_response_bytes = 2 * 1024 * 1024
        self._state = "disconnected"
        parsed = urlsplit(self.base_url)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("Invalid Burp bridge endpoint")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1", "host.docker.internal"}:
            raise ValueError("Remote Burp bridge endpoints must use HTTPS")

    def _call(self, method: str, path: str, **kwargs):
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.pop("Authorization", None)
        session = requests.Session()
        # The bridge is a local control-plane endpoint. requests.request() uses
        # HTTP_PROXY/HTTPS_PROXY from the process environment by default, which
        # can send 127.0.0.1 traffic to an unrelated proxy and cause a
        # ConnectionError even while curl/localhost health checks succeed.
        # Never inherit ambient proxy settings for this loopback API client.
        bridge_host = urlsplit(self.base_url).hostname
        session.trust_env = bridge_host not in {
            "127.0.0.1", "localhost", "::1", "host.docker.internal"
        }
        try:
            # Do not follow redirects: the bridge API is expected to remain
            # on its configured loopback origin.
            with session.request(
                method, f"{self.base_url}{path}", timeout=(3, self.timeout),
                headers=headers, allow_redirects=False, stream=True, **kwargs,
            ) as response:
                if 300 <= response.status_code < 400:
                    raise ProxyUnavailable("Burp bridge redirects are not permitted")
                response.raise_for_status()
                declared = response.headers.get("Content-Length")
                if declared and (not declared.isdigit() or int(declared) > self.max_response_bytes):
                    raise ProxyUnavailable("Burp bridge response exceeds configured size limit")
                chunks = []
                total = 0
                for chunk in response.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > self.max_response_bytes:
                        raise ProxyUnavailable("Burp bridge response exceeds configured size limit")
                    chunks.append(chunk)
                try:
                    payload = __import__("json").loads(b"".join(chunks))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise ProxyUnavailable("Burp bridge returned invalid JSON") from exc
        except requests.HTTPError as exc:
            self._state = "unauthenticated" if exc.response is not None and exc.response.status_code in {401, 403} else "unavailable"
            status = exc.response.status_code if exc.response is not None else "unknown"
            raise ProxyUnavailable(f"Burp bridge HTTP {status}") from exc
        except (requests.RequestException, ValueError) as exc:
            self._state = "unavailable"
            raise ProxyUnavailable(f"Burp bridge request failed: {type(exc).__name__}") from exc
        finally:
            session.close()
        self._state = "connected"
        return payload

    async def connect(self) -> None:
        payload = await asyncio.to_thread(self._call, "GET", "/health")
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            self._state = "unavailable"
            raise ProxyUnavailable("Burp bridge health check returned an invalid response")
        self._state = "connected"

    async def close(self) -> None:
        self._state = "disconnected"

    def status(self) -> dict[str, str]:
        return {"state": self._state, "endpoint": self.base_url}

    async def list_requests(self, *, limit: int = 50, filter_query: str | None = None):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if filter_query is not None and (
            not isinstance(filter_query, str) or len(filter_query) > 512
            or any(ord(char) < 32 for char in filter_query)
        ):
            raise ValueError("Invalid proxy filter")
        payload = await asyncio.to_thread(
            self._call, "GET", "/history", params={"limit": limit, "q": filter_query or ""}
        )
        rows = payload.get("requests") if isinstance(payload, dict) else payload
        if not isinstance(rows, list) or len(rows) > limit:
            raise ProxyUnavailable("Burp bridge returned an invalid history list")
        return [self._validate_summary(row) for row in rows]

    async def get_request(self, request_id: str):
        self._validate_id(request_id)
        payload = await asyncio.to_thread(self._call, "GET", f"/history/{quote(request_id, safe='')}")
        if not isinstance(payload, dict) or str(payload.get("id", "")) != request_id:
            raise ProxyUnavailable("Burp bridge returned an invalid request record")
        self._validate_b64(payload.get("request_raw_b64"), required=True)
        self._validate_b64(payload.get("response_raw_b64"), required=False)
        return payload

    async def send_raw(self, *, host: str, port: int, tls: bool, raw: bytes):
        if not isinstance(host, str) or not host or len(host) > 253 or any(ord(c) < 33 for c in host):
            raise ValueError("Invalid replay host")
        if type(port) is not int or not 1 <= port <= 65535 or type(tls) is not bool:
            raise ValueError("Invalid replay connection parameters")
        if not isinstance(raw, bytes) or len(raw) > 1024 * 1024:
            raise ValueError("Raw replay request must be bytes no larger than 1 MiB")
        payload = await asyncio.to_thread(self._call, "POST", "/send", json={
            "host": host, "port": port, "tls": tls,
            "raw_b64": base64.b64encode(raw).decode("ascii"),
        })
        if not isinstance(payload, dict) or type(payload.get("status")) is not int:
            raise ProxyUnavailable("Burp bridge returned an invalid replay response")
        self._validate_b64(payload.get("response_raw_b64"), required=False)
        return payload

    async def list_sitemap(self, *, prefix: str | None = None):
        if prefix is not None and (len(prefix) > 2048 or any(ord(c) < 32 for c in prefix)):
            raise ValueError("Invalid sitemap prefix")
        payload = await asyncio.to_thread(
            self._call, "GET", "/sitemap", params={"prefix": prefix or ""}
        )
        rows = payload.get("entries") if isinstance(payload, dict) else payload
        if not isinstance(rows, list) or len(rows) > 10000:
            raise ProxyUnavailable("Burp bridge returned an invalid sitemap")
        return rows

    async def view_sitemap_entry(self, entry_id: str):
        self._validate_id(entry_id)
        payload = await asyncio.to_thread(self._call, "GET", f"/sitemap/{quote(entry_id, safe='')}")
        if not isinstance(payload, dict):
            raise ProxyUnavailable("Burp bridge returned an invalid sitemap entry")
        return payload

    @staticmethod
    def _validate_id(value: str) -> None:
        if not isinstance(value, str) or not _ID.fullmatch(value):
            raise ValueError("Invalid proxy identifier")

    @staticmethod
    def _validate_b64(value, *, required: bool) -> None:
        if value is None and not required:
            return
        if not isinstance(value, str) or len(value) > 2 * 1024 * 1024:
            raise ProxyUnavailable("Burp bridge returned invalid raw HTTP data")
        try:
            base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ProxyUnavailable("Burp bridge returned invalid raw HTTP data") from exc

    @staticmethod
    def _validate_summary(row):
        if not isinstance(row, dict):
            raise ProxyUnavailable("Burp bridge returned an invalid history item")
        request_id = row.get("id")
        BurpBackend._validate_id(request_id)
        method, url = row.get("method"), row.get("url")
        if not isinstance(method, str) or len(method) > 16 or not isinstance(url, str) or len(url) > 2048:
            raise ProxyUnavailable("Burp bridge returned an invalid history item")
        return {
            "id": request_id, "method": method.upper(), "url": url,
            "status": row.get("status") if type(row.get("status")) is int else None,
            "length": row.get("length") if type(row.get("length")) is int else None,
            "time": str(row.get("time") or "")[:64],
        }

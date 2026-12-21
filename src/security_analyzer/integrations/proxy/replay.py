"""HTTP replay transport that can only send through RIFTAVYR's trusted scope proxy."""
from __future__ import annotations

import os
from urllib.parse import urlsplit

import requests

from security_analyzer.core.egress import is_trusted_scope_proxy


class ScopeProxyReplayTransport:
    def __init__(self, *, timeout_sec: int = 30, max_response_bytes: int = 128 * 1024):
        if type(timeout_sec) is not int or not 1 <= timeout_sec <= 60:
            raise ValueError("timeout_sec must be between 1 and 60")
        if type(max_response_bytes) is not int or not 1024 <= max_response_bytes <= 1024 * 1024:
            raise ValueError("max_response_bytes must be between 1 KiB and 1 MiB")
        self.timeout_sec = timeout_sec
        self.max_response_bytes = max_response_bytes

    def send(self, *, method: str, url: str, headers: dict[str, str], body: bytes):
        if os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") != "1":
            raise PermissionError("RIFTAVYR egress enforcement is not enabled")
        proxy = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
        if not is_trusted_scope_proxy(proxy):
            raise PermissionError("No trusted RIFTAVYR scope-aware egress proxy is configured")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Replay destination must be an absolute HTTP(S) URL")
        session = requests.Session()
        session.trust_env = False
        try:
            response = session.request(
                method, url, headers=headers, data=body,
                proxies={"http": proxy, "https": proxy},
                timeout=self.timeout_sec, allow_redirects=False,
                verify=True, stream=True,
            )
            chunks = []
            total = 0
            for chunk in response.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                total += len(chunk)
                if total > self.max_response_bytes:
                    chunks.append(chunk[:max(0, self.max_response_bytes - (total - len(chunk)))])
                    break
                chunks.append(chunk)
            body_bytes = b"".join(chunks)
            return {
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "body": body_bytes,
                "body_truncated": total > self.max_response_bytes,
            }
        finally:
            session.close()

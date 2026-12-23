"""Local OpenAI/Anthropic compatible proxy: every request is optimized by QITO, then forwarded.

Keys and prompts are never stored or logged. Usage: ``python -m qito.server``.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .compression.integrity import redact_secrets
from .gateway import _shrink_content, optimize_messages

__all__ = ["create_server", "optimize_body", "main"]

_ROUTES = {"/v1/chat/completions": "openai", "/v1/responses": "openai",
           "/v1/messages": "anthropic", "/v1/messages/count_tokens": "anthropic"}
_HOP = frozenset({"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
                  "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
                  "accept-encoding", "expect"})

_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE = re.compile(r"[\t\x20-\x7e\x80-\xff]*")


def _redact_text(content: Any) -> Any:
    """Redact a string or the text blocks of a list; every other field is kept."""
    if isinstance(content, str):
        return redact_secrets(content)
    if isinstance(content, list):
        return [{**p, "text": redact_secrets(p["text"])}
                if isinstance(p, dict) and isinstance(p.get("text"), str) else p for p in content]
    return content


def _redact_tool_results(message: Any) -> Any:
    """Anthropic ``tool_result`` blocks get the same treatment as OpenAI ``tool`` messages."""
    if not isinstance(message, dict) or not isinstance(message.get("content"), list):
        return message
    return {**message, "content": [
        {**p, "content": _shrink_content(_redact_text(p["content"]), [0])}
        if isinstance(p, dict) and p.get("type") == "tool_result" and "content" in p else p
        for p in message["content"]]}


def optimize_body(body: dict[str, Any], provider: str) -> dict[str, Any]:
    """Return the request body with QITO applied to its text. Outside agents cannot retrieve evidence."""
    out = dict(body)
    instructions = ""
    if "input" in out and "messages" not in out:  # OpenAI Responses API
        if isinstance(out.get("instructions"), str):
            instructions = out["instructions"] = redact_secrets(out["instructions"])
        items = out["input"]
        single = isinstance(items, str)
        if single:
            items = [{"role": "user", "content": items}]
        optimized = optimize_messages(
            items, model=str(out.get("model") or ""), provider=provider, stage="proxy",
            instructions=instructions, tools_text=json.dumps(out.get("tools") or [], default=str),
            retrieval_available=False)
        optimized = [{k: v for k, v in m.items() if k != "_qito_optimized"} if isinstance(m, dict) else m
                     for m in optimized]
        out["input"] = optimized[0]["content"] if single else optimized
        return out
    if provider == "anthropic" and "system" in out:
        out["system"] = _redact_text(out["system"])
        system = out["system"]
        instructions = system if isinstance(system, str) else json.dumps(system, default=str)
    messages = optimize_messages(
        out["messages"], model=str(out.get("model") or ""), provider=provider, stage="proxy",
        instructions=instructions, tools_text=json.dumps(out.get("tools") or [], default=str),
        retrieval_available=False)
    messages = [{k: v for k, v in m.items() if k != "_qito_optimized"} if isinstance(m, dict) else m
                for m in messages]
    out["messages"] = [_redact_tool_results(m) for m in messages] if provider == "anthropic" else messages
    return out


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - nothing is logged
        return None

    def _error(self, status: int, message: str, provider: str = "openai") -> None:
        error = {"type": "qito_proxy_error", "message": message}
        body = {"type": "error", "error": error} if provider == "anthropic" else {"error": error}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> bytes:
        if "chunked" not in (self.headers.get("Transfer-Encoding") or "").lower():
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))
        parts = []
        while size := int(self.rfile.readline().split(b";")[0].strip() or b"0", 16):
            parts.append(self.rfile.read(size))
            self.rfile.readline()
        while self.rfile.readline() not in (b"\r\n", b"\n", b""):
            pass
        return b"".join(parts)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        path = urlsplit(self.path).path.rstrip("/")
        if path != "/v1/models" and not path.startswith("/v1/models/"):
            self._error(404, "unknown endpoint")
            return
        provider = "anthropic" if self.headers.get("anthropic-version") else "openai"
        self._forward(provider, None, "GET")

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        path = urlsplit(self.path).path.rstrip("/")
        provider = _ROUTES.get(path)
        if provider is None:
            self._error(404, "unknown endpoint")
            return
        try:
            body = json.loads(self._read_body())
            if not isinstance(body, dict):
                raise ValueError
            if path == "/v1/responses":
                if not isinstance(body.get("input"), (str, list)):
                    raise ValueError
            elif not isinstance(body.get("messages"), list):
                raise ValueError
        except ValueError:
            self._error(400, "body must be a JSON object with a messages list (or input for /v1/responses)", provider)
            return
        try:
            data = json.dumps(optimize_body(body, provider), ensure_ascii=False).encode()
        except Exception as exc:  # noqa: BLE001 - never forward unoptimized input
            self._error(500, f"QITO optimization failed ({type(exc).__name__})", provider)
            return
        self._forward(provider, data)

    def _forward(self, provider: str, data: bytes | None, method: str = "POST") -> None:
        upstream = self.server.upstreams[provider]  # type: ignore[attr-defined]
        base = upstream.path.rstrip("/")
        path = self.path
        if base.endswith("/v1"):  # accept provider URLs with or without /v1
            path = path[len("/v1"):]
        secure = upstream.scheme == "https"
        connection_type = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        connection = connection_type(upstream.hostname, upstream.port)
        try:
            headers = {k: v for k, v in self.headers.items() if k.lower() not in _HOP}
            headers["Accept-Encoding"] = "identity"
            if data is not None:
                headers["Content-Length"] = str(len(data))
            try:
                connection.request(method, base + path, body=data, headers=headers)
                response = connection.getresponse()
            except (OSError, http.client.HTTPException) as exc:
                self._error(502, f"provider unreachable ({type(exc).__name__})", provider)
                return
            self._relay(response)
        finally:
            connection.close()

    def _relay(self, response: http.client.HTTPResponse) -> None:
        """Pass status, headers and body back as they arrive."""
        self.close_connection = True
        chunked = self.request_version == "HTTP/1.1"
        try:
            # Use the local reason phrase; upstream status text is untrusted.
            self.send_response_only(response.status)
            for key, value in response.getheaders():
                if (key.lower() not in _HOP and _HEADER_NAME.fullmatch(key)
                        and _HEADER_VALUE.fullmatch(value)):
                    # Serialize only values with both HTTP line delimiters removed.
                    self.send_header(key.replace("\r", "").replace("\n", ""),
                                     value.replace("\r", "").replace("\n", ""))
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            while piece := response.read1(65536):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece) if chunked else piece)
                self.wfile.flush()
            # read1() returns b"" on a cut connection too; only a complete body is terminated.
            if chunked and not response.length:
                self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):
            return  # either side disconnected; the missing last chunk marks the body incomplete


def create_server(host: str = "127.0.0.1", port: int = 8787,
                  openai_url: str = "https://api.openai.com",
                  anthropic_url: str = "https://api.anthropic.com") -> ThreadingHTTPServer:
    upstreams = {}
    for name, url in (("openai", openai_url), ("anthropic", anthropic_url)):
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"{name} provider URL must be http(s)://host")
        upstreams[name] = parsed
    server = ThreadingHTTPServer((host, port), _Handler)
    server.upstreams = upstreams  # type: ignore[attr-defined]
    return server


def main(argv: list[str] | None = None) -> None:
    env = os.environ.get
    parser = argparse.ArgumentParser(prog="python -m qito.server", description="QITO local proxy")
    parser.add_argument("--host", default=env("RIFTAVYR_QITO_PROXY_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=env("RIFTAVYR_QITO_PROXY_PORT", "8787"))
    parser.add_argument("--openai-url", default=env("RIFTAVYR_QITO_OPENAI_URL", "https://api.openai.com"))
    parser.add_argument("--anthropic-url", default=env("RIFTAVYR_QITO_ANTHROPIC_URL", "https://api.anthropic.com"))
    args = parser.parse_args(argv)
    server = create_server(args.host, args.port, args.openai_url, args.anthropic_url)
    print(f"QITO proxy on http://{args.host}:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

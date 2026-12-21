"""Loopback-only, standard-library server for the read-only frontend.

Without a provider it is the standalone preview: packaged static assets and a synthetic
demo fixture. With a provider (the embedded monitor) it serves only read-only live
summaries and never any demo data. It never starts or controls RIFTAVYR.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Sequence
from urllib.parse import parse_qs, unquote, urlsplit

from . import config, fileservice
from .contracts import ID_PATTERN, is_app_route, validate_demo_state

_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}
_FILES_PREFIX = "/api/demo/files/"
_LIVE_FILES_PREFIX = "/api/live/files/"
_MAX_AFTER = 2**53
# The HTML report preview is rendered in a sandboxed frame: no scripts, no network, no forms, no navigation.
_RAW_HEADERS = {
    "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
    "X-Frame-Options": "SAMEORIGIN",
}


_STATE_LOCK = threading.Lock()
_STATE_CACHE: dict = {}


def load_demo_state() -> dict:
    """Read and validate the synthetic fixture; raises ValueError when invalid.

    The validated result is reused until the file changes (path, mtime or size), so
    repeated requests do not re-read and re-validate it. Each caller gets its own copy.
    """
    path = config.DEMO_FIXTURE
    stat = path.stat()
    if stat.st_size > config.MAX_FIXTURE_BYTES:
        raise ValueError("Demo fixture exceeds size limit")
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    with _STATE_LOCK:
        cached = _STATE_CACHE.get("state")
        if cached is not None and cached[0] == key:
            return json.loads(cached[1])
    data = json.loads(path.read_text(encoding="utf-8"))
    errors = validate_demo_state(data)
    if errors:
        raise ValueError("Invalid demo fixture: " + "; ".join(errors[:5]))
    with _STATE_LOCK:
        _STATE_CACHE["state"] = (key, json.dumps(data))
    return data


class PreviewServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, host: str, port: int, quiet: bool = False, provider=None) -> None:
        config.validate_bind_host(host)
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.quiet = quiet
        self.provider = provider  # None: standalone demo preview. Set: live read-only monitor.
        super().__init__((host, port), PreviewHandler)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        host = f"[{host}]" if ":" in host else host
        return f"http://{host}:{port}"


class PreviewHandler(BaseHTTPRequestHandler):
    server_version = "RiftavyrFrontendPreview"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- plumbing ---------------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:  # noqa: D401
        if not getattr(self.server, "quiet", False):
            sys.stderr.write("[preview] " + fmt % args + "\n")

    def _send(self, status: int, body: bytes, content_type: str, head_only: bool = False, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        # Per-response headers replace the defaults of the same name, so a header is never sent twice.
        headers = {**config.SECURITY_HEADERS, **(extra or {})}
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _json(self, status: int, payload: dict, head_only: bool = False, extra: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, config.CONTENT_TYPES[".json"], head_only, extra)

    def _error(self, status: HTTPStatus, head_only: bool = False, extra: dict | None = None) -> None:
        self._json(status, {"error": status.phrase, "status": int(status)}, head_only, extra)

    def _host_allowed(self) -> bool:
        raw = (self.headers.get("Host") or "").strip()
        if raw.startswith("["):
            host = raw[1:].split("]", 1)[0]
        else:
            host = raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw
        return host.lower() in _ALLOWED_HOSTS

    # -- routing ----------------------------------------------------------
    def _dispatch(self, head_only: bool) -> None:
        if not self._host_allowed():
            self._error(HTTPStatus.MISDIRECTED_REQUEST, head_only)
            return
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        if "\x00" in path or "\\" in path or not path.startswith("/"):
            self._error(HTTPStatus.BAD_REQUEST, head_only)
            return

        provider = getattr(self.server, "provider", None)
        if path == "/healthz":
            self._json(HTTPStatus.OK, {"status": "ok", "mode": "live" if provider else "preview"}, head_only)
        elif provider is not None and path in ("/api/live/snapshot", "/api/live/events", "/api/live/stage-results"):
            self._serve_live(provider, path, parts.query, head_only)
        elif provider is not None and path.startswith(_LIVE_FILES_PREFIX):
            self._serve_live_file(provider, path[len(_LIVE_FILES_PREFIX):], head_only)
        elif provider is not None and path.startswith("/api/"):
            self._error(HTTPStatus.NOT_FOUND, head_only)  # a live monitor never exposes demo data
        elif path == "/api/demo/state":
            self._serve_fixture(head_only)
        elif path.startswith(_FILES_PREFIX):
            self._serve_demo_file(path[len(_FILES_PREFIX):], head_only)
        elif path == "/favicon.ico":
            self._send(HTTPStatus.NO_CONTENT, b"", "text/plain", head_only)
        elif path.startswith("/static/"):
            self._serve_static(path[len("/static/"):], head_only)
        elif is_app_route(path):
            self._serve_file(config.INDEX_FILE, head_only, live=provider is not None)
        else:
            self._error(HTTPStatus.NOT_FOUND, head_only)

    def _serve_live(self, provider, path: str, query: str, head_only: bool) -> None:
        try:
            if path == "/api/live/stage-results":
                values = parse_qs(query)
                offset = values.get("offset", ["0"])[0]
                if not offset.isascii() or not offset.isdigit() or len(offset) > 8:
                    self._error(HTTPStatus.BAD_REQUEST, head_only)
                    return
                payload = provider.stage_results(values.get("stage", [""])[0],
                                                 values.get("run", [""])[0], int(offset))
            elif path == "/api/live/snapshot":
                payload = provider.snapshot()
            else:
                raw = parse_qs(query).get("after", ["0"])[0]
                after = int(raw) if raw.isdigit() and len(raw) <= 16 else -1
                if not 0 <= after < _MAX_AFTER:
                    self._error(HTTPStatus.BAD_REQUEST, head_only)
                    return
                payload = provider.events_after(after)
            self._json(HTTPStatus.OK, payload, head_only)
        except fileservice.FileError as exc:
            self._json(exc.status, {"error": HTTPStatus(exc.status).phrase, "status": exc.status, "reason": exc.reason}, head_only)
        except Exception as exc:  # noqa: BLE001 - a display failure must never reach the scan
            self.log_message("live provider error: %s", exc)
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, head_only)

    def _serve_live_file(self, provider, rest: str, head_only: bool) -> None:
        """GET /api/live/files/<id>[/download]; IDs are resolved by the provider, never as paths."""
        parts = rest.split("/")
        if len(parts) not in (1, 2) or (len(parts) == 2 and parts[1] != "download"):
            self._error(HTTPStatus.NOT_FOUND, head_only)
            return
        if not ID_PATTERN.match(parts[0]):
            self._error(HTTPStatus.BAD_REQUEST, head_only)
            return
        try:
            if len(parts) == 2:
                body, mime, extra = provider.file_download(parts[0])
                self._send(HTTPStatus.OK, body, mime, head_only, extra)
            else:
                self._json(HTTPStatus.OK, provider.file_preview(parts[0]), head_only)
        except fileservice.FileError as exc:
            self._json(exc.status, {"error": HTTPStatus(exc.status).phrase, "status": exc.status, "reason": exc.reason}, head_only)
        except Exception as exc:  # noqa: BLE001
            self.log_message("live file error: %s", exc)
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, head_only)

    def _serve_fixture(self, head_only: bool) -> None:
        try:
            self._json(HTTPStatus.OK, load_demo_state(), head_only)
        except (OSError, ValueError) as exc:
            self.log_message("fixture error: %s", exc)
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, head_only)

    def _serve_demo_file(self, rest: str, head_only: bool) -> None:
        """GET /api/demo/files/<id>[/download|/raw]; IDs are matched against fixtures only."""
        parts = rest.split("/")
        action = parts[1] if len(parts) == 2 else ""
        if len(parts) not in (1, 2) or action not in ("", "download", "raw"):
            self._error(HTTPStatus.NOT_FOUND, head_only)
            return
        file_id = parts[0]
        if not ID_PATTERN.match(file_id):
            self._error(HTTPStatus.BAD_REQUEST, head_only)
            return
        try:
            store = fileservice.load_store()
            record = fileservice.lookup(store, file_id)
            if action == "download":
                body, mime, extra = fileservice.download_headers(record)
                self._send(HTTPStatus.OK, body, mime, head_only, extra)
            elif action == "raw":
                if record.mime != "text/html":
                    raise fileservice.FileError(404, "not_html")
                self._send(HTTPStatus.OK, record.data or b"", "text/html; charset=utf-8", head_only, _RAW_HEADERS)
            else:
                self._json(HTTPStatus.OK, fileservice.preview_payload(record), head_only)
        except fileservice.FileError as exc:
            phrase = HTTPStatus(exc.status).phrase
            self._json(exc.status, {"error": phrase, "status": exc.status, "reason": exc.reason}, head_only)
        except (OSError, ValueError) as exc:
            self.log_message("file service error: %s", exc)
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, head_only)

    def _serve_static(self, relative: str, head_only: bool) -> None:
        segments = PurePosixPath(relative).parts
        if not segments or any(part in ("", ".", "..") or part.startswith(".") for part in segments):
            self._error(HTTPStatus.NOT_FOUND, head_only)
            return
        candidate = config.STATIC_DIR.joinpath(*segments)
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(config.STATIC_DIR.resolve())
        except (OSError, ValueError):
            self._error(HTTPStatus.NOT_FOUND, head_only)
            return
        self._serve_file(resolved, head_only, live=getattr(self.server, "provider", None) is not None)

    def _serve_file(self, path: Path, head_only: bool, live: bool = False) -> None:
        content_type = config.CONTENT_TYPES.get(path.suffix.lower())
        if content_type is None or not path.is_file():
            self._error(HTTPStatus.NOT_FOUND, head_only)
            return
        try:
            body = path.read_bytes()
        except OSError:
            self._error(HTTPStatus.NOT_FOUND, head_only)
            return
        if live and path == config.INDEX_FILE:  # the page learns its true source from the server that serves it
            body = body.replace(b'<meta name="riftavyr-mode" content="demo">', b'<meta name="riftavyr-mode" content="live">').replace(b"RIFTAVYR Monitor (Demo)", b"RIFTAVYR Monitor")
        self._send(HTTPStatus.OK, body, content_type, head_only)

    # -- verbs ------------------------------------------------------------
    def do_GET(self) -> None:
        self._dispatch(head_only=False)

    def do_HEAD(self) -> None:
        self._dispatch(head_only=True)

    def _method_not_allowed(self) -> None:
        self._error(HTTPStatus.METHOD_NOT_ALLOWED, extra={"Allow": "GET, HEAD"})

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _method_not_allowed


def start_in_thread(host: str = config.DEFAULT_HOST, port: int = 0, quiet: bool = True, provider=None) -> tuple[PreviewServer, threading.Thread]:
    """Start the server in a daemon thread (used by tests)."""
    server = PreviewServer(host, port, quiet=quiet, provider=provider)
    thread = threading.Thread(target=server.serve_forever, name="riftavyr-frontend-preview", daemon=True)
    thread.start()
    return server, thread


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "inspect":
        from .recorded import main as inspect_main
        return inspect_main(args_list[1:])
    parser = argparse.ArgumentParser(description="Standalone RIFTAVYR frontend preview (demo data only).")
    parser.add_argument("--host", default=config.DEFAULT_HOST, help="loopback host (default: %(default)s)")
    parser.add_argument("--port", type=int, default=config.DEFAULT_PORT, help="port (default: %(default)s)")
    args = parser.parse_args(argv)
    if not config.DEMO_FIXTURE.is_file() or not config.DEMO_FILES.is_file():
        print("The demo preview needs synthetic fixtures that are not part of an installed RIFTAVYR package. "
              "Run `python -m frontend` from a source checkout. The monitor itself starts automatically with `riftavyr`.", file=sys.stderr)
        return 2
    try:
        server = PreviewServer(args.host, args.port)
    except (ValueError, OSError) as exc:
        print(f"Cannot start preview: {exc}", file=sys.stderr)
        return 2
    print(f"RIFTAVYR frontend preview (demo data) at {server.url}  -  Ctrl+C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping preview.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

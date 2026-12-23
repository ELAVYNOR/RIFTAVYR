
from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import select
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingUDPServer
from urllib.parse import urlsplit

import yaml

from security_analyzer.core.docker_proxy_scope import DockerProxyScope, load_docker_proxy_scope
from security_analyzer.core.target_context import TargetContext

MAX_REQUEST_BODY = 10 * 1024 * 1024
CONNECT_TIMEOUT = 10
TUNNEL_IDLE_TIMEOUT = 120


def load_scope_engine(
    scope_path: Path | None = None,
    cloud_scope_path: Path | None = None,
    target: str | None = None,
) -> TargetContext | DockerProxyScope:
    # Cloud-provider documents are not target allowlists; do not expand
    # the configured assessment scope from them.
    del cloud_scope_path
    if scope_path is not None:
        if target is not None:
            raise ValueError("Pass either an explicit target or an approved scope file.")
        return load_docker_proxy_scope(scope_path)
    return TargetContext(
        target or os.environ.get("RIFTAVYR_ASSESSMENT_TARGET", "https://localhost")
    )


ACTIVE_SCOPE_MAX_AGE_SEC = 6 * 60 * 60


def _merge_active_scope_domains(
    base_engine: TargetContext | DockerProxyScope,
    active_scope_dir: Path | None,
) -> TargetContext | DockerProxyScope:
    del active_scope_dir
    return base_engine


def load_dns_scope_engine(
    target_scope_path: Path | None = None,
    intel_scope_path: Path | None = None,
    cloud_scope_path: Path | None = None,
    target: str | None = None,
) -> TargetContext | DockerProxyScope:
    scope = load_scope_engine(target_scope_path, cloud_scope_path, target=target)
    if intel_scope_path is None:
        return scope
    intel = load_docker_proxy_scope(intel_scope_path)
    contexts = scope.contexts if isinstance(scope, DockerProxyScope) else (scope,)
    return DockerProxyScope(contexts + intel.contexts)


class ScopedProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ScopedEgressProxy"
    sys_version = ""

    scope_engine: TargetContext | DockerProxyScope
    active_scope_dir: Path | None = None
    connect_timeout = CONNECT_TIMEOUT

    def _effective_scope_engine(self) -> TargetContext | DockerProxyScope:
        return _merge_active_scope_domains(self.scope_engine, self.active_scope_dir)

    def log_message(self, fmt: str, *args) -> None:
        # Do not log full URLs, query parameters, cookies or credentials.
        return

    def _deny(self, status: int, message: str) -> None:
        body = (message + "\n").encode("utf-8", errors="replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _validated_destination(self, url: str):
        decision = self._effective_scope_engine().evaluate_url(url, check_dns=True)
        if not decision.allowed:
            return None, decision.reason

        parsed = urlsplit(decision.normalized_url)
        if parsed.scheme not in {"http", "https"}:
            return None, "Unsupported URL scheme"

        if not decision.resolved_ips:
            return None, "Destination has no validated IP addresses"

        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        # ScopeEngine validates every returned DNS address. Connect to one
        # of those exact addresses; do not resolve the hostname a second time.
        return (parsed, decision.resolved_ips[0], port), ""

    def do_CONNECT(self) -> None:
        try:
            authority = urlsplit("//" + self.path)
            host = authority.hostname
            explicit_port = authority.port
            port = 443 if explicit_port is None else explicit_port

            # CONNECT uses authority-form only (host[:port]). Reject ignored
            # path/query/fragment components so validation cannot be applied
            # to a different destination than the one actually connected.
            if (
                not host
                or authority.username is not None
                or authority.password is not None
                or authority.path not in {"", "/"}
                or authority.query
                or authority.fragment
                or not 1 <= port <= 65535
            ):
                self._deny(400, "Invalid CONNECT authority")
                return

            authority_host = f"[{host}]" if ":" in host else host
            destination, reason = self._validated_destination(
                f"https://{authority_host}:{port}/"
            )
            if destination is None:
                self._deny(403, f"Destination denied: {reason}")
                return

            parsed, pinned_ip, validated_port = destination
            upstream = socket.create_connection(
                (pinned_ip, validated_port),
                timeout=self.connect_timeout,
            )
        except (OSError, ValueError) as exc:
            self._deny(502, f"CONNECT failed: {type(exc).__name__}")
            return

        # From here on the tunnel is open: never write an HTTP error into it.
        try:
            self.send_response(200, "Connection Established")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True

            # Forward bytes the client sent early that http.server already buffered.
            self.connection.setblocking(False)
            try:
                pending = self.rfile.peek(65536)
                if pending:
                    upstream.sendall(self.rfile.read(len(pending)))
            except (BlockingIOError, OSError):
                pass
            self._tunnel(self.connection, upstream)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                upstream.close()

    def _tunnel(self, client: socket.socket, upstream: socket.socket) -> None:
        # Blocking sockets: sendall() completes fully instead of raising
        # BlockingIOError when a send buffer fills (large transfers).
        client.settimeout(TUNNEL_IDLE_TIMEOUT)
        upstream.settimeout(TUNNEL_IDLE_TIMEOUT)
        sockets = (client, upstream)

        try:
            while True:
                readable, _, exceptional = select.select(
                    sockets, [], sockets, TUNNEL_IDLE_TIMEOUT
                )

                if exceptional or not readable:
                    break

                for source in readable:
                    destination = upstream if source is client else client
                    chunk = source.recv(65536)
                    if not chunk:
                        return
                    destination.sendall(chunk)
        except OSError:
            return

    def _read_body(self) -> bytes:
        transfer_encoding = self.headers.get(
            "Transfer-Encoding", ""
        ).lower()

        # Reject chunked request bodies rather than accidentally forwarding
        # an incomplete or ambiguously framed request.
        if "chunked" in transfer_encoding:
            raise ValueError("Chunked request bodies are not supported")

        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc

        if length < 0 or length > MAX_REQUEST_BODY:
            raise ValueError("Request body exceeds proxy limit")

        return self.rfile.read(length) if length else b""

    def _forward_http_request(self) -> None:
        if self.headers.get("Transfer-Encoding"):
            self._deny(400, "Transfer-Encoding is not supported by this proxy")
            return

        raw_url = self.path
        if not raw_url.startswith(("http://", "https://")):
            self._deny(400, "Proxy requires an absolute HTTP URL")
            return

        destination, reason = self._validated_destination(raw_url)
        if destination is None:
            self._deny(403, f"Destination denied: {reason}")
            return

        parsed, pinned_ip, port = destination

        try:
            body = self._read_body()
        except ValueError as exc:
            self._deny(400, str(exc))
            return

        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        headers = []
        for name, value in self.headers.items():
            lowered = name.lower()

            if lowered in {
                "proxy-authorization",
                "proxy-connection",
                "connection",
                "keep-alive",
                "transfer-encoding",
                "upgrade",
            }:
                continue

            headers.append((name, value))

        # Replace Host to avoid forwarding an ambiguous authority.
        headers = [
            (name, value)
            for name, value in headers
            if name.lower() != "host"
        ]
        headers.append(("Host", parsed.netloc))
        headers.append(("Connection", "close"))

        request_head = (
            f"{self.command} {path} HTTP/1.1\r\n"
            + "".join(f"{name}: {value}\r\n" for name, value in headers)
            + "\r\n"
        ).encode("latin-1", errors="replace")

        try:
            with socket.create_connection(
                (pinned_ip, port),
                timeout=self.connect_timeout,
            ) as upstream:
                upstream.settimeout(self.connect_timeout)
                upstream.sendall(request_head)

                if body:
                    upstream.sendall(body)

                while True:
                    chunk = upstream.recv(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)

                self.wfile.flush()

        except OSError:
            # Avoid disclosing internal network or DNS details to the client.
            self._deny(502, "Upstream connection failed")

        self.close_connection = True

    def do_GET(self) -> None:
        # Local, non-forwarding health endpoint used by native RIFTAVYR runs to
        # verify the configured proxy before enabling browser egress.
        if self.path == "/__riftavyr_health__":
            body = json.dumps({
                "ok": True,
                "service": "riftavyr-scope-aware-egress-proxy",
            }, separators=(",", ":")).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
            return
        self._forward_http_request()

    def do_HEAD(self) -> None:
        self._forward_http_request()

    def do_POST(self) -> None:
        self._forward_http_request()

    def do_PUT(self) -> None:
        self._forward_http_request()

    def do_PATCH(self) -> None:
        self._forward_http_request()

    def do_DELETE(self) -> None:
        self._forward_http_request()

    def do_OPTIONS(self) -> None:
        self._forward_http_request()


class ScopedProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class ScopedDNSHandler(BaseRequestHandler):
    scope_engine: TargetContext | DockerProxyScope
    active_scope_dir: Path | None = None

    def _effective_scope_engine(self) -> TargetContext | DockerProxyScope:
        return _merge_active_scope_domains(self.scope_engine, self.active_scope_dir)

    @staticmethod
    def _question(packet: bytes) -> tuple[str, int, int, bytes]:
        if len(packet) < 17:
            raise ValueError("short DNS packet")
        ident, flags, qdcount = struct.unpack_from("!HHH", packet, 0)
        if qdcount != 1 or flags & 0x8000:
            raise ValueError("unsupported DNS packet")
        offset = 12
        labels: list[str] = []
        while True:
            if offset >= len(packet):
                raise ValueError("truncated DNS name")
            length = packet[offset]
            offset += 1
            if length == 0:
                break
            if length & 0xC0 or length > 63 or offset + length > len(packet):
                raise ValueError("invalid DNS label")
            labels.append(packet[offset:offset + length].decode("ascii"))
            offset += length
        if offset + 4 > len(packet):
            raise ValueError("truncated DNS question")
        qtype, qclass = struct.unpack_from("!HH", packet, offset)
        return ".".join(labels).lower().rstrip("."), qtype, qclass, packet[12:offset + 4]

    @staticmethod
    def _response(packet: bytes, question: bytes, answers: list[bytes], rcode: int) -> bytes:
        ident, request_flags = struct.unpack_from("!HH", packet, 0)
        flags = (
            0x8000 | (request_flags & 0x7900) | (request_flags & 0x0100)
            | 0x0080 | rcode
        )
        header = struct.pack("!HHHHHH", ident, flags, 1, len(answers), 0, 0)
        return header + question + b"".join(answers)

    def handle(self) -> None:
        packet, sock = self.request
        try:
            scope_engine = self._effective_scope_engine()
            hostname, qtype, qclass, question = self._question(packet)
            # Keep DNS IP restrictions tied to the policy for this hostname.
            context = (scope_engine.context_for_host(hostname)
                       if isinstance(scope_engine, DockerProxyScope) else scope_engine)
            if qclass != 1 or qtype not in {1, 28}:
                response = self._response(packet, question, [], 4)
            elif not hostname or context is None or not context._is_host_allowed(hostname):
                response = self._response(packet, question, [], 5)
            else:
                family = socket.AF_INET if qtype == 1 else socket.AF_INET6
                try:
                    records = socket.getaddrinfo(hostname, 443, family=family,
                                                 type=socket.SOCK_STREAM)
                except OSError:
                    response = self._response(packet, question, [], 2)
                else:
                    answers: list[bytes] = []
                    seen: set[str] = set()
                    denied = False
                    for record in records:
                        address = ipaddress.ip_address(record[4][0])
                        permitted, _reason = context._is_ip_permitted(address)
                        if not permitted:
                            denied = True
                            break
                        normalized_ip = str(address)
                        if normalized_ip in seen:
                            continue
                        seen.add(normalized_ip)
                        packed = address.packed
                        answers.append(
                            b"\xC0\x0C" + struct.pack("!HHIH", qtype, 1, 30, len(packed)) + packed
                        )
                    response = (self._response(packet, question, [], 5) if denied
                                else self._response(packet, question, answers, 0))
        except (OSError, ValueError, UnicodeError, struct.error):
            if len(packet) < 12:
                return
            try:
                _name, _qtype, _qclass, question = self._question(packet)
                response = self._response(packet, question, [], 2)
            except (ValueError, UnicodeError, struct.error):
                response = packet[:2] + b"\x80\x02" + b"\x00\x00\x00\x00\x00\x00\x00\x00"
        sock.sendto(response, self.client_address)


class ScopedDNSServer(ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scope-aware HTTP and HTTPS CONNECT egress proxy"
    )
    target_args = parser.add_mutually_exclusive_group()
    target_args.add_argument("--target", default=None)
    target_args.add_argument("--scope", type=Path, default=None,
                             help="Approved YAML allowlist; an empty allowlist denies all destinations")
    parser.add_argument("--dns-intel-scope", type=Path, default=None,
                        help="Additional configured DNS-only scope; never widens HTTP scope")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3128)
    parser.add_argument(
        "--disable-dns",
        action="store_true",
        help="Run only the HTTP CONNECT proxy; useful for unprivileged native browser workers.",
    )
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        raise SystemExit("Invalid proxy port")

    try:
        engine = load_scope_engine(scope_path=args.scope, target=args.target)
        dns_engine = (load_dns_scope_engine(args.scope, args.dns_intel_scope, target=args.target)
                      if args.dns_intel_scope and not args.disable_dns else engine)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(f"Invalid proxy scope: {exc}")

    handler = type(
        "ConfiguredScopedProxyHandler",
        (ScopedProxyHandler,),
        {"scope_engine": engine, "active_scope_dir": None},
    )

    server = ScopedProxyServer((args.host, args.port), handler)

    dns_server = None
    if not args.disable_dns:
        dns_handler = type(
            "ConfiguredScopedDNSHandler",
            (ScopedDNSHandler,),
            {"scope_engine": dns_engine, "active_scope_dir": None},
        )
        dns_server = ScopedDNSServer(("0.0.0.0", 53), dns_handler)  # noqa: S104
        dns_thread = threading.Thread(target=dns_server.serve_forever, daemon=True)
        dns_thread.start()

    print(
        f"[READY] Scoped egress proxy listening on "
        f"{args.host}:{args.port}"
        + (" (DNS listener disabled)" if args.disable_dns else " (DNS listener enabled)")
    )

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if dns_server is not None:
            dns_server.shutdown()
            dns_server.server_close()
        server.server_close()


if __name__ == "__main__":
    main()

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from security_analyzer.core.exceptions import ScopeViolationError


@dataclass(frozen=True)
class TargetDecision:
    allowed: bool
    normalized_url: str
    reason: str
    resolved_ips: tuple[str, ...] = ()


@dataclass(frozen=True)
class TargetPolicy:
    """Canonical target policy derived from one explicit assessment target."""

    root_host: str
    include_subdomains: bool = True
    allowed_schemes: tuple[str, ...] = ("http", "https")
    allowed_ports: tuple[int, ...] = ()
    excluded_paths: tuple[str, ...] = ()
    allowed_cidrs: tuple[str, ...] = ()
    allow_private_ips: bool = False

    @property
    def allowed_domains(self) -> tuple[str, ...]:
        return (self.root_host,) if self.root_host else ()

    def fingerprint(self) -> str:
        raw = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "allowed_domains": list(self.allowed_domains),
            "source": "cli_target",
            "fingerprint": self.fingerprint(),
        }


class TargetContext:
    """Single assessment context created from the explicit CLI target."""

    def __init__(self, target: str) -> None:
        candidate = str(target or "").strip()
        if "://" not in candidate:
            candidate = f"https://{candidate}"
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme.lower() not in {"http", "https"} or not host:
            raise ValueError(f"Invalid HTTP(S) target: {target!r}")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Credentials embedded in target URLs are not permitted")
        self.target = candidate
        self.policy = TargetPolicy(root_host=host)

    @staticmethod
    def _public_ip_allowed(value: str) -> bool:
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            return False
        return bool(
            address.is_global
            and not address.is_multicast
            and not address.is_unspecified
            and not address.is_reserved
            and not address.is_link_local
        )

    def _is_ip_permitted(self, value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
        """Return whether an address is valid for this target context."""
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            return False, "Invalid IP address"

        if (
            address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or address.is_link_local
        ):
            return False, f"Non-routable address is not permitted: {address}"

        if address.is_global:
            return True, ""

        # IPv4-mapped IPv6 literals must inherit the embedded IPv4 restrictions.
        mapped = getattr(address, "ipv4_mapped", None)
        if mapped is not None and mapped.is_loopback:
            return False, f"Loopback address is not permitted: {address}"

        for raw_network in self.policy.allowed_cidrs:
            try:
                if address in ipaddress.ip_network(str(raw_network), strict=False):
                    return True, ""
            except ValueError:
                continue

        if self.policy.allow_private_ips and (address.is_private or address.is_loopback):
            return True, ""
        return False, f"Non-public address is not permitted: {address}"

    @staticmethod
    def _normalized_path(path: str) -> str:
        """Canonicalize URL paths before applying configured path exclusions."""
        decoded = str(path or "/")
        # Decode repeatedly to catch common double-encoded traversal and separators.
        for _ in range(3):
            expanded = unquote(decoded)
            if expanded == decoded:
                break
            decoded = expanded
        segments: list[str] = []
        for segment in decoded.replace("\\", "/").split("/"):
            # Matrix parameters do not change the underlying path segment.
            segment = segment.split(";", 1)[0]
            if segment in {"", "."}:
                continue
            if segment == "..":
                if segments:
                    segments.pop()
                continue
            segments.append(segment)
        return "/" + "/".join(segments)

    def _path_is_excluded(self, path: str) -> bool:
        candidate = self._normalized_path(path).casefold()
        for excluded in self.policy.excluded_paths:
            blocked = self._normalized_path(str(excluded)).casefold().rstrip("/") or "/"
            if candidate == blocked or (blocked != "/" and candidate.startswith(blocked + "/")):
                return True
            if blocked == "/" and candidate == "/":
                return True
        return False

    def _is_host_allowed(self, hostname: str) -> bool:
        host = str(hostname or "").strip().lower().rstrip(".")
        root = self.policy.root_host
        if not host or not root:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return host == root or (
                self.policy.include_subdomains and host.endswith("." + root)
            )
        return self._is_ip_permitted(address)[0] and host == root

    def evaluate_url(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        check_dns: bool = False,
    ) -> TargetDecision:
        raw = str(url or "").strip()
        if not raw:
            return TargetDecision(False, raw, "Empty URL")
        try:
            parsed = urlsplit(raw)
            port = parsed.port
        except ValueError as exc:
            return TargetDecision(False, raw, f"Malformed URL authority: {exc}")
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if scheme not in self.policy.allowed_schemes or not host:
            return TargetDecision(False, raw, "URL scheme or hostname is not permitted")
        if parsed.username is not None or parsed.password is not None:
            return TargetDecision(False, raw, "Embedded URL credentials are not permitted")
        if not self._is_host_allowed(host):
            return TargetDecision(False, raw, f"Host {host!r} is outside the assessment target")
        effective_port = port or (443 if scheme == "https" else 80)
        if not 1 <= effective_port <= 65535:
            return TargetDecision(False, raw, "Invalid destination port")
        if self.policy.allowed_ports and effective_port not in self.policy.allowed_ports:
            return TargetDecision(False, raw, f"Destination port {effective_port} is not permitted")
        if self._path_is_excluded(parsed.path or "/"):
            return TargetDecision(False, raw, "URL path is excluded by the target policy")
        if headers:
            for key, value in headers.items():
                if key.lower() != "host" or not str(value).strip():
                    continue
                try:
                    header = urlsplit("//" + str(value).strip())
                    header_host = (header.hostname or "").lower().rstrip(".")
                    header_port = header.port
                except ValueError:
                    return TargetDecision(False, raw, "Malformed Host header")
                if header_host != host or (header_port is not None and header_port != effective_port):
                    return TargetDecision(False, raw, "Host header does not match destination")
        resolved: list[str] = []
        dns_delegated = False
        if check_dns:
            try:
                records = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
            except OSError as exc:
                delegated = (
                    os.environ.get("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY") == "1"
                    and os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
                    and os.environ.get("SECURITY_ANALYZER_PROXY_TRANSPORT") == "docker"
                )
                if delegated:
                    # The trusted Compose egress proxy performs DNS resolution and
                    # validates every returned address before opening the connection.
                    dns_delegated = True
                    records = []
                else:
                    return TargetDecision(False, raw, f"DNS resolution failed: {type(exc).__name__}")
            for record in records:
                address = str(record[4][0])
                permitted, reason = self._is_ip_permitted(address)
                if not permitted:
                    return TargetDecision(False, raw, reason)
                if address not in resolved:
                    resolved.append(address)
            if not resolved and not dns_delegated:
                return TargetDecision(False, raw, "No usable DNS addresses resolved")
        netloc_host = f"[{host}]" if ":" in host else host
        netloc = netloc_host + (f":{port}" if port is not None else "")
        normalized = f"{scheme}://{netloc}{parsed.path or '/'}"
        if parsed.query:
            normalized += f"?{parsed.query}"
        return TargetDecision(True, normalized, "Assessment target accepted", tuple(resolved))

    def enforce_url(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        check_dns: bool = True,
    ) -> str:
        decision = self.evaluate_url(url, headers=headers, check_dns=check_dns)
        if not decision.allowed:
            raise ScopeViolationError(f"Assessment target validation failed: {decision.reason}")
        return decision.normalized_url

    def fingerprint(self) -> str:
        return self.policy.fingerprint()

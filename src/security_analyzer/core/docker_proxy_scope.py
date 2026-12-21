"""Docker scope-file adapter; all URL and IP decisions use TargetContext."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from security_analyzer.core.target_context import TargetContext, TargetDecision


class DockerProxyScope:
    def __init__(self, contexts: tuple[TargetContext, ...]) -> None:
        self.contexts = contexts

    def context_for_host(self, host: str) -> TargetContext | None:
        # Prefer the most specific approved hostname when scopes overlap.
        eligible = [context for context in self.contexts if context._is_host_allowed(host)]
        return max(eligible, key=lambda context: len(context.policy.root_host), default=None)

    def _is_host_allowed(self, host: str) -> bool:
        return self.context_for_host(host) is not None

    def evaluate_url(self, url: str, *, headers: dict[str, str] | None = None,
                     check_dns: bool = False) -> TargetDecision:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            return TargetDecision(False, url, "Malformed URL authority")
        context = self.context_for_host(host)
        if context is None:
            return TargetDecision(False, url, "Host is outside the configured proxy scope")
        return context.evaluate_url(url, headers=headers, check_dns=check_dns)


def load_docker_proxy_scope(path: Path) -> DockerProxyScope:
    """Parse a configured allowlist; missing or malformed files fail closed."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Proxy scope is not a YAML mapping: {path}")

    def strings(key: str, default: list[str]) -> tuple[str, ...]:
        values = data.get(key, default)
        if not isinstance(values, list) or any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError(f"Invalid {key} in proxy scope: {path}")
        return tuple(values)

    def boolean(key: str) -> bool:
        value = data.get(key, False)
        if type(value) is not bool:
            raise ValueError(f"Invalid {key} in proxy scope: {path}")
        return value

    domains = strings("allowed_domains", [])
    schemes = strings("allowed_schemes", ["https"])
    if not schemes or not set(schemes) <= {"http", "https"}:
        raise ValueError(f"Invalid schemes in proxy scope: {path}")
    ports = data.get("allowed_ports", [443])
    if (not isinstance(ports, list) or not ports
            or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)):
        raise ValueError(f"Invalid ports in proxy scope: {path}")
    excluded = strings("excluded_paths", [])
    networks = strings("allowed_cidrs", [])
    for network in networks:
        ipaddress.ip_network(network, strict=False)
    subdomains = boolean("include_subdomains")
    private = boolean("allow_private_ips")
    contexts: list[TargetContext] = []
    for raw in domains:
        host = raw.strip().lower().rstrip(".")
        if any(character.isspace() or character in "/\\@?#*" for character in host):
            raise ValueError(f"Invalid hostname in proxy scope: {path}")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in host.split(".")) or len(host) > 253:
                raise ValueError(f"Invalid host in proxy scope: {path}") from None
            authority = host
        else:
            authority = f"[{host}]" if address.version == 6 else host
        context = TargetContext(f"https://{authority}")
        if context.policy.root_host != host:
            raise ValueError(f"Invalid host in proxy scope: {path}")
        context.policy = replace(
            context.policy, include_subdomains=subdomains, allowed_schemes=schemes,
            allowed_ports=tuple(ports), excluded_paths=excluded, allowed_cidrs=networks,
            allow_private_ips=private,
        )
        contexts.append(context)
    return DockerProxyScope(tuple(contexts))

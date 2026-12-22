"""Provenance-aware, scan-scoped attack-surface graph for RIFTAVYR.

The graph is a planning artifact. It never expands scope, grants permissions,
executes requests, or promotes a hypothesis into a verified finding.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit, urlunsplit

_SECRET = re.compile(r"(?:token|secret|password|passwd|api.?key|session|cookie|auth|csrf|xsrf|jwt|otp)", re.I)

# These are investigation relationships, not proof that one weakness can exploit
# another. A chain is emitted only when compatible categories share one endpoint.
_CHAIN_RULES = (
    ("authentication_to_object_authorization",
     {"broken_authentication_enforcement", "authentication"},
     {"idor_bola", "vertical_privilege_escalation", "authorization"}),
    ("mass_assignment_to_privilege_escalation",
     {"mass_assignment", "mass_assignment_surface"},
     {"vertical_privilege_escalation", "privilege_escalation"}),
    ("authorization_to_business_workflow",
     {"idor_bola", "vertical_privilege_escalation", "authorization"},
     {"business_logic", "workflow_step_bypass", "transaction_integrity"}),
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _text(value: Any, limit: int = 512) -> str:
    if value is None:
        return ""
    return " ".join(str(value).replace("\r", " ").replace("\n", " ").split())[:limit]


def _id(kind: str, *parts: Any) -> str:
    raw = "\x1f".join([kind, *(_text(part, 2048) for part in parts)])
    return f"{kind}:{hashlib.sha256(raw.encode('utf-8')).hexdigest()}"


def _safe_url(value: Any) -> str:
    raw = _text(value, 2048)
    try:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return ""
        host = parsed.hostname.lower().rstrip(".")
        if ":" in host:
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            return ""
        netloc = host + (f":{port}" if port else "")
        # Query values and fragments are intentionally omitted from graph URLs.
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    except Exception:  # noqa: BLE001
        return ""


def _host(value: Any) -> str:
    try:
        return (urlsplit(_text(value, 2048)).hostname or "").lower().rstrip(".")
    except Exception:  # noqa: BLE001
        return ""


def _params(url: str, explicit: Any = None) -> list[str]:
    names = {key for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)
             if key and not _SECRET.search(key)}
    if isinstance(explicit, dict):
        names.update(str(k) for k in explicit if k and not _SECRET.search(str(k)))
    elif isinstance(explicit, (list, tuple, set)):
        names.update(str(k) for k in explicit if isinstance(k, str) and k and not _SECRET.search(k))
    return sorted(names)


class AttackSurfaceGraph:
    """Mutable builder with deterministic IDs and bounded provenance edges."""

    def __init__(self, scan_id: str) -> None:
        if not scan_id:
            raise ValueError("scan_id is required")
        self.scan_id = str(scan_id)
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_node(self, kind: str, key: str, *, label: str = "", **attrs: Any) -> str:
        node_id = _id(kind, key)
        safe_attrs = {k: v for k, v in attrs.items() if k not in {"token", "cookie", "password", "secret"}}
        self.nodes.setdefault(node_id, {
            "node_id": node_id, "type": kind, "key": _text(key, 2048),
            "label": _text(label or key, 256), "attributes": safe_attrs,
        })
        return node_id

    def add_edge(self, source: str, target: str, relation: str, *, provenance: str,
                 confidence: str = "observed", attributes: dict[str, Any] | None = None) -> None:
        if source not in self.nodes or target not in self.nodes:
            return
        key = (source, target, relation)
        edge = self.edges.setdefault(key, {
            "from": source, "to": target, "relation": relation,
            "provenance": [], "confidence": confidence,
        })
        if provenance and provenance not in edge["provenance"]:
            edge["provenance"].append(_text(provenance, 128))
        if attributes:
            edge.setdefault("attributes", {}).update(attributes)

    def candidate_paths(self, *, max_paths: int | None = None,
                        max_depth: int | None = None) -> list[dict[str, Any]]:
        """Return every endpoint-to-hypothesis/finding path, not exploit chains.

        Optional bounds remain only as an explicit compatibility API for callers
        that deliberately request a reduced graph view. The stage default is complete.
        """
        adjacency: dict[str, list[str]] = defaultdict(list)
        for edge in self.edges.values():
            adjacency[edge["from"]].append(edge["to"])
        targets = {node_id for node_id, node in self.nodes.items()
                    if node["type"] in {"hypothesis", "verified_finding"}}
        starts = [node_id for node_id, node in self.nodes.items()
                  if node["type"] in {"domain", "asset", "source_component", "identity", "endpoint"}]
        paths: list[dict[str, Any]] = []
        for start in starts:
            queue = deque([(start, [start])])
            while queue and (max_paths is None or len(paths) < max_paths):
                current, path = queue.popleft()
                if current in targets and len(path) > 1:
                    paths.append({
                        "path_id": _id("path", *path), "node_ids": path,
                        "status": "verified_finding_link" if self.nodes[current]["type"] == "verified_finding" else "hypothesis_only",
                        "length": len(path) - 1,
                    })
                    continue
                if max_depth is not None and len(path) - 1 >= max_depth:
                    continue
                for nxt in adjacency.get(current, []):
                    if nxt not in path:
                        queue.append((nxt, [*path, nxt]))
        return paths if max_paths is None else paths[:max_paths]

    def candidate_vulnerability_chains(self, *, max_chains: int | None = None) -> list[dict[str, Any]]:
        """Identify co-located, compatible hypothesis pairs without asserting exploitability."""
        by_endpoint: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for edge in self.edges.values():
            if edge.get("relation") not in {"has_hypothesis", "has_verified_finding"}:
                continue
            endpoint_node = self.nodes.get(edge.get("from"), {})
            finding_node = self.nodes.get(edge.get("to"), {})
            endpoint_id = str(endpoint_node.get("key") or "")
            if not endpoint_id or finding_node.get("type") not in {"hypothesis", "verified_finding"}:
                continue
            attrs = finding_node.get("attributes", {})
            default_status = "VERIFIED" if finding_node.get("type") == "verified_finding" else "UNVERIFIED"
            category = _text(attrs.get("vulnerability_class") or finding_node.get("label"), 64).lower()
            by_endpoint[endpoint_id].append({
                "node_id": finding_node.get("node_id"),
                "category": category,
                "verification_status": _text(attrs.get("verification_status") or default_status, 32),
            })

        chains: list[dict[str, Any]] = []
        for endpoint_id, hypotheses in sorted(by_endpoint.items()):
            {item["category"] for item in hypotheses}
            for rule_id, prerequisites, outcomes in _CHAIN_RULES:
                left = [item for item in hypotheses if item["category"] in prerequisites]
                right = [item for item in hypotheses if item["category"] in outcomes]
                for first in left:
                    for second in right:
                        if first["node_id"] == second["node_id"]:
                            continue
                        chains.append({
                            "chain_id": _id("chain", rule_id, endpoint_id, first["node_id"], second["node_id"]),
                            "rule": rule_id,
                            "endpoint_id": endpoint_id,
                            "steps": [
                                {"category": first["category"], "hypothesis_node": first["node_id"]},
                                {"category": second["category"], "hypothesis_node": second["node_id"]},
                            ],
                            "status": (
                                "contains_verified_step"
                                if first["verification_status"] == "VERIFIED" or second["verification_status"] == "VERIFIED"
                                else "hypothesis_only"
                            ),
                            "verification_status": "PARTIAL" if (
                                first["verification_status"] == "VERIFIED" or second["verification_status"] == "VERIFIED"
                            ) else "UNVERIFIED",
                            "step_verification": [
                                first["verification_status"], second["verification_status"]
                            ],
                            "same_endpoint_correlation": True,
                            "exploitability_established": False,
                            "execution_enabled": False,
                            "requires_independent_verification": True,
                        })
                        if max_chains is not None and len(chains) >= max_chains:
                            return chains
        return chains

    def to_dict(self) -> dict[str, Any]:
        nodes = list(self.nodes.values())
        edges = list(self.edges.values())
        paths = self.candidate_paths()
        chains = self.candidate_vulnerability_chains()
        return {
            "schema_version": "1.0", "scan_id": self.scan_id,
            "generated_at": _now(), "status": "planning_graph_only",
            "nodes": nodes, "edges": edges,
            "candidate_paths": paths,
            "candidate_vulnerability_chains": chains,
            "summary": {
                "node_count": len(nodes), "edge_count": len(edges),
                "node_types": {kind: sum(n["type"] == kind for n in nodes)
                               for kind in sorted({n["type"] for n in nodes})},
                "candidate_path_count": len(paths),
                "candidate_vulnerability_chain_count": len(chains),
                "verified_finding_nodes": sum(n["type"] == "verified_finding" for n in nodes),
                "hypothesis_nodes": sum(n["type"] == "hypothesis" for n in nodes),
            },
        }


def build_attack_surface_graph(*, scan_id: str, assets: Iterable[dict[str, Any]] = (),
                               endpoints: Iterable[dict[str, Any]] = (),
                               artifacts: dict[str, Any] | None = None,
                               coverage: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build from already validated pipeline artifacts and canonical inventory.

    Endpoints and assets are filtered to in-scope records. Artifact references are
    accepted only when their host is already present in the canonical inventory.
    """
    graph = AttackSurfaceGraph(scan_id)
    artifacts = artifacts or {}
    coverage = coverage or {}
    asset_rows = [a for a in assets if isinstance(a, dict) and a.get("in_scope") is not False]
    endpoint_rows = [e for e in endpoints if isinstance(e, dict)
                     and str(e.get("scope_status") or "in_scope") == "in_scope"
                     and not e.get("excluded", False)]
    allowed_hosts = {_text(a.get("hostname"), 253).lower().rstrip(".") for a in asset_rows if a.get("hostname")}
    allowed_hosts.update(_text(e.get("hostname") or _host(e.get("canonical_url") or e.get("url")), 253).lower().rstrip(".")
                         for e in endpoint_rows)
    allowed_hosts.discard("")

    asset_nodes: dict[str, str] = {}
    for asset in asset_rows:
        host = _text(asset.get("hostname"), 253).lower().rstrip(".")
        if not host:
            continue
        aid = graph.add_node("asset", host, label=host, root_domain=_text(asset.get("root_domain"), 253),
                             sources=list(asset.get("sources") or []))
        asset_nodes[host] = aid
        root_domain = _text(asset.get("root_domain") or host, 253).lower().rstrip(".")
        domain_id = graph.add_node("domain", root_domain, label=root_domain)
        graph.add_edge(domain_id, aid, "contains_asset", provenance="unified_endpoint_inventory")
        for tech in (asset.get("technologies") or []):
            tech_name = _text(tech, 128)
            if tech_name:
                tid = graph.add_node("technology", tech_name.lower(), label=tech_name)
                graph.add_edge(aid, tid, "uses_technology", provenance="unified_endpoint_inventory")

    endpoint_nodes: dict[str, str] = {}
    for endpoint in endpoint_rows:
        endpoint_id = _text(endpoint.get("endpoint_id"), 128)
        url = _safe_url(endpoint.get("canonical_url") or endpoint.get("url"))
        host = _host(url)
        if not endpoint_id or not url or host not in allowed_hosts:
            continue
        method = _text(endpoint.get("method") or "GET", 16).upper()
        path = urlsplit(url).path or "/"
        eid = graph.add_node("endpoint", endpoint_id, label=f"{method} {host}{path}",
                             url=url, method=method, hostname=host,
                             authenticated=bool(endpoint.get("authenticated")),
                             reachable=endpoint.get("reachable"),
                             discovery_sources=list(endpoint.get("discovery_sources") or []))
        endpoint_nodes[endpoint_id] = eid
        asset_id = asset_nodes.get(host)
        if asset_id:
            graph.add_edge(asset_id, eid, "exposes_endpoint", provenance="unified_endpoint_inventory")
        for param in _params(url, endpoint.get("sample_query_params") or endpoint.get("parameter_names")):
            pid = graph.add_node("parameter", f"{endpoint_id}:{param}", label=param,
                                 endpoint_id=endpoint_id, parameter_name=param)
            graph.add_edge(eid, pid, "accepts_parameter", provenance="unified_endpoint_inventory")
        for identity in endpoint.get("auth_contexts") or []:
            identity_name = _text(identity, 64)
            if identity_name:
                iid = graph.add_node("identity", identity_name, label=identity_name)
                graph.add_edge(iid, eid, "observed_access_to", provenance="endpoint_auth_context")

    endpoint_lookup = {}
    endpoint_url_lookup = {}
    endpoint_path_lookup = {}
    for endpoint_id, node_id in endpoint_nodes.items():
        attrs = graph.nodes[node_id]["attributes"]
        safe = str(attrs.get("url") or "")
        host = str(attrs.get("hostname") or "")
        method = str(attrs.get("method") or "GET")
        path = urlsplit(safe).path or "/"
        endpoint_lookup[(host, method, safe)] = (endpoint_id, node_id)
        endpoint_url_lookup.setdefault((host, safe), []).append((endpoint_id, node_id))
        endpoint_path_lookup.setdefault((host, method, path), []).append((endpoint_id, node_id))

    # API catalog operations and GraphQL endpoints; only canonical in-scope hosts survive.
    api = artifacts.get("analysis/api_catalog.json", {})
    if isinstance(api, dict):
        for op in (api.get("operations") or []):
            if not isinstance(op, dict):
                continue
            raw_url = op.get("url") or op.get("canonical_url")
            if not raw_url and op.get("path"):
                servers = op.get("servers") or []
                base = (servers[0].get("url") if servers and isinstance(servers[0], dict) else "")
                raw_url = str(base).rstrip("/") + "/" + str(op.get("path")).lstrip("/")
            safe = _safe_url(raw_url)
            host = _host(safe)
            if not safe or host not in allowed_hosts:
                continue
            method = _text(op.get("method") or "GET", 16).upper()
            api_id = graph.add_node("api_operation", f"{method}:{safe}", label=f"{method} {host}{urlsplit(safe).path}",
                                    source=_text(op.get("source") or "api_catalog", 64), operation_id=_text(op.get("operation_id"), 128))
            matches = endpoint_path_lookup.get((host, method, urlsplit(safe).path or "/"), [])
            if matches:
                graph.add_edge(matches[0][1], api_id, "described_by_api_contract", provenance="analysis/api_catalog.json")
            explicit_params = list(op.get("query_params") or []) + list(op.get("path_params") or []) + list(op.get("body_fields") or [])
            for param in _params(safe, explicit_params):
                pid = graph.add_node("parameter", f"api:{api_id}:{param}", label=param, parameter_name=param)
                graph.add_edge(api_id, pid, "declares_parameter", provenance="analysis/api_catalog.json")

    # Browser routes/network exchanges are observations, not independent scope grants.
    browser = artifacts.get("browser/crawl_routes.json", {})
    if isinstance(browser, dict):
        for row in (browser.get("endpoints") or []):
            if not isinstance(row, dict):
                continue
            url = _safe_url(row.get("canonical_url") or row.get("url"))
            host = _host(url)
            if not url or host not in allowed_hosts:
                continue
            method = _text(row.get("method") or "GET", 16).upper()
            match = endpoint_lookup.get((host, method, url))
            if match:
                graph.nodes[match[1]]["attributes"].setdefault("observed_by", []).append("browser/crawl_routes.json")
        for exchange in (browser.get("network_exchanges") or []):
            if not isinstance(exchange, dict):
                continue
            url = _safe_url(exchange.get("sanitized_url") or exchange.get("url"))
            if _host(url) not in allowed_hosts or not url:
                continue
            method = _text(exchange.get("method") or "GET", 16).upper()
            exchange_id = graph.add_node("browser_exchange", _text(exchange.get("exchange_id") or _id("exchange", method, url), 128),
                                         label=f"{method} {urlsplit(url).path}", status_code=exchange.get("status_code"))
            match = endpoint_lookup.get((_host(url), method, url))
            if match:
                graph.add_edge(exchange_id, match[1], "observed_endpoint", provenance="browser/crawl_routes.json")

    # White-box source findings and source/runtime correlations remain candidate links.
    source_payload = artifacts.get("analysis/source_intake.json", {})
    source_nodes: dict[str, str] = {}
    if isinstance(source_payload, dict):
        for finding in (source_payload.get("findings") or []):
            if not isinstance(finding, dict):
                continue
            fingerprint = _text(finding.get("fingerprint") or finding.get("finding_id"), 128)
            source_path = _text(finding.get("path") or finding.get("file_path"), 512)
            if not fingerprint or not source_path:
                continue
            sid = graph.add_node("source_component", fingerprint,
                                 label=source_path, rule_id=_text(finding.get("rule_id") or finding.get("rule"), 128),
                                 severity=_text(finding.get("severity"), 32),
                                 evidence_policy="candidate_only")
            source_nodes[fingerprint] = sid
    runtime = artifacts.get("analysis/source_runtime_correlation.json") or artifacts.get("analysis/source_runtime_correlations.json", {})
    if isinstance(runtime, dict):
        for correlation in (runtime.get("correlations") or []):
            if not isinstance(correlation, dict):
                continue
            route = _safe_url(correlation.get("route") or correlation.get("endpoint"))
            host = _host(route)
            if not route or host not in allowed_hosts:
                continue
            source_fp = _text(correlation.get("source_fingerprint"), 128)
            source_node = source_nodes.get(source_fp)
            route_path = urlsplit(route).path or "/"
            endpoint_node = next((node_id for endpoint_id, node_id in endpoint_nodes.items()
                                  if graph.nodes[node_id]["attributes"].get("hostname") == host
                                  and urlsplit(str(graph.nodes[node_id]["attributes"].get("url") or "")).path == route_path), None)
            if source_node and endpoint_node:
                graph.add_edge(source_node, endpoint_node, "source_runtime_candidate_link",
                               provenance="analysis/source_runtime_correlation.json",
                               confidence="candidate_requires_independent_verification")

    # DNS and redirect observations are linked only to inventory hosts.
    dns = artifacts.get("analysis/dns_infrastructure.json", {})
    if isinstance(dns, dict):
        for row in (dns.get("records") or dns.get("assets") or []):
            if not isinstance(row, dict):
                continue
            host = _text(row.get("hostname") or row.get("domain") or row.get("name"), 253).lower().rstrip(".")
            if host in allowed_hosts:
                aid = asset_nodes.get(host)
                if aid:
                    dns_id = graph.add_node("dns_observation", f"{host}:{_text(row.get('type'),16)}", label=host,
                                            record_type=_text(row.get("type"), 16))
                    graph.add_edge(aid, dns_id, "has_dns_observation", provenance="analysis/dns_infrastructure.json")

    redirects = artifacts.get("discovery/redirects.json", {})
    if isinstance(redirects, dict):
        for row in (redirects.get("redirects") or redirects.get("chains") or []):
            if not isinstance(row, dict):
                continue
            source_url = _safe_url(row.get("source") or row.get("url"))
            target_url = _safe_url(row.get("target") or row.get("location"))
            if not source_url or _host(source_url) not in allowed_hosts:
                continue
            source_matches = endpoint_url_lookup.get((_host(source_url), source_url), [])
            target_matches = endpoint_url_lookup.get((_host(target_url), target_url), []) if target_url else []
            source_match = source_matches[0] if source_matches else None
            target_match = target_matches[0] if target_matches else None
            if source_match and target_match and _host(target_url) in allowed_hosts:
                graph.add_edge(source_match[1], target_match[1], "redirects_to", provenance="discovery/redirects.json")

    # Step 5 traffic correlation is hydrated from persisted browser/native/Burp metadata.
    # Correlation nodes are observations only and cannot add hosts to the allowed set.
    traffic = artifacts.get("analysis/proxy_traffic_correlation.json", {})
    if isinstance(traffic, dict):
        traffic_node_map = {}
        for row in (traffic.get("nodes") or []):
            if not isinstance(row, dict):
                continue
            host = _text(row.get("host"), 253).lower().rstrip(".")
            if host not in allowed_hosts:
                continue
            method = _text(row.get("method") or "GET", 16).upper()
            path = _text(row.get("path") or "/", 1024)
            key = _text(row.get("node_id") or _id("traffic", host, method, path), 128)
            tid = graph.add_node("traffic_observation", key, label=f"{method} {host}{path}",
                                 source=_text(row.get("source"), 32), parameter_names=list(row.get("parameter_names") or []))
            traffic_node_map[key] = tid
            matches = endpoint_path_lookup.get((host, method, path), [])
            if matches:
                graph.add_edge(tid, matches[0][1], "correlates_with_endpoint", provenance="analysis/proxy_traffic_correlation.json")
        for edge in (traffic.get("edges") or []):
            if not isinstance(edge, dict):
                continue
            left = traffic_node_map.get(str(edge.get("from") or ""))
            right = traffic_node_map.get(str(edge.get("to") or ""))
            if left and right:
                graph.add_edge(left, right, "cross_source_correlation", provenance="analysis/proxy_traffic_correlation.json",
                               confidence="correlation_hypothesis")

    # Coverage registry is authoritative for test/verification state; agent memory is not.
    for hypothesis in (coverage.get("hypotheses") or []):
        if not isinstance(hypothesis, dict):
            continue
        endpoint_id = _text(hypothesis.get("endpoint_id"), 128)
        endpoint_node = endpoint_nodes.get(endpoint_id)
        category = _text(hypothesis.get("vulnerability_class"), 64)
        if not endpoint_node or not category:
            continue
        hid = graph.add_node("hypothesis", _text(hypothesis.get("hypothesis_id"), 128),
                             label=category, vulnerability_class=category,
                             verification_status=_text(hypothesis.get("verification_status") or "UNVERIFIED", 32),
                             priority=_text(hypothesis.get("priority") or "normal", 16))
        graph.add_edge(endpoint_node, hid, "has_hypothesis", provenance="coverage/endpoint_coverage.json",
                       confidence="hypothesis")
    identity_rows = coverage.get("identity_coverage", {})
    if isinstance(identity_rows, dict):
        for identity_id, identity in identity_rows.items():
            identity = identity if isinstance(identity, dict) else {}
            iid = graph.add_node("identity", _text(identity_id, 64), label=_text(identity_id, 64),
                                 role=_text(identity.get("role"), 64),
                                 authenticated=identity.get("authenticated"),
                                 session_valid=identity.get("session_valid"))
            for test in (coverage.get("tests") or []):
                if not isinstance(test, dict) or str(test.get("identity_id")) != str(identity_id):
                    continue
                endpoint_node = endpoint_nodes.get(_text(test.get("endpoint_id"), 128))
                if endpoint_node:
                    graph.add_edge(iid, endpoint_node, "tested_as_identity",
                                   provenance="coverage/endpoint_coverage.json",
                                   confidence="execution_observation",
                                   attributes={"vulnerability_class": _text(test.get("vulnerability_class"), 64),
                                               "status": _text(test.get("status"), 32)})

    for test in (coverage.get("tests") or []):
        if not isinstance(test, dict) or test.get("verification_status") != "VERIFIED" or not test.get("finding_id"):
            continue
        endpoint_node = endpoint_nodes.get(_text(test.get("endpoint_id"), 128))
        if not endpoint_node:
            continue
        category = _text(test.get("vulnerability_class"), 64)
        fid = graph.add_node("verified_finding", _text(test.get("finding_id"), 128),
                             label=category, endpoint_id=_text(test.get("endpoint_id"), 128),
                             vulnerability_class=category,
                             verification_status="VERIFIED")
        graph.add_edge(endpoint_node, fid, "has_verified_finding", provenance="stage19_verification",
                       confidence="verified")

    return graph.to_dict()

"""Additive quality analysis for registered pipeline stages in one module.

Each ``build_*_quality`` function reads the artifact payload a stage has already built and returns a
``quality`` block: coverage ratios, risk signals, a transparent 0-100 score and an A-E grade.
Nothing here touches the network or changes a stage status, verdict, metric or summary.

Use ``attach_quality(payload, builder)``: it never raises; on any problem the payload gets
``{"available": False}`` instead of breaking the stage.

Stage identifiers and execution order come from ``stage_registry.STAGE_DEFINITIONS``.
"""
from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import UTC, datetime
from typing import Any, Callable
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

QUALITY_VERSION = 1

_INTEREST_TOKENS = (
    "admin", "dev", "staging", "stage", "test", "qa", "uat", "internal", "intranet", "vpn",
    "jenkins", "gitlab", "git", "grafana", "kibana", "jira", "sso", "auth", "login", "api",
    "beta", "old", "backup", "db", "mysql", "sql", "ftp", "portal", "debug", "console",
)
_RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL", 2375: "Docker API",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
_VERSIONED = re.compile(r"[A-Za-z][\w.\-]*/\d+(?:\.\d+)+")


def _ratio(part: int, whole: int, empty: float = 1.0) -> float:
    return round(part / whole, 3) if whole else empty


def _grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "E"


def _finish(block: dict[str, Any], score: float, basis: str) -> dict[str, Any]:
    score_i = max(0, min(100, int(round(score))))
    block.update({"available": True, "version": QUALITY_VERSION, "score": score_i,
                  "grade": _grade(score_i), "score_basis": basis,
                  "generated_at": datetime.now(UTC).isoformat()})
    return block


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [x for x in _as_list(value) if isinstance(x, dict)]


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _count(value: Any) -> int:
    if isinstance(value, (list, dict, tuple, set)):
        return len(value)
    return _int(value)


def _num(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _status_class(code: Any) -> str | None:
    try:
        return f"{int(code) // 100}xx"
    except (TypeError, ValueError):
        return None


def _sev(findings: list[dict[str, Any]]) -> dict[str, int]:
    return dict(Counter(str(f.get("severity") or "unknown").upper() for f in findings))


def _top(findings: list[dict[str, Any]], key: str, n: int = 8) -> list[dict[str, Any]]:
    return [{key: k, "count": c} for k, c in Counter(str(f.get(key)) for f in findings).most_common(n)]


# --------------------------------------------------------------------------- #
# stage: domain_enumeration
# --------------------------------------------------------------------------- #
def build_domain_quality(payload: dict[str, Any]) -> dict[str, Any]:
    hosts = [h for h in _as_list(payload.get("hosts")) if isinstance(h, dict)]
    tools = _as_dict(payload.get("enumeration_tools"))
    names = [str(h.get("hostname", "")).lower() for h in hosts if h.get("hostname")]
    roots = Counter(str(h.get("root_domain", "")) for h in hosts)
    multi = [h for h in hosts if len(_as_list(h.get("sources"))) >= 2]
    resolved = [h for h in hosts if _as_list(h.get("ip_addresses"))]
    ip_hosts: dict[str, set[str]] = {}
    for h in hosts:
        for ip in _as_list(h.get("ip_addresses")):
            ip_hosts.setdefault(str(ip), set()).add(str(h.get("hostname", "")))
    clusters = sorted(((ip, len(v)) for ip, v in ip_hosts.items() if len(v) >= 5), key=lambda r: -r[1])[:5]
    interesting = []
    for name in names:
        labels = set(re.split(r"[.\-_]", name.split(".", 1)[0]))
        hit = sorted(t for t in _INTEREST_TOKENS if t in labels)
        if hit:
            interesting.append({"hostname": name, "tokens": hit})
    # Optional enrichment (currently Amass) is reported independently and must
    # not dilute the required baseline tool-success ratio.
    attempted = [
        n for n, s in tools.items()
        if int(_as_dict(s).get("attempts", 0)) > 0
        and _as_dict(s).get("required", True) is not False
    ]
    working = [n for n in attempted if int(_as_dict(tools[n]).get("successful_runs", 0)) > 0]
    optional_attempted = [
        n for n, s in tools.items()
        if int(_as_dict(s).get("attempts", 0)) > 0
        and _as_dict(s).get("required", True) is False
    ]
    optional_failed = [
        n for n in optional_attempted
        if int(_as_dict(tools[n]).get("failed_runs", 0)) > 0
    ]
    tool_ratio = _ratio(len(working), len(attempted))
    resolved_ratio = _ratio(len(resolved), len(hosts), empty=0.0)
    corroborated = _ratio(len(multi), len(hosts), empty=0.0) if len(attempted) > 1 else 1.0
    block: dict[str, Any] = {
        "host_count": len(hosts),
        "root_domain_count": len(roots),
        "hosts_per_root_domain": dict(sorted(roots.items())),
        "tool_success_ratio": tool_ratio,
        "required_tools_attempted": len(attempted),
        "required_tools_succeeded": len(working),
        "optional_tools_attempted": optional_attempted,
        "optional_tools_failed": optional_failed,
        "resolved_ratio": resolved_ratio,
        "corroborated_hosts": len(multi),
        "single_source_hosts": len(hosts) - len(multi),
        "shared_ip_clusters": [{"ip": ip, "hosts": n} for ip, n in clusters],
        "possible_wildcard_dns": bool(len(hosts) >= 10 and clusters and clusters[0][1] / len(hosts) >= 0.8),
        "idn_hostnames": [n for n in names if "xn--" in n][:25],
        "high_interest_hosts": interesting[:50],
        "high_interest_count": len(interesting),
    }
    return _finish(block, 40 * tool_ratio + 30 * resolved_ratio + 30 * corroborated,
                   "40% tool success + 30% resolved hosts + 30% multi-source corroboration")


# --------------------------------------------------------------------------- #
# stage: dns_intelligence_validation
# --------------------------------------------------------------------------- #
def build_dns_quality(payload: dict[str, Any]) -> dict[str, Any]:
    records = [r for r in _as_list(payload.get("records")) if isinstance(r, dict)]
    total = len(records)
    resolved = [r for r in records if _as_list(r.get("resolved_ips"))]
    failed = [r for r in records if r.get("resolution_error")]
    cname = [r for r in records if _as_list(r.get("cname_records"))]
    dangling = [r.get("hostname") for r in cname if not _as_list(r.get("resolved_ips"))]
    takeover = [r.get("hostname") for r in records if r.get("takeover_provider")]
    txt_checked = [r for r in records if r.get("dns_txt_checked")]
    whois_checked = [r for r in records if r.get("whois_checked")]
    gaps: dict[str, dict[str, bool]] = {}
    for r in txt_checked:
        root = str(r.get("root_domain") or r.get("hostname"))
        gaps.setdefault(root, {"spf": bool(r.get("has_spf")), "dmarc": bool(r.get("has_dmarc"))})
    email_gaps = sorted(d for d, v in gaps.items() if not (v["spf"] and v["dmarc"]))
    dnssec = {}
    nameservers: dict[str, list[str]] = {}
    for r in whois_checked:
        w = _as_dict(r.get("whois"))
        root = str(r.get("root_domain") or r.get("hostname"))
        dnssec[root] = str(w.get("dnssec", "")).lower()
        if w.get("name_servers"):
            nameservers[root] = _as_list(w["name_servers"])
    signed = sorted(d for d, v in dnssec.items() if v.startswith("signed"))
    resolve_ratio = _ratio(len(resolved), total, empty=0.0)
    txt_ratio = _ratio(len(txt_checked), total, empty=0.0)
    whois_ratio = _ratio(len(whois_checked), total, empty=0.0)
    block: dict[str, Any] = {
        "hosts_checked": total,
        "resolved_ratio": resolve_ratio,
        "resolution_failures": len(failed),
        "cname_hosts": len(cname),
        "dangling_cname_hosts": dangling[:50],
        "takeover_candidate_hosts": takeover[:50],
        "txt_checked_ratio": txt_ratio,
        "whois_checked_ratio": whois_ratio,
        "domains_with_email_auth_gaps": email_gaps,
        "dnssec_signed_domains": signed,
        "dnssec_unsigned_domains": sorted(set(dnssec) - set(signed)),
        "single_nameserver_domains": sorted(d for d, ns in nameservers.items() if len(ns) < 2),
        "dnsrecon_status": _as_dict(payload.get("dnsrecon")).get("status", "NOT_RUN"),
    }
    penalty = min(30, 10 * len(dangling) + 10 * len(takeover))
    score = 40 * resolve_ratio + 25 * txt_ratio + 20 * whois_ratio + (15 if block["dnsrecon_status"] == "SUCCESS" else 0)
    return _finish(block, score - penalty,
                   "40% resolution + 25% TXT coverage + 20% WHOIS coverage + 15% DNSRecon, minus risk penalty")


# --------------------------------------------------------------------------- #
# stage: network_service_mapping
# --------------------------------------------------------------------------- #
def build_network_quality(payload: dict[str, Any]) -> dict[str, Any]:
    services = [s for s in _as_list(payload.get("services")) if isinstance(s, dict)]
    outcomes = [o for o in _as_list(payload.get("scanner_outcomes")) if isinstance(o, dict)]
    ports: Counter[int] = Counter()
    host_ports: dict[str, set[int]] = {}
    host_sources: dict[str, set[str]] = {}
    for s in services:
        try:
            port = int(s.get("port"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        host = str(s.get("hostname") or s.get("address") or "")
        ports[port] += 1
        host_ports.setdefault(host, set()).add(port)
        host_sources.setdefault(host, set()).update(str(x) for x in _as_list(s.get("sources")))
    risky = sorted({(h, p, _RISKY_PORTS[p]) for h, ps in host_ports.items() for p in ps if p in _RISKY_PORTS})
    unknown = [s for s in services if not s.get("service")]
    status = Counter(str(o.get("status", "UNKNOWN")) for o in outcomes)
    ran = sum(v for k, v in status.items() if k != "SKIPPED")
    ok = status.get("SUCCESS", 0)
    corroborated = [h for h, src in host_sources.items() if len(src) >= 2]
    scanner_ratio = _ratio(ok, ran, empty=0.0) if outcomes else 0.0
    attempted_ratio = _ratio(int(payload.get("scanner_targets_attempted", 0) or 0),
                             int(payload.get("scanner_targets_total", 0) or 0), empty=0.0)
    named_ratio = _ratio(len(services) - len(unknown), len(services), empty=0.0)
    block: dict[str, Any] = {
        "service_count": len(services),
        "host_count": len(host_ports),
        "top_ports": [{"port": p, "count": n} for p, n in ports.most_common(10)],
        "risky_exposures": [{"host": h, "port": p, "service": n} for h, p, n in risky][:50],
        "risky_exposure_count": len(risky),
        "unidentified_service_count": len(unknown),
        "named_service_ratio": named_ratio,
        "scanner_outcome_counts": dict(status),
        "scanner_success_ratio": scanner_ratio,
        "target_attempt_ratio": attempted_ratio,
        "hosts_confirmed_by_multiple_sources": len(corroborated),
        "direct_scanners_enabled": bool(payload.get("direct_network_scanners_enabled")),
    }
    score = 40 * scanner_ratio + 30 * attempted_ratio + 30 * named_ratio
    return _finish(block, score, "40% scanner success + 30% targets attempted + 30% services identified")


# --------------------------------------------------------------------------- #
# stage: http_probing
# --------------------------------------------------------------------------- #
def build_http_quality(payload: dict[str, Any]) -> dict[str, Any]:
    probes = [p for p in _as_list(payload.get("probes")) if isinstance(p, dict)]
    reachable = [p for p in probes if p.get("reachable")]
    classes = Counter(f"{int(p['status_code']) // 100}xx" for p in reachable
                      if isinstance(p.get("status_code"), int))
    errors = Counter(str(p.get("error")) for p in probes if not p.get("reachable") and p.get("error"))
    tech = Counter(str(t) for p in reachable for t in _as_list(p.get("technologies")))
    versioned = sorted({str(p.get("server")) for p in reachable if _VERSIONED.search(str(p.get("server") or ""))})
    slow = [p.get("url") for p in reachable if isinstance(p.get("elapsed_ms"), (int, float)) and p["elapsed_ms"] > 3000]
    no_title = [p for p in reachable if "html" in str(p.get("content_type", "")).lower() and not p.get("title")]
    redirects = [p for p in reachable if p.get("redirect_location")]
    reach_ratio = _ratio(len(reachable), len(probes), empty=0.0)
    tech_ratio = _ratio(sum(1 for p in reachable if _as_list(p.get("technologies"))), len(reachable), empty=0.0)
    ok_ratio = _ratio(classes.get("2xx", 0) + classes.get("3xx", 0), len(reachable), empty=0.0)
    block: dict[str, Any] = {
        "probe_count": len(probes),
        "reachable_ratio": reach_ratio,
        "status_class_counts": dict(sorted(classes.items())),
        "error_counts": dict(errors),
        "technology_coverage_ratio": tech_ratio,
        "top_technologies": [{"name": n, "hosts": c} for n, c in tech.most_common(15)],
        "server_version_disclosures": versioned[:25],
        "redirecting_probe_count": len(redirects),
        "html_without_title_count": len(no_title),
        "slow_probe_urls": [u for u in slow if u][:25],
        "convergence_state": _as_dict(payload.get("convergence")).get("state", "unknown"),
    }
    return _finish(block, 50 * reach_ratio + 30 * tech_ratio + 20 * ok_ratio,
                   "50% reachable + 30% technology identified + 20% healthy status codes")


_OK_STATES = {"SUCCESS", "OK", "COMPLETED", "COMPLETE"}
_SENSITIVE_TOKENS = (
    ".git", ".svn", ".env", ".ds_store", "backup", ".bak", ".old", "dump", ".sql", "phpinfo",
    "phpmyadmin", "server-status", "actuator", "swagger", "openapi", "console", "debug",
    "wp-admin", "wp-config", "id_rsa", "config", "admin", "secret", "credentials", ".htpasswd",
)


# --------------------------------------------------------------------------- #
# stage: source_intake_analysis
# --------------------------------------------------------------------------- #
def build_source_quality(payload: dict[str, Any]) -> dict[str, Any]:
    scanners = [s for s in _as_list(payload.get("scanners")) if isinstance(s, dict)]
    findings = [f for f in _as_list(payload.get("findings")) if isinstance(f, dict)]
    routes = _as_list(payload.get("routes"))
    ran_ok = [s for s in scanners if str(s.get("status", "")).upper() in _OK_STATES and not s.get("error_code")]
    by_scanner = Counter(str(f.get("scanner") or "unknown") for f in findings)
    by_severity = Counter(str(f.get("severity") or "unknown").lower() for f in findings)
    by_category = Counter(str(f.get("category") or "unknown") for f in findings)
    by_file = Counter(str(f.get("path")) for f in findings if f.get("path"))
    agentic = _as_dict(payload.get("agentic"))
    agentic_status = str(agentic.get("status", "disabled")).lower()
    scanner_ratio = _ratio(len(ran_ok), len(scanners), empty=0.0)
    block: dict[str, Any] = {
        "scanner_count": len(scanners),
        "scanner_success_ratio": scanner_ratio,
        "scanners_with_errors": sorted(str(s.get("scanner")) for s in scanners if s.get("error_code")),
        "finding_count": len(findings),
        "findings_by_scanner": dict(by_scanner),
        "findings_by_severity": dict(by_severity),
        "top_categories": [{"category": c, "count": n} for c, n in by_category.most_common(10)],
        "hotspot_files": [{"path": p, "findings": n} for p, n in by_file.most_common(10)],
        "route_count": len(routes),
        "agentic_status": agentic_status,
        "evidence_policy": payload.get("evidence_policy", ""),
    }
    agentic_part = 1.0 if agentic_status in {"success", "disabled"} else 0.5 if agentic_status == "partial" else 0.0
    return _finish(block, 50 * scanner_ratio + 25 * (1 if routes else 0) + 25 * agentic_part,
                   "50% scanner success + 25% routes extracted + 25% agentic analysis healthy or disabled")


# --------------------------------------------------------------------------- #
# stage: auth_session_lifecycle
# --------------------------------------------------------------------------- #
def build_auth_quality(payload: dict[str, Any]) -> dict[str, Any]:
    records = [r for r in _as_list(payload.get("records")) if isinstance(r, dict)]
    methods: Counter[str] = Counter()
    configured = 0
    valid = 0
    cookie_issues: Counter[str] = Counter()
    logout_tested = 0
    logout_not_invalidated: list[str] = []
    revoked: list[str] = []
    for r in records:
        ident = _as_dict(r.get("identity"))
        method = str(ident.get("auth_method", "unknown")).lower()
        name = str(ident.get("identity_id") or ident.get("name") or ident.get("label") or method)
        methods[method] += 1
        if method != "anonymous":
            configured += 1
            if str(_as_dict(r.get("validation")).get("state", "")).lower() in {"valid", "active", "authenticated", "ok"}:
                valid += 1
        for issue in _as_list(r.get("cookie_security_issues")):
            label = issue.get("issue") or issue.get("type") or issue.get("code") if isinstance(issue, dict) else issue
            cookie_issues[str(label)] += 1
        logout = _as_dict(r.get("logout_invalidation"))
        if logout.get("tested"):
            logout_tested += 1
            if logout.get("server_invalidated_session") is False:
                logout_not_invalidated.append(name)
        if str(ident.get("status", "")).lower().startswith("revoked"):
            revoked.append(name)
    authed = _count(payload.get("authenticated_identities"))
    auth_ratio = _ratio(authed, configured, empty=0.0) if configured else None
    block: dict[str, Any] = {
        "total_identities": _count(payload.get("total_identities")) or len(records),
        "configured_identities": configured,
        "authenticated_identities": authed,
        "authenticated_ratio": auth_ratio,
        "anonymous_only": configured == 0,
        "auth_methods": dict(methods),
        "valid_session_ratio": _ratio(valid, configured, empty=0.0) if configured else None,
        "cookie_issue_counts": dict(cookie_issues),
        "logout_tests_run": logout_tested,
        "logout_did_not_invalidate_session": logout_not_invalidated,
        "revoked_identities": revoked,
        "ready_for_multi_identity_testing": authed >= 2,
    }
    if configured == 0:
        score, basis = 50.0, "anonymous-only baseline: no authenticated identity was configured"
    else:
        score = (40 * (auth_ratio or 0.0) + 30 * _ratio(valid, configured, empty=0.0)
                 + 30 * (min(authed, 2) / 2))
        score -= min(20, 10 * len(logout_not_invalidated))
        basis = "40% authenticated + 30% valid sessions + 30% identity diversity (2+ identities), minus logout risk"
    return _finish(block, score, basis)


# --------------------------------------------------------------------------- #
# stage: browser_capture
# --------------------------------------------------------------------------- #
def build_browser_quality(payload: dict[str, Any]) -> dict[str, Any]:
    pages = _as_list(payload.get("visited_pages"))
    nav_errors = _as_list(payload.get("navigation_errors"))
    exchanges = [e for e in _as_list(payload.get("network_exchanges")) if isinstance(e, dict)]
    endpoints = [e for e in _as_list(payload.get("endpoints")) if isinstance(e, dict)]
    methods = Counter(str(e.get("method", "GET")).upper() for e in exchanges)
    classes = Counter(c for c in (_status_class(e.get("status_code")) for e in exchanges) if c)
    resources = Counter(str(e.get("resource_type") or "other") for e in exchanges)
    api_candidates = sum(1 for e in exchanges if e.get("is_api_candidate"))
    own_hosts = {str(e.get("hostname", "")).lower() for e in endpoints if e.get("hostname")}
    contacted: Counter[str] = Counter()
    for e in exchanges:
        try:
            host = (urlsplit(str(e.get("url", ""))).hostname or "").lower()
        except ValueError:
            host = ""
        if host:
            contacted[host] += 1
    third_party = [h for h in contacted if own_hosts and h not in own_hosts]
    mutating = [e for e in endpoints if str(e.get("method", "GET")).upper() in _MUTATING]
    with_params = [e for e in endpoints if _as_list(e.get("query_param_names"))]
    sources = Counter(str(s).split("_")[0] for e in endpoints for s in _as_list(e.get("discovery_sources")))
    katana = _as_dict(payload.get("katana"))
    katana_status = str(katana.get("status", "")).lower()
    err_ratio = _ratio(len(nav_errors), len(pages) + len(nav_errors), empty=0.0)
    block: dict[str, Any] = {
        "pages_visited": len(pages),
        "navigation_error_count": len(nav_errors),
        "navigation_error_ratio": err_ratio,
        "unreachable_origin_count": _count(payload.get("unreachable_origins")),
        "network_exchange_count": len(exchanges),
        "websocket_exchange_count": _count(payload.get("websocket_exchanges")),
        "request_method_counts": dict(methods),
        "response_class_counts": dict(sorted(classes.items())),
        "resource_type_counts": dict(resources.most_common(10)),
        "api_candidate_count": api_candidates,
        "endpoint_count": len(endpoints),
        "state_changing_endpoint_count": len(mutating),
        "endpoints_with_parameters": len(with_params),
        "endpoint_sources": dict(sources),
        "third_party_hosts_contacted": sorted(third_party)[:20],
        "blocked_out_of_scope_requests": _count(payload.get("blocked_out_of_scope_requests_count")),
        "console_events": _count(payload.get("console_events_count")),
        "katana_status": katana_status or "unknown",
        "screenshot_count": _count(payload.get("screenshots")),
    }
    katana_part = 1.0 if katana_status == "success" else 0.5 if katana_status in {"", "disabled", "skipped", "unknown"} else 0.0
    score = (40 * (1 - err_ratio) + 25 * (1 if pages else 0)
             + 20 * (1 if (api_candidates or endpoints) else 0) + 15 * katana_part)
    return _finish(block, score, "40% navigation success + 25% pages visited + 20% endpoints found + 15% katana")


# --------------------------------------------------------------------------- #
# stage: directory_discovery
# --------------------------------------------------------------------------- #
def build_directory_quality(payload: dict[str, Any]) -> dict[str, Any]:
    rows = [p for p in _as_list(payload.get("paths")) if isinstance(p, dict)]
    classes = Counter(c for c in (_status_class(p.get("status_code")) for p in rows) if c)
    sources = Counter(str(p.get("source") or "unknown") for p in rows)
    sensitive = []
    for p in rows:
        path = str(p.get("path") or p.get("url") or "").lower()
        hit = sorted(t for t in _SENSITIVE_TOKENS if t in path)
        if hit and _status_class(p.get("status_code")) in {"2xx", "3xx"}:
            sensitive.append({"url": p.get("url"), "status_code": p.get("status_code"), "tokens": hit})
    lengths = Counter(_count(p.get("content_length")) for p in rows if p.get("content_length") is not None)
    top_len, top_n = (lengths.most_common(1)[0] if lengths else (0, 0))
    tested = _count(payload.get("targets_tested"))
    skipped = _count(payload.get("targets_skipped"))
    host_fail = _count(payload.get("host_failures"))
    coverage = _ratio(tested, tested + skipped, empty=0.0)
    fail_ratio = min(1.0, _ratio(host_fail, max(1, tested), empty=0.0))
    wordlist = _count(payload.get("wordlist_size"))
    tools = _as_list(payload.get("tools_used"))
    verified = sum(1 for p in rows if p.get("verified") is True or p.get("status_code") is not None)
    verified_ratio = _ratio(verified, len(rows), empty=0.0)
    wordlist_score = min(1.0, wordlist / 5000.0)
    host_health = 1.0 - fail_ratio
    tool_ratio = min(1.0, len(tools) / 3.0)
    block: dict[str, Any] = {
        "path_count": len(rows),
        "status_class_counts": dict(sorted(classes.items())),
        "source_counts": dict(sources),
        "sensitive_path_hits": sensitive[:50],
        "sensitive_path_hit_count": len(sensitive),
        "possible_catch_all_responses": bool(len(rows) >= 10 and top_n / len(rows) >= 0.6 and top_len > 0),
        "target_coverage_ratio": coverage,
        "host_failure_count": host_fail,
        "unreachable_host_count": _count(payload.get("unreachable_hosts")),
        "wordlist_size": wordlist,
        "verified_path_count": verified,
        "verified_path_ratio": verified_ratio,
        "tools_used": tools,
        "convergence_state": _as_dict(payload.get("convergence")).get("state", "unknown"),
    }
    score = 100 * (0.30 * coverage + 0.20 * host_health + 0.20 * wordlist_score
                   + 0.15 * tool_ratio + 0.15 * verified_ratio)
    return _finish(block, score, "30% target coverage + 20% host health + 20% wordlist size + 15% tool coverage + 15% verified paths")


_WEAK_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "anon")
_REDIRECT_CODES = {301, 302, 303, 307, 308}
_URL_PARAM_NAMES = {"next", "url", "redirect", "redirect_uri", "return", "returnurl", "return_to",
                    "continue", "dest", "destination", "goto", "target", "callback", "r", "u"}


# --------------------------------------------------------------------------- #
# stage: network_packet_analysis
# --------------------------------------------------------------------------- #
def build_packet_quality(payload: dict[str, Any]) -> dict[str, Any]:
    capture = _as_dict(payload.get("capture"))
    tools = _as_dict(payload.get("tools"))
    hosts = [h for h in _as_list(payload.get("hosts")) if isinstance(h, dict)]
    mode = str(payload.get("mode") or capture.get("mode") or "unknown")

    # ---- PCAP (tshark) mode: only tool health is visible in the artifact ----
    if not hosts:
        tshark = _as_dict(tools.get("tshark"))
        ok = str(tshark.get("status", "")).upper() == "SUCCESS"
        refs = _as_list(tshark.get("output_refs"))
        raw_capture = capture.get("mode") not in (None, "supplied_pcap")
        block: dict[str, Any] = {
            "analysis_mode": "pcap_tshark" if tshark else mode,
            "capture_source": "riftavyr_raw_capture" if raw_capture else "supplied_pcap",
            "tool_succeeded": ok,
            "output_reference_count": len(refs),
        }
        score: float = 50 * ok + 30 * (1 if refs else 0) + 20 * (1 if capture else 0)
        return _finish(block, score, "50% tshark succeeded + 30% output evidence stored + 20% capture details recorded")

    # ---- wire-metadata mode ----
    endpoints = [ep for h in hosts for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict)]
    tls_eps = [ep for ep in endpoints if ep.get("tls_version")]
    unreachable = _as_list(payload.get("unreachable_targets"))
    total_targets = len(hosts) + len(unreachable)
    weak_tls = sorted({f"{h.get('hostname')}: {ep['tls_version']}" for h in hosts
                       for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict) and ep.get("tls_version") in _WEAK_TLS})
    weak_ciphers = sorted({f"{h.get('hostname')}: {ep['cipher']}" for h in hosts
                           for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict)
                           and any(t.lower() in str(ep.get("cipher", "")).lower() for t in _WEAK_CIPHER_TOKENS)})
    verify_errors = sorted({f"{h.get('hostname')}: {ep['certificate_verify_error']}" for h in hosts
                            for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict) and ep.get("certificate_verify_error")})
    expiring = sorted({f"{h.get('hostname')}: {ep['days_to_expiry']}d" for h in hosts
                       for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict)
                       and isinstance(ep.get("days_to_expiry"), int) and ep["days_to_expiry"] <= 30})
    http_rows = [(h, _as_dict(h.get("http"))) for h in hosts if h.get("http")]
    http10 = sorted(str(h.get("hostname")) for h, ht in http_rows if ht.get("http_version") == "HTTP/1.0")
    server_versions = sorted({f"{h.get('hostname')}: {ht['server']}" for h, ht in http_rows
                              if "/" in str(ht.get("server", "")) and any(c.isdigit() for c in str(ht.get("server", "")))})
    no_h2 = sorted(str(h.get("hostname")) for h in hosts
                   if any(ep.get("tls_version") for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict))
                   and not any(ep.get("alpn") == "h2" for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict)))
    plaintext = sorted(str(h.get("hostname")) for h in hosts if h.get("scheme") == "http")
    # Load-balancer inconsistency: same host, different TLS version / cipher / cert across its IPs.
    inconsistent = []
    for h in hosts:
        seen = {(ep.get("tls_version"), ep.get("cipher"), ep.get("cert_sha256") or ep.get("cert_subject"))
                for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict) and ep.get("tls_version")}
        if len(seen) > 1:
            inconsistent.append(str(h.get("hostname")))
    handshakes = sorted(v for v in (_num(ep.get("tls_handshake_ms")) for ep in tls_eps) if v is not None)
    slow = sorted(str(ep.get("ip")) for ep in tls_eps if (_num(ep.get("tls_handshake_ms")) or 0) > 1500)
    https_hosts = [h for h in hosts if h.get("scheme") == "https"]

    reach_ratio = _ratio(len(hosts), total_targets, empty=0.0)
    tls_cov = _ratio(sum(1 for h in https_hosts if any(ep.get("tls_version") for ep in _as_list(h.get("endpoints")) if isinstance(ep, dict))),
                     len(https_hosts))
    crypto_issues = len(weak_tls) + len(weak_ciphers)
    cert_issues = len(verify_errors) + len(expiring)
    block = {
        "analysis_mode": "wire_metadata",
        "hosts_probed": len(hosts), "unreachable_count": len(unreachable),
        "reachable_ratio": reach_ratio, "tls_coverage_ratio": tls_cov,
        "tls_versions": dict(Counter(ep["tls_version"] for ep in tls_eps)),
        "weak_tls_endpoints": weak_tls, "weak_cipher_endpoints": weak_ciphers,
        "certificate_verify_errors": verify_errors, "certificates_expiring_30d": expiring,
        "plaintext_http_hosts": plaintext, "http10_hosts": http10,
        "server_version_disclosures": server_versions, "hosts_without_h2": no_h2,
        "inconsistent_backends": inconsistent,
        "tls_handshake_ms": {"p50": handshakes[len(handshakes) // 2] if handshakes else None,
                             "max": handshakes[-1] if handshakes else None},
        "slow_handshake_ips": slow,
        "resource_budget_reached": bool(payload.get("resource_budget_reached")),
        "raw_capture_available": False,
    }
    score = (40 * reach_ratio + 20 * tls_cov
             + 25 * max(0.0, 1 - 0.5 * crypto_issues)
             + 15 * max(0.0, 1 - 0.5 * cert_issues))
    score -= 5 if block["resource_budget_reached"] else 0
    return _finish(block, score, "40% hosts reachable + 20% TLS coverage + 25% no weak TLS/cipher + 15% certificate health, minus 5 if budget reached")


# --------------------------------------------------------------------------- #
# stage: redirect_analysis
# --------------------------------------------------------------------------- #
def build_redirect_quality(payload: dict[str, Any]) -> dict[str, Any]:
    chains = [c for c in _as_list(payload.get("chains")) if isinstance(c, dict)]
    unprocessed = int(payload.get("unprocessed_chains") or 0)
    out_of_scope = int(payload.get("out_of_scope_hops") or 0)
    catchall = _as_list(payload.get("catchall_hosts"))
    notes = [str(n) for n in _as_list(payload.get("info_notes"))]
    calibration_ran = not any("catch-all calibration not run" in n for n in notes)
    convergence = _as_dict(payload.get("convergence"))
    conv_state = str(convergence.get("state", "unknown"))

    reasons = Counter(str(c.get("terminated_reason", "unknown")).split(" ")[0] for c in chains)
    hop_counts = [int(c.get("hop_count") or 0) for c in chains]
    downgrades = [str(c.get("start_url")) for c in chains if c.get("scheme_downgrade")]
    cross_host = [c for c in chains if c.get("cross_host")]
    long_chains = [str(c.get("start_url")) for c in chains if int(c.get("hop_count") or 0) >= 4]
    loops, temp_upgrades, bad_final = [], [], []
    param_candidates: list[dict[str, Any]] = []
    external_targets: Counter[str] = Counter()
    for c in chains:
        urls = [str(h.get("url")) for h in _as_list(c.get("hops")) if isinstance(h, dict)]
        if len(urls) != len(set(urls)):
            loops.append(str(c.get("start_url")))
        hops = [h for h in _as_list(c.get("hops")) if isinstance(h, dict)]
        if hops:
            first = hops[0]
            if (str(c.get("start_url", "")).startswith("http://") and str(first.get("location", "")).startswith("https://")
                    and first.get("status_code") in {302, 303, 307}):
                temp_upgrades.append(str(c.get("start_url")))  # http->https via temporary redirect
            last_status = hops[-1].get("status_code")
            if isinstance(last_status, int) and last_status >= 400:
                bad_final.append(str(c.get("start_url")))
        if c.get("cross_host"):
            external_targets[(urlsplit(str(c.get("final_url"))).hostname or "").lower()] += 1
        # Read-only hint: a URL-valued parameter on a redirecting URL is an open-redirect *candidate* only.
        for name, value in parse_qsl(urlsplit(str(c.get("start_url"))).query, keep_blank_values=False):
            if name.lower() in _URL_PARAM_NAMES and (value.startswith(("http://", "https://", "//", "/"))):
                param_candidates.append({"url": c.get("start_url"), "parameter": name,
                                         "final_url": c.get("final_url"), "cross_host": bool(c.get("cross_host"))})

    traced = len(chains)
    coverage = _ratio(traced, traced + unprocessed)
    bad_chain = sum(v for k, v in reasons.items() if k not in {"completed", "unknown"}) + len(loops)
    health = _ratio(max(0, traced - bad_chain), traced)
    hygiene = 1.0 if not downgrades else max(0.0, 1 - 0.5 * len(downgrades))
    block: dict[str, Any] = {
        "chain_count": traced, "unprocessed_chains": unprocessed, "trace_coverage_ratio": coverage,
        "no_redirects_observed": traced == 0,
        "termination_reasons": dict(reasons),
        "hop_count": {"max": max(hop_counts, default=0),
                      "avg": round(sum(hop_counts) / len(hop_counts), 2) if hop_counts else 0},
        "long_chains_4plus": long_chains, "redirect_loops": loops,
        "scheme_downgrades": downgrades,
        "http_to_https_via_temporary_redirect": temp_upgrades,
        "cross_host_chain_count": len(cross_host),
        "external_destination_hosts": dict(external_targets.most_common(10)),
        "out_of_scope_hops_blocked": out_of_scope,
        "chains_ending_in_error_status": bad_final,
        "open_redirect_candidates": param_candidates[:25],
        "catchall_hosts": catchall, "catchall_calibration_ran": calibration_ran,
        "convergence_state": conv_state,
    }
    score = (35 * coverage + 20 * health + 15 * hygiene
             + 15 * (1 if calibration_ran else 0.5)
             + 15 * (1 if conv_state in {"converged", "unknown"} else 0.4))
    return _finish(block, score, "35% chains traced + 20% healthy chains (no loops/overruns) + 15% no HTTPS downgrade + 15% catch-all calibration ran + 15% converged")


_WEAK_CIPHER = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "anon")
_ALL_THREAT_CATEGORIES = {"idor", "function_level_authz", "jwt_auth", "ssrf", "open_redirect",
                          "mass_assignment", "graphql", "business_logic", "sql_injection"}


# --------------------------------------------------------------------------- #
# stage: api_js_intelligence (API catalog)
# --------------------------------------------------------------------------- #
def build_api_quality(payload: dict[str, Any]) -> dict[str, Any]:
    ops = _dicts(payload.get("operations"))
    findings = _dicts(payload.get("findings"))
    gql = _dicts(payload.get("graphql_endpoints"))
    specs = _as_list(payload.get("openapi_specs"))
    sources = Counter(str(o.get("source") or "unknown") for o in ops)
    methods = Counter(str(o.get("method") or "GET").upper() for o in ops)
    auth_known = [o for o in ops if o.get("requires_auth") is not None]
    unauth = [o for o in auth_known if o.get("requires_auth") is False]
    unauth_mut = sorted({f"{str(o.get('method')).upper()} {o.get('path') or o.get('url')}"
                         for o in unauth if str(o.get("method", "")).upper() in _MUTATING})
    introspection = [str(g.get("url") or g.get("endpoint") or "") for g in gql if g.get("introspection_enabled")]
    flags = {k: bool(payload.get(k)) for k in ("budget_exhausted", "deadline_hit", "inventory_cap_hit")}
    block: dict[str, Any] = {
        "operation_count": len(ops), "spec_count": len(specs), "graphql_endpoint_count": len(gql),
        "operations_by_source": dict(sources), "operations_by_method": dict(methods),
        "auth_metadata_ratio": _ratio(len(auth_known), len(ops)),
        "operations_without_auth": len(unauth),
        "unauthenticated_mutating_operations": unauth_mut[:25],
        "operations_with_path_params": sum(1 for o in ops if o.get("path_params")),
        "operations_with_body_fields": sum(1 for o in ops if o.get("body_fields")),
        "graphql_introspection_enabled": introspection,
        "findings_by_severity": _sev(findings),
        "top_finding_categories": [{"category": c, "count": n} for c, n in
                                   Counter(str(f.get("category")) for f in findings).most_common(8)],
        "truncation_flags": flags, "oversize_skipped": _int(payload.get("oversize_skipped")),
        "no_api_surface_found": not ops,
    }
    truncation = sum(flags.values()) + (1 if block["oversize_skipped"] else 0)
    completeness = max(0.0, 1 - 0.3 * truncation)
    diversity = 1.0 if not ops else min(len(sources), 2) / 2
    risk = max(0.0, 1 - 0.5 * (len(unauth_mut) + len(introspection)))
    score = 40 * completeness + 25 * block["auth_metadata_ratio"] + 20 * diversity + 15 * risk
    return _finish(block, score, "40% run completeness (no budget/deadline/cap/oversize truncation) + 25% auth metadata known + 20% source diversity + 15% no open mutating ops or GraphQL introspection")


# --------------------------------------------------------------------------- #
# stage: api_js_intelligence (JavaScript intelligence)
# --------------------------------------------------------------------------- #
def build_js_quality(payload: dict[str, Any]) -> dict[str, Any]:
    bundles = _dicts(payload.get("bundles"))
    findings = _dicts(payload.get("findings"))
    with_routes = [b for b in bundles if _int(b.get("extracted_routes_count"))]
    maps = [b for b in bundles if b.get("source_map_exposed")]
    map_content = [b for b in bundles if b.get("source_map_content_exposed")]
    secrets = sum(len(_as_list(b.get("secret_indicators"))) for b in bundles)
    workers = sum(len(_as_list(b.get("service_worker_registrations"))) for b in bundles)
    large = sorted(str(b.get("url")) for b in bundles if _int(b.get("size_bytes")) > 1_000_000)
    block: dict[str, Any] = {
        "bundles_analyzed": len(bundles), "bundles_with_routes": len(with_routes),
        "route_extraction_ratio": _ratio(len(with_routes), len(bundles), empty=0.5),
        "total_routes_extracted": _int(payload.get("extracted_routes_count")),
        "source_maps_exposed": [str(b.get("url")) for b in maps][:20],
        "source_map_content_exposed": [str(b.get("url")) for b in map_content][:20],
        "secret_indicator_count": secrets,
        "bundles_with_secret_indicators": sum(1 for b in bundles if b.get("secret_indicators")),
        "service_worker_registrations": workers, "large_bundles_over_1mb": large[:10],
        "findings_by_severity": _sev(findings),
        "top_finding_categories": [{"category": c, "count": n} for c, n in
                                   Counter(str(f.get("category")) for f in findings).most_common(8)],
        "no_bundles_found": not bundles,
    }
    exposure = max(0.0, 1 - 0.34 * (len(map_content) + (1 if secrets else 0)))
    score = 45 * (1.0 if bundles else 0.5) + 30 * block["route_extraction_ratio"] + 25 * exposure
    return _finish(block, score, "45% bundles analysed (half credit if none) + 30% bundles yielding routes + 25% no source-map content or secret exposure")


# --------------------------------------------------------------------------- #
# stage: security_review
# --------------------------------------------------------------------------- #
def build_security_review_quality(payload: dict[str, Any]) -> dict[str, Any]:
    findings = _dicts(payload.get("findings"))
    raw_count = _int(payload.get("findings_raw_count")) or sum(_int(f.get("affected_count")) or 1 for f in findings)
    reviewed = _int(payload.get("endpoints_reviewed"))
    unreachable = len(_as_list(payload.get("unreachable_targets")))
    oversize = _int(payload.get("oversize_skipped"))
    cats: Counter[str] = Counter()
    for finding in findings:
        cats[str(finding.get("category"))] += _int(finding.get("affected_count")) or 1
    missing = {c: n for c, n in cats.items() if c.startswith("missing_")}
    per_url: Counter[str] = Counter()
    for finding in findings:
        if not str(finding.get("category", "")).startswith("missing_"):
            continue
        urls = finding.get("affected_urls")
        if isinstance(urls, list) and urls:
            per_url.update(str(url) for url in urls)
        elif finding.get("url"):
            per_url[str(finding["url"])] += 1
    weak_urls = sorted(u for u, n in per_url.items() if n >= 3)
    # Grouped findings represent unique host/category exposures; use those for
    # risk scoring so repeated URLs do not multiply one host-level issue.
    sev = _sev(findings)
    cors = [f for f in findings if f.get("category") == "cors_origin_reflection"]
    cors_creds = [str(f.get("host") or f.get("url")) for f in cors if "true" in str(f.get("evidence", "")).lower()]
    notes = [str(n) for n in _as_list(payload.get("notes"))]
    capped = any("capped" in n.lower() or "limit applied" in n.lower() for n in notes)
    attempted = reviewed + unreachable + oversize
    coverage = _ratio(reviewed, attempted, empty=0.0)
    block: dict[str, Any] = {
        "endpoints_reviewed": reviewed, "unreachable_count": unreachable, "oversize_skipped": oversize,
        "review_coverage_ratio": coverage, "review_capped": capped,
        "finding_group_count": len(findings), "finding_raw_count": raw_count,
        "findings_by_severity": sev, "findings_by_category": dict(cats),
        "missing_header_counts": missing,
        "endpoints_with_3plus_missing_headers": weak_urls[:25],
        "cors_reflection_count": sum(_int(f.get("affected_count")) or 1 for f in cors),
        "cors_reflection_with_credentials": cors_creds[:10],
        "version_disclosure_count": cats.get("technology_version_disclosure", 0),
        "exposed_metrics_count": cats.get("exposed_prometheus_metrics", 0),
        "external_redirect_count": len(_as_list(payload.get("external_redirects"))),
    }
    hygiene = 1 - min(1.0, sum(missing.values()) / (reviewed * 4 + 1)) if reviewed else 0.0
    risk = max(0.0, 1 - 0.34 * (sev.get("HIGH", 0) + sev.get("CRITICAL", 0) + sev.get("MEDIUM", 0)))
    score = 50 * coverage * (0.85 if capped else 1.0) + 30 * hygiene + 20 * risk
    return _finish(block, score, "50% endpoints reviewed (x0.85 if capped) + 30% header hygiene + 20% no medium/high exposure")


# --------------------------------------------------------------------------- #
# stage: online_security_checks
# --------------------------------------------------------------------------- #
def build_tls_quality(payload: dict[str, Any]) -> dict[str, Any]:
    results = _dicts(payload.get("results"))
    findings = _dicts(payload.get("findings"))
    done = [r for r in results if r.get("certificate_valid") is not None]
    failed = [r for r in results if r.get("certificate_valid") is None]
    versions = Counter(str(r.get("protocol_version")) for r in done)
    modern = sum(v for k, v in versions.items() if k in {"TLSv1.2", "TLSv1.3"})
    legacy_origins = sorted({str(f.get("location") or "") for f in findings
                             if str(f.get("category", "")).startswith("tls_legacy")})
    invalid = sorted(str(r.get("url")) for r in done if r.get("certificate_valid") is False)
    days = [(str(r.get("url")), r["days_remaining"]) for r in done if isinstance(r.get("days_remaining"), int)]
    expiring = sorted(u for u, d in days if 0 <= d <= 30)
    expired = sorted(u for u, d in days if d < 0)
    self_signed = sorted(str(r.get("url")) for r in done if r.get("subject") and r.get("subject") == r.get("issuer"))
    weak_cipher = sorted(str(r.get("url")) for r in done
                         if any(t.lower() in str(r.get("cipher", "")).lower() for t in _WEAK_CIPHER))
    testssl = sum(1 for r in done if r.get("testssl_used"))
    block: dict[str, Any] = {
        "origins_total": len(results), "origins_inspected": len(done), "handshake_failed": len(failed),
        "inspection_ratio": _ratio(len(done), len(results), empty=0.0),
        "protocol_versions": dict(versions), "modern_protocol_ratio": _ratio(modern, len(done)),
        "tls13_origins": versions.get("TLSv1.3", 0),
        "legacy_protocol_origins": legacy_origins[:20], "weak_cipher_origins": weak_cipher[:20],
        "invalid_certificate_origins": invalid[:20], "expired_certificates": expired[:20],
        "certificates_expiring_30d": expiring[:20], "self_signed_origins": self_signed[:20],
        "testssl_origins": testssl, "testssl_coverage_ratio": _ratio(testssl, len(done), empty=0.0),
        "external_tools_used": _as_list(payload.get("external_tools_used")),
        "findings_by_severity": _sev(findings),
    }
    protocol = max(0.0, block["modern_protocol_ratio"] - 0.25 * (len(legacy_origins) + len(weak_cipher)))
    certs = max(0.0, 1 - 0.34 * (len(invalid) + len(expired) + len(self_signed)) - 0.15 * len(expiring))
    score = (30 * block["inspection_ratio"] + 10 * (1 if done else 0) + 10 * block["testssl_coverage_ratio"]
             + 25 * protocol + 25 * certs)
    return _finish(block, score, "30% origins inspected + 10% native checks ran + 10% testssl coverage + 25% modern protocols/ciphers + 25% certificate health")


# --------------------------------------------------------------------------- #
# stage: threat_model_planning
# --------------------------------------------------------------------------- #
def build_threat_model_quality(payload: dict[str, Any]) -> dict[str, Any]:
    hyps = _dicts(payload.get("hypotheses"))
    base = _as_dict(payload.get("base_model"))
    entrypoints = _as_list(base.get("entrypoints"))
    cats = Counter(str(h.get("category")) for h in hyps)
    agents = Counter(str(h.get("agent_id")) for h in hyps)
    caps = Counter(str(h.get("capability")) for h in hyps)
    per_ep = Counter(str(h.get("endpoint")) for h in hyps)
    multi = sorted(e for e, n in per_ep.items() if n >= 2)
    unverified_ok = all(h.get("verified") is False and h.get("status") == "hypothesis_only" for h in hyps)
    covered = set(cats)
    top = [{"id": h.get("hypothesis_id"), "category": h.get("category"), "endpoint": h.get("endpoint"),
            "score": h.get("score")} for h in hyps[:10]]
    block: dict[str, Any] = {
        "hypothesis_count": len(hyps), "entrypoint_count": len(entrypoints),
        "unique_endpoints_with_hypotheses": len(per_ep),
        "hypotheses_by_category": dict(cats), "hypotheses_by_agent": dict(agents),
        "hypotheses_by_capability": dict(caps),
        "categories_covered": sorted(covered), "categories_without_hypotheses": sorted(_ALL_THREAT_CATEGORIES - covered),
        "high_value_endpoints_2plus_hypotheses": multi[:20],
        "agent_concentration": _ratio(max(agents.values(), default=0), len(hyps), empty=0.0),
        "all_hypothesis_only_and_unverified": unverified_ok,
        "top_ranked": top,
    }
    breadth = min(1.0, len(covered) / 6)
    ep_cov = min(1.0, _ratio(len(per_ep), len(entrypoints), empty=0.0)) if entrypoints else (1.0 if per_ep else 0.0)
    spread = min(1.0, len(agents) / 3)
    score = 35 * breadth + 25 * ep_cov + 20 * spread + 20 * (1 if (unverified_ok and hyps) else 0)
    return _finish(block, score, "35% attack-category breadth (6+ of 9) + 25% entrypoints with hypotheses + 20% agent spread (3+) + 20% all hypotheses stay unverified")


# --------------------------------------------------------------------------- #
# stage: nuclei_assessment
# --------------------------------------------------------------------------- #
def build_nuclei_quality(payload: dict[str, Any]) -> dict[str, Any]:
    findings = _dicts(payload.get("findings"))
    targets = _as_list(payload.get("targets_scanned"))
    ex = _as_dict(payload.get("execution"))
    completed = bool(ex.get("completed"))
    problems = [k for k in ("timeout", "output_truncated", "cancelled", "inactivity_timed_out") if ex.get(k)]
    stderr_clean = not str(ex.get("stderr_excerpt") or "").strip()
    rich = [f for f in findings if f.get("extracted_results") or f.get("matcher_name")]
    hit_locations = {str(f.get("location")) for f in findings if f.get("location")}
    block: dict[str, Any] = {
        "targets_scanned": len(targets), "finding_count": len(findings),
        "execution_completed": completed, "execution_problems": problems,
        "stderr_clean": stderr_clean, "rate_limit": ex.get("rate_limit"), "concurrency": ex.get("concurrency"),
        "findings_by_severity": _sev(findings),
        "distinct_templates": len({f.get("template_id") for f in findings}),
        "top_templates": _top(findings, "template_id"),
        "locations_with_findings": len(hit_locations),
        "target_hit_ratio": _ratio(len(hit_locations), len(targets), empty=0.0),
        "evidence_rich_ratio": _ratio(len(rich), len(findings)),
        "notes": [str(n)[:200] for n in _as_list(payload.get("notes"))][:10],
    }
    execution = (1.0 if completed else 0.0) * max(0.0, 1 - 0.25 * len(problems))
    score = (45 * execution + 25 * (1 if targets else 0) + 15 * (1 if stderr_clean else 0.5)
             + 15 * block["evidence_rich_ratio"])
    return _finish(block, score, "45% run completed cleanly + 25% targets scanned + 15% clean stderr + 15% findings carry matcher/extracted evidence")


# --------------------------------------------------------------------------- #
# stage: sqlmap_assessment
# --------------------------------------------------------------------------- #
def build_sqlmap_quality(payload: dict[str, Any]) -> dict[str, Any]:
    candidates = _dicts(payload.get("candidates"))
    executions = _dicts(payload.get("executions"))
    findings = _dicts(payload.get("findings"))
    summary = _as_dict(payload.get("summary"))
    completed = sum(1 for row in executions if row.get("status") in {"SUCCESS", "FAILED", "TIMEOUT", "UNAVAILABLE", "BLOCKED_BY_POLICY"})
    block: dict[str, Any] = {
        "candidate_count": len(candidates),
        "execution_count": len(executions),
        "completed_execution_count": completed,
        "finding_count": len(findings),
        "unsupported_candidate_count": len(_as_list(payload.get("unsupported_candidates"))),
        "out_of_scope_rejected": _int(summary.get("rejected_out_of_scope")),
        "execution_statuses": dict(Counter(str(row.get("status") or "UNKNOWN") for row in executions)),
        "findings_by_severity": _sev(findings),
        "all_findings_unverified": all(row.get("verdict") != "CONFIRMED" for row in findings),
    }
    execution_ratio = _ratio(completed, len(candidates), empty=1.0 if not candidates else 0.0)
    score = 60 * execution_ratio + 20 * (1 if block["all_findings_unverified"] else 0) + 20 * (1 if block["out_of_scope_rejected"] >= 0 else 0)
    return _finish(block, score, "60% eligible candidates accounted for + 20% findings remain unverified pending evidence verification + 20% scope rejection telemetry present")


# --------------------------------------------------------------------------- #
# stage: metasploit_validation
# --------------------------------------------------------------------------- #
def build_metasploit_quality(payload: dict[str, Any]) -> dict[str, Any]:
    candidates = _dicts(payload.get("candidate_inventory"))
    validations = _dicts(payload.get("validations"))
    executions = _dicts(payload.get("executions"))
    summary = _as_dict(payload.get("summary"))
    classifications = Counter(str(row.get("classification") or "UNKNOWN").upper() for row in validations)
    statuses = Counter(str(row.get("execution_status") or row.get("status") or "UNKNOWN").upper()
                        for row in validations)
    check_only = all(row.get("action") == "check" for row in validations)
    evidence_backed = sum(1 for row in validations
                          if _as_dict(row.get("supporting_evidence")).get("output_excerpt")
                          or _as_dict(row.get("supporting_evidence")).get("raw_evidence_ref"))
    block: dict[str, Any] = {
        "candidate_count": len(candidates),
        "eligible_candidate_count": _int(summary.get("eligible")),
        "module_candidate_count": len(_dicts(payload.get("module_candidates"))),
        "validation_count": len(validations),
        "execution_count": len(executions),
        "classifications": dict(classifications),
        "execution_statuses": dict(statuses),
        "confirmed_count": classifications.get("CONFIRMED", 0),
        "inconclusive_count": classifications.get("INCONCLUSIVE", 0),
        "failed_count": _int(summary.get("failed")),
        "unsupported_count": _int(summary.get("unsupported")),
        "blocked_by_policy_count": _int(summary.get("blocked_by_policy")),
        "all_actions_check_only": check_only,
        "evidence_coverage_ratio": _ratio(evidence_backed, len(validations), empty=1.0),
        "credentials_used": any(
            _as_dict(row.get("session_metadata")).get("credentials_used") is True
            for row in validations
        ),
    }
    accounted = sum(1 for row in candidates if row.get("status") not in {"PENDING", "RUNNING"})
    score = (
        40 * _ratio(accounted, len(candidates), empty=1.0)
        + 25 * (1 if check_only else 0)
        + 20 * block["evidence_coverage_ratio"]
        + 15 * (1 if not block["credentials_used"] else 0)
    )
    return _finish(
        block, score,
        "40% candidates accounted for + 25% every validation uses check-only + 20% validation evidence captured + 15% no credentials executed",
    )


# --------------------------------------------------------------------------- #
# stage: authorization_idor
# --------------------------------------------------------------------------- #
def build_authz_quality(payload: dict[str, Any]) -> dict[str, Any]:
    s = _as_dict(payload.get("summary"))
    findings = _dicts(payload.get("findings"))
    authed = _as_list(payload.get("authenticated_identities"))
    tests = _dicts(payload.get("tests"))
    cells = [c for t in tests for c in _dicts(t.get("authorization_policy_matrix"))]
    complete_cells = [c for c in cells if c.get("policy_complete")]
    total, tested = _int(s.get("endpoints_total")), _int(s.get("endpoints_tested"))
    errors = _int(s.get("request_errors"))
    attempted = tested * max(1, len(_as_list(payload.get("identities_tested")))) + errors
    incomplete = {k: bool(s.get(k)) for k in ("budget_exhausted", "deadline_hit", "graphql_coverage_incomplete")}
    block: dict[str, Any] = {
        "identities_tested": len(_as_list(payload.get("identities_tested"))),
        "authenticated_identities": len(authed), "ready_for_horizontal_idor": len(authed) >= 2,
        "endpoint_coverage_ratio": _ratio(tested, total, empty=0.0),
        "request_error_ratio": _ratio(errors, attempted, empty=0.0),
        "matrix_cells": len(cells), "policy_complete_cells": len(complete_cells),
        "policy_completeness_ratio": _ratio(len(complete_cells), len(cells), empty=0.0),
        "tenant_policy_contexts_known": _int(s.get("tenant_policy_contexts_known")),
        "graphql_fields_checked": _int(s.get("graphql_fields_checked")),
        "skipped_identities": s.get("skipped_identities") or [],
        "findings_by_severity": _sev(findings), "top_finding_categories": _top(findings, "category"),
        "ownership_attribution": s.get("horizontal_idor_attribution"),
        "incomplete_flags": incomplete,
    }
    score = (25 * min(len(authed), 2) / 2 + 30 * block["endpoint_coverage_ratio"]
             + 15 * (1 - block["request_error_ratio"]) + 15 * block["policy_completeness_ratio"]
             + 15 * max(0.0, 1 - 0.5 * sum(incomplete.values())))
    return _finish(block, score, "25% two+ authenticated identities + 30% endpoints tested + 15% request health + 15% policy-complete matrix cells + 15% no budget/deadline/GraphQL gaps")


# --------------------------------------------------------------------------- #
# stage: business_logic_checks
# --------------------------------------------------------------------------- #
def build_logic_quality(payload: dict[str, Any]) -> dict[str, Any]:
    s = _as_dict(payload.get("summary"))
    findings = _dicts(payload.get("findings"))
    eligible, evaluated = _int(s.get("eligible_endpoints_total")), _int(s.get("endpoints_evaluated"))
    responded = _int(s.get("endpoints_with_responses"))
    sent, errors = _int(s.get("requests_sent")), _int(s.get("request_errors"))
    families = {
        "workflows": _int(s.get("workflows_checked")), "state_validations": _int(s.get("workflow_state_validations")),
        "transaction_integrity": _int(s.get("transaction_integrity_candidates")),
        "race_conditions": _int(s.get("race_condition_candidates")), "oauth": _int(s.get("oauth_observations")),
    }
    active = [k for k, v in families.items() if v]
    incomplete = {k: bool(s.get(k)) for k in ("budget_exhausted", "deadline_hit")}
    block: dict[str, Any] = {
        "eligible_endpoints": eligible, "endpoints_evaluated": evaluated,
        "evaluation_coverage_ratio": _ratio(evaluated, eligible, empty=0.0),
        "response_ratio": _ratio(responded, evaluated, empty=0.0),
        "requests_sent": sent, "request_error_ratio": _ratio(errors, sent + errors, empty=0.0),
        "check_families": families, "families_with_signal": active,
        "family_breadth_ratio": round(len(active) / len(families), 3),
        "blocked_race_plans": _int(s.get("blocked_race_plans")),
        "candidate_transitions": _int(s.get("candidate_transitions")),
        "findings_by_severity": _sev(findings), "top_finding_categories": _top(findings, "category"),
        "incomplete_flags": incomplete,
        "no_eligible_endpoints": eligible == 0,
    }
    score = (35 * block["evaluation_coverage_ratio"] + 20 * block["response_ratio"]
             + 15 * (1 - block["request_error_ratio"]) + 15 * min(1.0, len(active) / 3)
             + 15 * max(0.0, 1 - 0.5 * sum(incomplete.values())))
    return _finish(block, score, "35% eligible endpoints evaluated + 20% produced responses + 15% request health + 15% check-family breadth (3+) + 15% no budget/deadline gaps")


# --------------------------------------------------------------------------- #
# stage: source_runtime_correlation
# --------------------------------------------------------------------------- #
def build_correlation_quality(payload: dict[str, Any]) -> dict[str, Any]:
    corr = _dicts(payload.get("correlations"))
    unmatched = _dicts(payload.get("unmatched_routes"))
    routes_matched = {(c.get("method"), c.get("route")) for c in corr}
    linked = [c for c in corr if _as_list(c.get("source_fingerprints"))]
    all_candidates = all(c.get("verified") in (False, None) and "candidate" in str(c.get("status", "candidate"))
                         for c in corr) and payload.get("status", "hypothesis_only") == "hypothesis_only"
    fanout = Counter(f"{c.get('method')} {c.get('route')}" for c in corr)
    block: dict[str, Any] = {
        "correlation_count": len(corr), "routes_matched": len(routes_matched), "routes_unmatched": len(unmatched),
        "route_match_ratio": _ratio(len(routes_matched), len(routes_matched) + len(unmatched), empty=0.0),
        "correlations_with_source_findings": len(linked),
        "finding_linked_ratio": _ratio(len(linked), len(corr), empty=0.0),
        "distinct_runtime_urls": len({c.get("runtime_url") for c in corr}),
        "widest_route_fanout": [{"route": r, "runtime_matches": n} for r, n in fanout.most_common(5)],
        "unmatched_route_samples": [f"{u.get('method')} {u.get('route')}" for u in unmatched[:15]],
        "all_candidates_unverified": all_candidates,
    }
    score = (45 * block["route_match_ratio"] + 25 * block["finding_linked_ratio"]
             + 15 * (1 if corr else 0) + 15 * (1 if all_candidates else 0))
    return _finish(block, score, "45% source routes matched to runtime + 25% matches linked to source findings + 15% any correlation produced + 15% all remain unverified candidates")


# --------------------------------------------------------------------------- #
# stage: credential_security_audit
# --------------------------------------------------------------------------- #
def build_credential_quality(payload: dict[str, Any]) -> dict[str, Any]:
    tools = _as_dict(payload.get("tools"))
    ok = sorted(n for n, t in tools.items() if str(_as_dict(t).get("status", "")).upper() == "SUCCESS")
    summary = _as_dict(payload.get("summary"))
    hashes = _int(summary.get("hashes_submitted"))
    withheld = payload.get("credential_material") == "withheld" and summary.get("recovered_plaintext") == "withheld"
    block: dict[str, Any] = {
        "tools_run": sorted(tools), "tools_succeeded": ok,
        "tool_success_ratio": _ratio(len(ok), len(tools), empty=0.0),
        "hashes_submitted": hashes, "tool_exit_code": summary.get("tool_exit_code"),
        "plaintext_withheld": withheld,
        "result_counts_available": False,
    }
    score = 50 * block["tool_success_ratio"] + 20 * (1 if hashes else 0) + 30 * (1 if withheld else 0)
    return _finish(block, score, "50% both cracking tools succeeded + 20% hashes submitted + 30% recovered plaintext withheld from artifact")


_DONE = {"COMPLETED", "COMPLETE", "SUCCESS", "SUCCEEDED", "DONE", "FINISHED"}


# --------------------------------------------------------------------------- #
# stage: evidence_verification
# --------------------------------------------------------------------------- #
def build_verification_quality(payload: dict[str, Any]) -> dict[str, Any]:
    s = _as_dict(payload.get("summary"))
    findings = _dicts(payload.get("findings"))
    replays = _dicts(payload.get("replay_outcomes"))
    store = _as_dict(s.get("evidence_store"))
    verdicts = Counter(str(f.get("verdict") or "unknown").upper() for f in findings)
    total = len(findings)
    confirmed = [f for f in findings if str(f.get("verdict", "")).upper() == "CONFIRMED"]
    confirmed_no_evidence = sorted(str(f.get("finding_id")) for f in confirmed if not _as_list(f.get("evidence_ids")))
    undecided = verdicts.get("NEEDS_HUMAN_REVIEW", 0) + verdicts.get("INCONCLUSIVE", 0)
    ev_ok, ev_bad = _int(store.get("evidence_verified")), _int(store.get("evidence_invalid"))
    replayed = [r for r in replays if r.get("replayed")]
    conf = [float(f["confidence"]) for f in findings if isinstance(f.get("confidence"), (int, float))]
    sev_by_verdict: dict[str, Counter[str]] = {}
    for f in findings:
        sev_by_verdict.setdefault(str(f.get("verdict")), Counter())[str(f.get("severity"))] += 1
    block: dict[str, Any] = {
        "total_findings": total, "verdicts": dict(verdicts),
        "verification_completed": _int(s.get("verification_completed")),
        "verification_incomplete": _int(s.get("verification_incomplete")),
        "completion_ratio": _ratio(_int(s.get("verification_completed")), total),
        "incomplete_reason_count": len(_as_list(s.get("incomplete_reasons"))),
        "confirmed_ratio": _ratio(len(confirmed), total, empty=0.0),
        "false_positive_ratio": _ratio(verdicts.get("FALSE_POSITIVE", 0), total, empty=0.0),
        "undecided_ratio": _ratio(undecided, total, empty=0.0),
        "confirmed_without_evidence_ids": confirmed_no_evidence,
        "evidence_records": _int(s.get("evidence_records_count")),
        "evidence_integrity_verified": ev_ok, "evidence_integrity_invalid": ev_bad,
        "replay_attempted": len(replays), "replay_executed": len(replayed),
        "replay_reproducible": sum(1 for r in replays if r.get("reproducible")),
        "identity_contrast_verified": sum(1 for r in replays if r.get("identity_contrast_verified")),
        "average_confidence": round(sum(conf) / len(conf), 3) if conf else None,
        "severity_by_verdict": {k: dict(v) for k, v in sev_by_verdict.items()},
        "ai_triage_state": _as_dict(s.get("ai_triage")).get("status") or _as_dict(s.get("ai_triage")).get("state"),
    }
    integrity = 1.0 if not ev_bad else max(0.0, 1 - ev_bad / max(1, ev_ok + ev_bad))
    if total and not (ev_ok + ev_bad):
        integrity = 0.5
    backed = 1.0 if not confirmed else 1 - len(confirmed_no_evidence) / len(confirmed)
    replay_cov = 1.0 if not total else min(1.0, len(replayed) / total)
    score = (30 * block["completion_ratio"] + 25 * integrity + 20 * backed
             + 15 * (1 - block["undecided_ratio"]) + 10 * replay_cov)
    return _finish(block, score, "30% findings fully verified + 25% evidence integrity + 20% confirmed findings carry evidence + 15% decisive verdicts + 10% replay coverage")


# --------------------------------------------------------------------------- #
# stage: ai_agent_investigation
# --------------------------------------------------------------------------- #
def build_agent_quality(payload: dict[str, Any]) -> dict[str, Any]:
    candidates = _dicts(payload.get("candidates"))
    tasks = _dicts(payload.get("tasks"))
    verified = _as_list(payload.get("verified_evidence"))
    unverified = _as_list(payload.get("unverified_evidence"))
    status = str(payload.get("status") or "unknown")
    task_states = Counter(str(t.get("status") or "unknown").upper() for t in tasks)
    done = sum(v for k, v in task_states.items() if k in _DONE)
    stuck = sum(v for k, v in task_states.items() if k in {"PLANNED", "RUNNING", "PENDING", "FAILED"})
    leaked = sum(1 for c in candidates if c.get("verified") is True)
    block: dict[str, Any] = {
        "status": status, "candidate_count": len(candidates), "task_count": len(tasks),
        "task_states": dict(task_states), "task_completion_ratio": _ratio(done, len(tasks), empty=0.0),
        "tasks_not_finished": stuck,
        "verified_evidence": len(verified), "unverified_evidence": len(unverified),
        "evidence_verified_ratio": _ratio(len(verified), len(verified) + len(unverified), empty=0.0),
        "verification_provenance_present": bool(payload.get("verification_provenance")),
        "candidates_marked_verified_by_agent": leaked,
        "adaptive_summary_keys": sorted(_as_dict(payload.get("adaptive_summary")))[:15],
        "no_candidates": not candidates,
    }
    health = 1.0 if status.upper() in _DONE else 0.5 if status.upper() == "PARTIAL" else 0.0
    score = (30 * health + 25 * block["task_completion_ratio"] + 25 * block["evidence_verified_ratio"]
             + 10 * (1 if block["verification_provenance_present"] else 0) + 10 * (1 if not leaked else 0))
    return _finish(block, score, "30% run status + 25% tasks finished + 25% agent evidence independently verified + 10% provenance recorded + 10% agent never self-verifies candidates")


# --------------------------------------------------------------------------- #
# stage: ai_triage
# --------------------------------------------------------------------------- #
def build_triage_quality(payload: dict[str, Any]) -> dict[str, Any]:
    s = _as_dict(payload.get("summary"))
    state = str(payload.get("status") or s.get("status") or "unknown")
    reruns = _dicts(payload.get("rerun_requests"))
    outcomes = Counter(str(r.get("outcome") or "unknown") for r in reruns)
    rejected = len(_as_list(payload.get("rejected_requests")))
    verdict_rows = _dicts(payload.get("verdicts"))
    total, sent, reviewed = _int(s.get("findings_total")), _int(s.get("findings_sent")), _int(s.get("findings_reviewed"))
    block: dict[str, Any] = {
        "state": state, "findings_total": total, "findings_sent_to_model": sent, "findings_reviewed": reviewed,
        "input_coverage_ratio": _ratio(sent, total), "review_coverage_ratio": _ratio(reviewed, sent, empty=1.0 if state == "no_findings" else 0.0),
        "rerun_requests": len(reruns), "rerun_outcomes": dict(outcomes), "rejected_rerun_requests": rejected,
        "reruns_pending_approval": outcomes.get("pending_approval", 0),
        "verdict_rows": len(verdict_rows),
        "verdict_labels": dict(Counter(str(v.get("verdict") or v.get("decision") or "unknown") for v in verdict_rows)),
        "tools_requested": dict(Counter(str(r.get("tool")) for r in reruns if r.get("tool"))),
    }
    state_score = 1.0 if state in {"decided", "no_findings"} else 0.5 if state in {"disabled", "skipped", "not_configured"} else 0.0
    refused = outcomes.get("denied", 0) + rejected
    rerun_health = 1.0 if not (reruns or rejected) else max(0.0, 1 - refused / (len(reruns) + rejected))
    score = (30 * state_score + 30 * block["review_coverage_ratio"] + 15 * block["input_coverage_ratio"] + 25 * rerun_health)
    return _finish(block, score, "30% triage ran (half credit if disabled) + 30% sent findings reviewed + 15% findings fit the model input budget + 25% rerun requests accepted by policy")


# --------------------------------------------------------------------------- #
# stage: remediation
# --------------------------------------------------------------------------- #
def build_remediation_quality(payload: dict[str, Any]) -> dict[str, Any]:
    s = _as_dict(payload.get("summary"))
    rows = _dicts(payload.get("findings"))
    status = str(payload.get("status") or "unknown").upper()
    eligible, staged, rejected = _int(s.get("eligible")), _int(s.get("staged")), _int(s.get("rejected"))
    fix_status = Counter(str(r.get("fix_status") or "unknown") for r in rows)
    with_patch = [r for r in rows if r.get("patch_path")]
    explained = [r for r in with_patch if str(r.get("fix_explanation") or "").strip()]
    applied = [r for r in rows if r.get("applied_files")]
    changed = sum(len(_as_list(r.get("changed_files"))) for r in with_patch)
    block: dict[str, Any] = {
        "status": status, "source_available": bool(payload.get("source_available")),
        "eligible": eligible, "staged": staged, "rejected_by_safety_gate": rejected,
        "truncated": _int(s.get("truncated")),
        "staging_ratio": _ratio(staged, eligible, empty=0.0),
        "patches_with_explanation_ratio": _ratio(len(explained), len(with_patch), empty=0.0),
        "fix_status_counts": dict(fix_status), "fix_verified": _int(s.get("fix_verified")),
        "patches_applied_after_approval": len(applied), "files_changed_in_patches": changed,
        "reason": str(payload.get("reason") or "")[:200],
    }
    status_score = 1.0 if status == "SUCCESS" else 0.5 if status == "PARTIAL" else 0.0
    gate = 1.0 if not eligible else max(0.0, 1 - rejected / eligible)
    score = 35 * block["staging_ratio"] + 25 * gate + 20 * block["patches_with_explanation_ratio"] + 20 * status_score
    return _finish(block, score, "35% eligible findings staged + 25% not rejected by safety gate + 20% patches explained + 20% run status")


_REQUIRED_EXPORTS = ("html", "pdf", "sarif")
_OPTIONAL_EXPORTS = ("coverage", "ai_usage", "agent_activity", "run_history")
_REPORT_SECTIONS = ("configuration", "scope", "coverage", "summary", "run_quality", "finding_correlations",
                    "environment", "overall_pipeline_status")


# --------------------------------------------------------------------------- #
# stage: ai_final_review
# --------------------------------------------------------------------------- #
def build_final_review_quality(payload: dict[str, Any]) -> dict[str, Any]:
    s = _as_dict(payload.get("summary"))
    state = str(payload.get("status") or "unknown")
    error = str(payload.get("error") or "")
    total, reviewed = _int(s.get("findings_total")), _int(s.get("findings_reviewed"))
    findings = _dicts(payload.get("findings"))
    verdicts = Counter(str(f.get("final_verdict") or "unknown") for f in findings)
    reruns = _dicts(payload.get("rerun_requests"))
    outcomes = Counter(str(r.get("outcome") or "unknown") for r in reruns)
    rejected = len(_as_list(payload.get("rejected_requests")))
    refused = outcomes.get("denied", 0) + rejected
    has_digest = bool(payload.get("final_digest_sha256")) and bool(payload.get("digest_path"))
    healthy = state not in {"stage_error", "error", "failed"} and not error
    disabled = state in {"disabled", "skipped", "not_configured"}
    block: dict[str, Any] = {
        "state": state, "error": error[:200], "model_calls": _int(s.get("model_calls")),
        "findings_total": total, "findings_reviewed": reviewed,
        "review_coverage_ratio": _ratio(reviewed, total, empty=1.0 if healthy else 0.0),
        "final_verdicts": dict(verdicts),
        "confirmed_ratio": _ratio(verdicts.get("confirmed", 0), len(findings), empty=0.0),
        "low_confidence_ratio": _ratio(verdicts.get("low_confidence", 0), len(findings), empty=0.0),
        "filtered_to_audit_ratio": _ratio(verdicts.get("no_signal", 0), len(findings), empty=0.0),
        "findings_with_final_confidence": sum(1 for f in findings if f.get("ai_final_confidence") is not None),
        "root_cause_groups": len(_as_list(payload.get("root_cause_groups"))),
        "rerun_requests": len(reruns), "rerun_outcomes": dict(outcomes), "rejected_requests": rejected,
        "reruns_pending_approval": outcomes.get("pending_approval", 0),
        "digest_recorded": has_digest,
    }
    state_score = 0.5 if disabled else (1.0 if healthy else 0.0)
    rerun_health = 1.0 if not (reruns or rejected) else max(0.0, 1 - refused / (len(reruns) + rejected))
    score = 30 * state_score + 30 * block["review_coverage_ratio"] + 15 * (1 if has_digest else 0) + 25 * rerun_health
    return _finish(block, score, "30% review ran without error (half if disabled) + 30% findings reviewed + 15% evidence digest hash recorded + 25% rerun requests accepted by policy")


# --------------------------------------------------------------------------- #
# stage: consolidated_reporting
# --------------------------------------------------------------------------- #
def build_report_quality(payload: dict[str, Any]) -> dict[str, Any]:
    cfg = _as_dict(payload.get("configuration"))
    scope = _as_dict(payload.get("scope"))
    cov = _as_dict(payload.get("coverage"))
    summary = _as_dict(payload.get("summary"))
    rq = _as_dict(payload.get("run_quality"))
    present = [k for k in _REPORT_SECTIONS if payload.get(k) not in (None, "", {})]
    warnings = _as_list(payload.get("report_warnings"))
    skipped = _as_list(cov.get("skipped_checks"))
    gaps = _as_list(cov.get("coverage_gaps"))
    stages = _dicts(cov.get("stages"))
    stage_states = Counter(str(r.get("status") or "unknown").upper() for r in stages)
    endpoints, reachable = _int(cov.get("total_endpoints")), _int(cov.get("reachable_endpoints"))
    provenance = _as_dict(payload.get("evidence_provenance"))
    durability = _as_dict(payload.get("durability_health"))
    correlation_ok = not _as_dict(payload.get("finding_correlations")).get("error")
    enrichment = [correlation_ok, provenance.get("status") != "unavailable", durability.get("status") != "unknown"]
    provenance_ok = [bool(cfg.get("config_hash")), bool(scope.get("fingerprint") or cfg.get("scope_fingerprint")),
                     bool(cfg.get("snapshot_available"))]
    block: dict[str, Any] = {
        "sections_present": present, "section_completeness_ratio": _ratio(len(present), len(_REPORT_SECTIONS)),
        "report_warning_count": len(warnings), "report_warnings": [str(w)[:160] for w in warnings[:10]],
        "scan_provenance": {"config_hash": provenance_ok[0], "scope_fingerprint": provenance_ok[1],
                            "config_snapshot": provenance_ok[2]},
        "pipeline_status": payload.get("overall_pipeline_status"), "stage_status_counts": dict(stage_states),
        "total_endpoints": endpoints, "reachable_ratio": _ratio(reachable, endpoints, empty=0.0),
        "unprobed_endpoints": _int(cov.get("unprobed_endpoints")),
        "skipped_checks_disclosed": len(skipped), "coverage_gaps_disclosed": len(gaps),
        "request_failures": _int(cov.get("request_failures_count")),
        "confirmed_count": _int(summary.get("confirmed_count")),
        "review_queue_count": _int(summary.get("review_queue_count")),
        "run_quality_score": rq.get("score"), "run_quality_measured": rq.get("score") is not None,
        "enrichment_healthy": {"correlations": enrichment[0], "evidence_provenance": enrichment[1],
                               "durability": enrichment[2]},
    }
    score = (30 * block["section_completeness_ratio"] + 20 * sum(provenance_ok) / 3
             + 20 * max(0.0, 1 - 0.1 * len(warnings)) + 15 * sum(enrichment) / 3
             + 15 * (1 if block["run_quality_measured"] else 0))
    return _finish(block, score, "30% report sections present + 20% config/scope provenance recorded + 20% no report warnings + 15% optional enrichment healthy + 15% run-quality score measured")


# --------------------------------------------------------------------------- #
# stage: report_export_history
# --------------------------------------------------------------------------- #
def build_export_quality(payload: dict[str, Any]) -> dict[str, Any]:
    exports = _dicts(payload.get("exports"))
    names = [str(e.get("name")) for e in exports]
    notes = [str(x) for x in _as_list(payload.get("skipped"))]
    not_produced = Counter(n.split(":", 1)[0] for n in notes)
    no_baseline = any(n.startswith("run_comparison: no baseline") for n in notes)
    failures = [n for n in notes if not n.startswith("run_comparison: no baseline")]
    required_ok = [n for n in _REQUIRED_EXPORTS if n in names]
    optional_ok = [n for n in _OPTIONAL_EXPORTS if n in names]
    order = [n for n in names if n in _REQUIRED_EXPORTS]
    expected_order = [n for n in _REQUIRED_EXPORTS if n in order]
    block: dict[str, Any] = {
        "exports": names, "export_count": len(names),
        "required_formats_produced": required_ok,
        "required_formats_missing": [n for n in _REQUIRED_EXPORTS if n not in names],
        "required_ratio": _ratio(len(required_ok), len(_REQUIRED_EXPORTS)),
        "optional_exports_produced": optional_ok, "optional_ratio": _ratio(len(optional_ok), len(_OPTIONAL_EXPORTS)),
        "baseline_comparison_available": "run_comparison" in names, "no_baseline_supplied": no_baseline,
        "export_order_correct": order == expected_order,
        "not_produced_by_item": dict(not_produced), "failure_notes": [f[:200] for f in failures[:15]],
    }
    score = (40 * block["required_ratio"] + 25 * block["optional_ratio"]
             + 20 * (1 if block["export_order_correct"] else 0) + 15 * max(0.0, 1 - 0.34 * len(failures)))
    return _finish(block, score, "40% HTML/PDF/SARIF produced + 25% optional exports (coverage, usage, activity, history) + 20% required export order kept + 15% no export failures (a missing baseline is not a failure)")


def attach_quality(payload: dict[str, Any], builder: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
    """Add ``payload['quality']``; never raises and never alters other keys."""
    try:
        payload["quality"] = builder(payload)
    except Exception as exc:  # quality is advisory; a bug here must not break a stage
        logger.debug("quality block skipped", exc_info=True)
        payload["quality"] = {"available": False, "reason": type(exc).__name__}
    return payload


__all__ = [
    "QUALITY_VERSION", "attach_quality",
    "build_agent_quality",
    "build_api_quality",
    "build_auth_quality",
    "build_authz_quality",
    "build_browser_quality",
    "build_correlation_quality",
    "build_credential_quality",
    "build_directory_quality",
    "build_dns_quality",
    "build_domain_quality",
    "build_export_quality",
    "build_final_review_quality",
    "build_http_quality",
    "build_js_quality",
    "build_logic_quality",
    "build_metasploit_quality",
    "build_network_quality",
    "build_nuclei_quality",
    "build_packet_quality",
    "build_redirect_quality",
    "build_remediation_quality",
    "build_report_quality",
    "build_security_review_quality",
    "build_source_quality",
    "build_threat_model_quality",
    "build_tls_quality",
    "build_triage_quality",
    "build_verification_quality",
]

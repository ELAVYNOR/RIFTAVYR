"""Normalize, merge and find "only the new ones" (Step 6).

* Per-tool parsers turn raw output into candidate items; malformed lines are REPORTED, never
  silently accepted or dropped.
* Identity is stage-specific (hostname, URL, template+target, endpoint+identity pair ...).
  There is no universal string dedupe, and distinct evidence sharing a target is kept.
* ``CumulativeStore`` keeps the whole history of a stage. New = current - ALL previous
  (not just the last round), so 100 + 5 new = 105 and only the 5 are investigated next.
* Provenance: the same item from two tools is one record listing both sources and rounds.
* Output is deterministic (sorted, no timestamps) so its fingerprint is stable.
No subprocess, no network, no second artifact system: it persists through workspace.write_json_atomic.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit, urlunsplit

SCHEMA_VERSION = 1
MAX_MALFORMED_KEPT = 200
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


# ------------------------------------------------------------------------------------------
# Normalizers
# ------------------------------------------------------------------------------------------
def normalize_host(value: Any) -> str | None:
    """Lowercase, strip wildcard/scheme/port/path and trailing dots; None if not a hostname."""
    if not isinstance(value, str):
        return None
    v = value.strip().lower()
    if v.startswith("*."):
        v = v[2:]
    if "://" in v:
        v = urlsplit(v).hostname or ""
    else:
        v = v.split("/", 1)[0].rsplit(":", 1)[0] if v.count(":") == 1 else v.split("/", 1)[0]
    v = v.strip().rstrip(".")
    if _IPV4_RE.match(v):
        return v if all(0 <= int(p) <= 255 for p in v.split(".")) else None
    return v if _HOST_RE.match(v) else None


def normalize_url(value: Any) -> str | None:
    """Canonical URL: lowercase scheme/host, default port removed, fragment dropped, '//' collapsed."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not re.match(r"^https?://", v, re.IGNORECASE):
        return None
    try:
        p = urlsplit(v)
        host = normalize_host(p.hostname or "")
        port = p.port
    except ValueError:
        return None
    if not host:
        return None
    scheme = p.scheme.lower()
    netloc = host if port in (None, 80 if scheme == "http" else 443) else f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", p.path or "/")
    return urlunsplit((scheme, netloc, path, p.query, ""))


# ------------------------------------------------------------------------------------------
# Items, identities
# ------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Item:
    kind: str
    identity: str
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ParseResult:
    items: list[Item] = field(default_factory=list)
    malformed: list[dict[str, str]] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.malformed:
            return "partial" if self.items else "failed"
        return "complete" if self.items else "empty"

    @property
    def complete(self) -> bool:
        return not self.malformed


def _normalize_network_host(value: Any) -> str | None:
    host = normalize_host(value)
    if host:
        return host
    if isinstance(value, str):
        try:
            return ipaddress.ip_address(value.strip()).compressed.lower()
        except ValueError:
            return None
    return None


def _valid_port(value: Any, default: int | None = None) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        port = int(value if value not in (None, "") else default)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


IDENTITY: dict[str, Callable[[dict[str, Any]], str | None]] = {
    "subdomain": lambda d: normalize_host(d.get("host")),
    "directory": lambda d: normalize_url(d.get("url")),
    "http_probe": lambda d: normalize_url(d.get("url")),
    "nuclei": lambda d: (
        f"{str(d['template_id']).lower()}|{normalize_url(d.get('matched_at')) or normalize_host(d.get('matched_at'))}"
        if d.get("template_id") and (normalize_url(d.get("matched_at")) or normalize_host(d.get("matched_at"))) else None),
    "authorization": lambda d: (
        f"{str(d['method']).upper()} {normalize_url(d.get('endpoint')) or d.get('endpoint')}"
        f"|{d['identity_a']}>{d['identity_b']}"
        if d.get("method") and d.get("endpoint") and d.get("identity_a") and d.get("identity_b") else None),
    "dns_record": lambda d: (
        f"{_normalize_network_host(d.get('name') or d.get('host'))}|"
        f"{str(d.get('record_type') or d.get('type') or 'A').upper()}|"
        f"{str(d.get('value') or '').strip().lower()}"
        if _normalize_network_host(d.get("name") or d.get("host")) and d.get("value") else None),
    "service": lambda d: (
        f"{_normalize_network_host(d.get('host'))}:{_valid_port(d.get('port'))}/"
        f"{str(d.get('protocol') or 'tcp').lower()}"
        if _normalize_network_host(d.get("host")) and _valid_port(d.get("port")) else None),
    "api_endpoint": lambda d: (
        f"{str(d.get('method') or 'GET').upper()} "
        f"{normalize_url(d.get('url') or d.get('endpoint'))}"
        if normalize_url(d.get("url") or d.get("endpoint")) else None),
    "api_parameter": lambda d: (
        f"{str(d.get('method') or 'GET').upper()} "
        f"{normalize_url(d.get('url') or d.get('endpoint'))}|"
        f"{str(d.get('parameter') or '').lower()}|{str(d.get('location') or 'query').lower()}"
        if normalize_url(d.get("url") or d.get("endpoint")) and d.get("parameter") else None),
    "tls_finding": lambda d: (
        f"{_normalize_network_host(d.get('host'))}:{_valid_port(d.get('port'), 443)}|"
        f"{str(d.get('test_id') or d.get('id') or d.get('finding') or '').lower()}"
        if _normalize_network_host(d.get("host")) and _valid_port(d.get("port"), 443)
        and (d.get("test_id") or d.get("id") or d.get("finding")) else None),
    "vulnerability": lambda d: (
        f"{str(d.get('rule_id') or d.get('template_id') or d.get('title') or 'unknown').lower()}|"
        f"{normalize_url(d.get('target') or d.get('url'))}|"
        f"{str(d.get('parameter') or '').lower()}|{str(d.get('method') or '').upper()}"
        if normalize_url(d.get("target") or d.get("url")) else None),
    "redirect_target": lambda d: (
        f"{normalize_url(d.get('source_url'))}|{normalize_url(d.get('target_url'))}|"
        f"{int(d.get('status') or 0)}"
        if normalize_url(d.get("source_url")) and normalize_url(d.get("target_url")) else None),
    "redirect_chain": lambda d: (
        " -> ".join(normalize_url(url) or "" for url in d.get("chain", []))
        if isinstance(d.get("chain"), list) and len(d["chain"]) >= 2
        and all(normalize_url(url) for url in d["chain"]) else None),
    "business_logic": lambda d: (
        f"{str(d.get('workflow_id') or d.get('hypothesis_id') or '').lower()}|"
        f"{str(d.get('action') or '').lower()}|{str(d.get('actor') or '').lower()}|"
        f"{str(d.get('object_id') or '').lower()}|{str(d.get('invariant') or '').lower()}"
        if (d.get("workflow_id") or d.get("hypothesis_id")) else None),
    "verification_evidence": lambda d: (
        f"{str(d.get('finding_id') or '').lower()}|{str(d.get('verifier') or '').lower()}|"
        f"{str(d.get('evidence_type') or '').lower()}|"
        f"{normalize_url(d.get('target')) or str(d.get('target') or '').lower()}"
        if d.get("finding_id") and d.get("evidence_type") else None),
    "threat_hypothesis": lambda d: (
        f"{str(d.get('hypothesis_id') or '').lower()}|"
        f"{normalize_url(d.get('target')) or str(d.get('target') or '').lower()}"
        if d.get("hypothesis_id") else None),
    "source_runtime_correlation": lambda d: (
        f"{str(d.get('source_file') or '').lower()}|{str(d.get('symbol') or '').lower()}|"
        f"{normalize_url(d.get('endpoint')) or str(d.get('endpoint') or '').lower()}|"
        f"{str(d.get('relation') or '').lower()}"
        if d.get("source_file") and d.get("endpoint") else None),
    "security_header": lambda d: (
        f"{normalize_url(d.get('target'))}|{str(d.get('header') or '').lower()}|"
        f"{str(d.get('finding') or d.get('status') or '').lower()}"
        if normalize_url(d.get("target")) and d.get("header") else None),
    "configuration_finding": lambda d: (
        f"{str(d.get('rule_id') or '').lower()}|{str(d.get('config_path') or '').lower()}|"
        f"{str(d.get('resource') or '').lower()}"
        if d.get("rule_id") and d.get("config_path") else None),
}


def make_item(kind: str, data: dict[str, Any]) -> Item | None:
    fn = IDENTITY.get(kind)
    if fn is None:
        raise KeyError(f"no identity rule for kind {kind!r}")
    clean = dict(data)
    if kind in {"subdomain", "service", "dns_record", "tls_finding"}:
        host_key = "host" if "host" in clean else "name"
        if clean.get(host_key):
            normalized = _normalize_network_host(clean.get(host_key))
            if normalized:
                clean[host_key] = normalized
    if kind in {"directory", "http_probe", "api_endpoint", "api_parameter"}:
        url_key = "url" if clean.get("url") else "endpoint"
        if clean.get(url_key):
            normalized = normalize_url(clean.get(url_key))
            if normalized:
                clean[url_key] = normalized
    identity = fn(clean)
    if not identity:
        return None
    if kind == "subdomain":
        clean["host"] = identity
    return Item(kind, identity, clean)


# ------------------------------------------------------------------------------------------
# Parsers (one per tool output format)
# ------------------------------------------------------------------------------------------
def _json_line(line: str) -> dict[str, Any] | None:
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _bad(res: ParseResult, line: str, reason: str) -> None:
    res.malformed.append({"line": line[:200], "reason": reason})


def parse_subdomains(stdout: str) -> ParseResult:
    """Plain lines, JSON lines (subfinder/amass/findomain) and BBOT DNS_NAME events."""
    res = ParseResult()
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        value: Any
        if line.startswith("{"):
            obj = _json_line(line)
            if obj is None:
                _bad(res, line, "invalid json"); continue  # noqa: E702
            if "type" in obj:
                if str(obj["type"]).upper() != "DNS_NAME":
                    continue  # other BBOT events are not subdomains; not an error
                data = obj.get("data")
                value = (data.get("host") or data.get("hostname") or data.get("name")) \
                    if isinstance(data, dict) else data
            else:
                value = obj.get("host") or obj.get("hostname") or obj.get("domain") or obj.get("name")
        else:
            value = line.split()[0]
        item = make_item("subdomain", {"host": value})
        if item is None:
            _bad(res, line, "not a valid hostname")
        else:
            res.items.append(item)
    return res


def parse_crtsh(stdout: str) -> ParseResult:
    """Parse crt.sh's JSON array and normalize each certificate name_value."""
    res = ParseResult()
    text = (stdout or "").strip()
    if not text:
        return res
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        _bad(res, text[:200], "invalid crt.sh JSON")
        return res
    if not isinstance(payload, list):
        _bad(res, text[:200], "crt.sh JSON must be an array")
        return res

    seen: set[str] = set()
    for row in payload:
        if not isinstance(row, dict) or not isinstance(row.get("name_value"), str):
            _bad(res, json.dumps(row, ensure_ascii=True)[:200], "missing crt.sh name_value")
            continue
        for raw_host in row["name_value"].splitlines():
            host = raw_host.strip()
            if not host:
                continue
            item = make_item("subdomain", {"host": host})
            if item is None:
                _bad(res, host, "not a valid hostname")
            elif item.identity not in seen:
                seen.add(item.identity)
                res.items.append(item)
    return res


def parse_urls(stdout: str, kind: str = "directory") -> ParseResult:
    """Plain URLs (katana/gau/waybackurls), JSON lines with url/endpoint, ffuf/dirsearch rows."""
    res = ParseResult()
    text = (stdout or "").strip()
    if text.startswith("{") and "\n" not in text:  # single ffuf-style JSON document
        obj = _json_line(text)
        if obj is not None and isinstance(obj.get("results"), list):
            for row in obj["results"]:
                url = row.get("url") if isinstance(row, dict) else None
                item = make_item(kind, {"url": url, "status": row.get("status") if isinstance(row, dict) else None})
                if item: res.items.append(item)  # noqa: E701
                else: _bad(res, json.dumps(row)[:200], "missing/invalid url")  # noqa: E701
            return res
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        data: dict[str, Any]
        if line.startswith("{"):
            obj = _json_line(line)
            if obj is None:
                _bad(res, line, "invalid json"); continue  # noqa: E702
            req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
            data = {"url": obj.get("url") or obj.get("endpoint") or req.get("endpoint"),
                    "status": obj.get("status") or obj.get("status_code")}
        else:
            m = re.search(r"https?://\S+", line)
            data = {"url": m.group(0) if m else None}
            st = re.match(r"^(\d{3})\b", line)
            if st: data["status"] = int(st.group(1))  # noqa: E701
        item = make_item(kind, data)
        if item is None:
            _bad(res, line, "not a valid http(s) URL")
        else:
            res.items.append(item)
    return res


def parse_httpx(stdout: str) -> ParseResult:
    res = ParseResult()
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        obj = _json_line(line)
        if obj is None:
            _bad(res, line, "invalid json"); continue  # noqa: E702
        data = {"url": obj.get("url"), "status": obj.get("status_code"), "title": obj.get("title"),
                "tech": sorted(obj.get("tech") or []), "webserver": obj.get("webserver")}
        item = make_item("http_probe", data)
        if item is None: _bad(res, line, "missing/invalid url")  # noqa: E701
        else: res.items.append(item)  # noqa: E701
    return res


def parse_nuclei(stdout: str) -> ParseResult:
    """Identity = template + target, so two templates on one URL are two findings."""
    res = ParseResult()
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        obj = _json_line(line)
        if obj is None:
            _bad(res, line, "invalid json"); continue  # noqa: E702
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        data = {"template_id": obj.get("template-id") or obj.get("template_id"),
                "matched_at": obj.get("matched-at") or obj.get("matched_at") or obj.get("host"),
                "severity": info.get("severity"), "name": info.get("name")}
        item = make_item("nuclei", data)
        if item is None: _bad(res, line, "missing template id or target")  # noqa: E701
        else: res.items.append(item)  # noqa: E701
    return res



def _json_document(text: str) -> Any | None:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def parse_naabu(stdout: str) -> ParseResult:
    res = ParseResult()
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = _json_line(line)
        if obj is None:
            _bad(res, line, "invalid naabu json")
            continue
        item = make_item("service", {"host": obj.get("host") or obj.get("ip") or obj.get("hostname"),
                                     "port": obj.get("port"),
                                     "protocol": obj.get("protocol") or "tcp", "source": "naabu"})
        if item is None:
            _bad(res, line, "missing or invalid host/port")
        else:
            res.items.append(item)
    return res


def parse_nmap(stdout: str) -> ParseResult:
    res = ParseResult()
    if not (stdout or "").strip():
        return res
    try:
        root = ET.fromstring(stdout)  # noqa: S314
    except ET.ParseError as exc:
        _bad(res, (stdout or "")[:200], f"invalid nmap xml: {exc}")
        return res
    for host_node in root.findall(".//host"):
        address = next((node.get("addr") for node in host_node.findall("address")
                        if node.get("addrtype") in {"ipv4", "ipv6"}), None)
        if not address:
            continue
        for port_node in host_node.findall("./ports/port"):
            state = port_node.find("state")
            if state is None or state.get("state") != "open":
                continue
            service_node = port_node.find("service")
            item = make_item("service", {
                "host": address, "port": port_node.get("portid"),
                "protocol": port_node.get("protocol") or "tcp",
                "service": service_node.get("name") if service_node is not None else None,
                "product": service_node.get("product") if service_node is not None else None,
                "version": service_node.get("version") if service_node is not None else None,
                "source": "nmap",
            })
            if item is None:
                _bad(res, ET.tostring(port_node, encoding="unicode")[:200], "invalid nmap port")
            else:
                res.items.append(item)
    return res


def parse_arjun(stdout: str) -> ParseResult:
    res = ParseResult()
    text = (stdout or "").strip()
    if not text:
        return res
    # Arjun 2.x writes human-readable progress even when -oJ is requested.
    # A clean zero-result scan is a successful empty result, not malformed JSON.
    clean_text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    if re.search(
        r"(?im)^\s*(?:\[!\]\s*)?(?:no\s+(?:query\s+)?parameters?\s+(?:were\s+)?(?:found|discovered)|"
        r"no\s+parameters?\s+to\s+test)\.?(?:\s+\d+/\d+)?\s*$",
        clean_text,
    ) or re.search(r"(?im)^\s*\[-\]\s*Skipped\s+.+\s+due to errors\s*$", clean_text):
        return res
    doc = _json_document(text)
    if doc is None:
        rows = [_json_line(line.strip()) for line in text.splitlines() if line.strip()]
        if not rows or any(row is None for row in rows):
            _bad(res, text[:200], "invalid arjun json")
            return res
        doc = rows
    for record in (doc if isinstance(doc, list) else [doc]):
        if not isinstance(record, dict):
            _bad(res, json.dumps(record)[:200], "arjun row is not an object")
            continue
        # Arjun 2.x -oJ writes { "https://example.com/path": { "params": [...], "method": "GET" } }
        if (
            "url" not in record
            and "endpoint" not in record
            and "target" not in record
            and record
            and all(isinstance(k, str) and k.startswith(("http://", "https://")) for k in record)
        ):
            expanded = []
            for key_url, payload in record.items():
                if isinstance(payload, dict):
                    expanded.append({"url": key_url, **payload})
                elif isinstance(payload, list):
                    expanded.append({"url": key_url, "params": payload})
            records_to_parse = expanded
        else:
            records_to_parse = [record]

        for entry in records_to_parse:
            url = entry.get("url") or entry.get("endpoint") or entry.get("target")
            params = entry.get("params") or entry.get("parameters") or entry.get("found_params") or []
            if isinstance(params, dict):
                params = list(params)
            if isinstance(params, str):
                params = [p.strip() for p in re.split(r"[,\s]+", params) if p.strip()]
            if not isinstance(params, list):
                _bad(res, json.dumps(entry)[:200], "arjun parameters must be a list")
                continue
            for param in params:
                name = param.get("name") if isinstance(param, dict) else param
                location = param.get("location", "query") if isinstance(param, dict) else "query"
                item = make_item("api_parameter", {"url": url, "parameter": name,
                                                   "location": location, "method": entry.get("method", "GET"),
                                                   "source": "arjun"})
                if item is None:
                    _bad(res, json.dumps({"url": url, "parameter": param})[:200],
                         "missing endpoint or parameter")
                else:
                    res.items.append(item)
    return res


def parse_whatweb(stdout: str) -> ParseResult:
    res = ParseResult()
    text = (stdout or "").strip()
    if not text:
        return res
    doc = _json_document(text)
    if doc is None:
        rows = [_json_line(line.strip()) for line in text.splitlines() if line.strip()]
        if not rows or any(row is None for row in rows):
            _bad(res, text[:200], "invalid whatweb json")
            return res
        doc = rows
    for row in (doc if isinstance(doc, list) else [doc]):
        if not isinstance(row, dict):
            _bad(res, json.dumps(row)[:200], "whatweb row is not an object")
            continue
        plugins = row.get("plugins") if isinstance(row.get("plugins"), dict) else {}
        item = make_item("http_probe", {
            "url": row.get("target") or row.get("url"),
            "status": row.get("http_status") or row.get("status"),
            "title": row.get("title"), "tech": sorted(str(name) for name in plugins),
            "plugins": plugins, "source": "whatweb",
        })
        if item is None:
            _bad(res, json.dumps(row)[:200], "missing whatweb target")
        else:
            res.items.append(item)
    return res


def parse_testssl(stdout: str) -> ParseResult:
    res = ParseResult()
    text = (stdout or "").strip()
    if not text:
        return res
    doc = _json_document(text)
    if doc is None:
        rows = [_json_line(line.strip()) for line in text.splitlines() if line.strip()]
        if not rows or any(row is None for row in rows):
            _bad(res, text[:200], "invalid testssl json")
            return res
        doc = rows
    for row in (doc if isinstance(doc, list) else [doc]):
        if not isinstance(row, dict):
            continue
        host = row.get("fqdn") or row.get("hostname") or row.get("ip") or row.get("host")
        test_id = row.get("id") or row.get("test_id") or row.get("severity_local")
        finding = row.get("finding") or row.get("severity") or row.get("status")
        if not test_id and finding:
            test_id = str(finding)
        item = make_item("tls_finding", {
            "host": host, "port": row.get("port") or 443, "test_id": test_id,
            "severity": row.get("severity") or row.get("severity_local"),
            "finding": finding, "cve": row.get("cve"), "ip": row.get("ip"),
            "source": "testssl.sh",
        })
        if item is None:
            if host and (row.get("id") or row.get("test_id")):
                _bad(res, json.dumps(row)[:200], "invalid testssl finding")
        else:
            res.items.append(item)
    return res


def parse_sqlmap(stdout: str, target: str | None = None) -> ParseResult:
    res = ParseResult()
    text = stdout or ""
    if not text.strip():
        return res
    url_match = re.search(r"(?:target URL|URL)\s*:\s*(https?://\S+)", text, re.IGNORECASE)
    target = url_match.group(1).rstrip(".,)") if url_match else target
    blocks = re.split(r"(?=^\s*Parameter:\s*)", text, flags=re.MULTILINE | re.IGNORECASE)
    for block in blocks:
        parameter = re.search(r"^\s*Parameter:\s*(.*?)\s*\((GET|POST|COOKIE|HEADER|URI)\)",
                              block, re.MULTILINE | re.IGNORECASE)
        technique = re.search(r"^\s*Type:\s*(.+)$", block, re.MULTILINE | re.IGNORECASE)
        title = re.search(r"^\s*Title:\s*(.+)$", block, re.MULTILINE | re.IGNORECASE)
        if not parameter or not (technique or title):
            continue
        item = make_item("vulnerability", {
            "target": target, "parameter": parameter.group(1).strip(),
            "method": parameter.group(2).upper(), "rule_id": "sqlmap-injection",
            "title": title.group(1).strip() if title else "SQL injection",
            "technique": technique.group(1).strip() if technique else None,
            "evidence": block, "source": "sqlmap",
        })
        if item is None:
            _bad(res, block[:200], "SQLmap injection point lacks target URL")
        else:
            res.items.append(item)
    return res


PARSERS: dict[str, Callable[[str], ParseResult]] = {
    "subfinder": parse_subdomains, "amass": parse_subdomains, "amass-db": parse_subdomains, "assetfinder": parse_subdomains,
    "bbot": parse_subdomains, "findomain": parse_subdomains,
    "crtsh": parse_crtsh,
    "ffuf": parse_urls, "dirsearch": parse_urls, "feroxbuster": parse_urls, "katana": parse_urls,
    "gau": parse_urls, "waybackurls": parse_urls,
    "httpx": parse_httpx, "nuclei": parse_nuclei,
    "naabu": parse_naabu, "nmap": parse_nmap, "arjun": parse_arjun,
    "whatweb": parse_whatweb, "testssl.sh": parse_testssl, "sqlmap": parse_sqlmap,
}

# Tool -> normalized item kind. Kept beside parsers so registry drift is detectable.
TOOL_OUTPUT_KINDS: dict[str, str] = {
    "subfinder": "subdomain", "amass": "subdomain", "amass-db": "subdomain", "assetfinder": "subdomain",
    "bbot": "subdomain", "findomain": "subdomain", "crtsh": "subdomain",
    "ffuf": "directory", "dirsearch": "directory", "feroxbuster": "directory",
    "katana": "directory", "gau": "directory", "waybackurls": "directory",
    "httpx": "http_probe", "whatweb": "http_probe", "nuclei": "nuclei",
    "sqlmap": "vulnerability", "nmap": "service", "naabu": "service",
    "arjun": "api_parameter", "testssl.sh": "tls_finding",
}


_FQDN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.IGNORECASE,
)


def parse_host_tokens(stdout: str) -> ParseResult:
    """Extract hostnames from dnsrecon and theHarvester output without retaining raw lines."""
    result = ParseResult()
    seen: set[str] = set()
    for raw in (stdout or "").splitlines():
        for host in _FQDN_RE.findall(raw):
            normalized = normalize_host(host)
            if normalized is None or normalized in seen:
                continue
            seen.add(normalized)
            item = make_item("subdomain", {"host": normalized})
            if item is not None:
                result.items.append(item)
    return result


def _parse_text_findings(tool: str) -> Callable[[str], ParseResult]:
    """Fingerprint non-empty output lines, avoiding persistence of secrets or raw responses."""
    def parse(stdout: str) -> ParseResult:
        result = ParseResult()
        for raw in (stdout or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            fingerprint = hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()
            item = make_item("configuration_finding", {
                "rule_id": tool,
                "config_path": f"output-line-sha256:{fingerprint}",
                "resource": tool,
            })
            if item is not None:
                result.items.append(item)
        return result
    return parse


PARSERS.update({
    "dnsrecon": parse_host_tokens,
    "theharvester": parse_host_tokens,
    "hashcat": _parse_text_findings("hashcat"),
    "hydra": _parse_text_findings("hydra"),
    "john": _parse_text_findings("john"),
    "nikto": _parse_text_findings("nikto"),
    "tcptraceroute": _parse_text_findings("tcptraceroute"),
    "tshark": _parse_text_findings("tshark"),
    "wpscan": _parse_text_findings("wpscan"),
    "zap-baseline.py": _parse_text_findings("zap-baseline.py"),
    "zap-full-scan.py": _parse_text_findings("zap-full-scan.py"),
})
TOOL_OUTPUT_KINDS.update({
    "dnsrecon": "subdomain", "theharvester": "subdomain",
    "hashcat": "configuration_finding", "hydra": "configuration_finding",
    "john": "configuration_finding", "nikto": "configuration_finding",
    "tcptraceroute": "configuration_finding", "tshark": "configuration_finding",
    "wpscan": "configuration_finding", "zap-baseline.py": "configuration_finding",
    "zap-full-scan.py": "configuration_finding",
})


def validate_parser_coverage(tool_specs: Iterable[Any] | None = None) -> list[str]:
    """Return scanner registry/parser mismatches; no parser is inferred or guessed."""
    if tool_specs is None:
        try:
            from security_analyzer.runtime.tool_schemas import default_tool_specs
            tool_specs = default_tool_specs()
        except (ImportError, AttributeError):
            return ["scanner tool registry is unavailable"]
    names = {str(spec.name) for spec in tool_specs}
    errors = []
    for name in sorted(names - set(PARSERS)):
        errors.append(f"{name}: missing output parser")
    for name in sorted(set(PARSERS) - names):
        errors.append(f"{name}: parser has no registered scanner")
    for name in sorted(names & set(PARSERS)):
        if name not in TOOL_OUTPUT_KINDS:
            errors.append(f"{name}: parser has no declared output kind")
        elif TOOL_OUTPUT_KINDS[name] not in IDENTITY:
            errors.append(f"{name}: unknown output kind {TOOL_OUTPUT_KINDS[name]!r}")
    return errors



def parse_tool_output(tool: str, stdout: str, *, target: str | None = None) -> ParseResult:
    parser = PARSERS.get(tool)
    if parser is None:
        raise KeyError(f"no parser registered for {tool!r}")
    if tool == "sqlmap":
        result = parse_sqlmap(stdout, target=target)
    else:
        result = parser(stdout)
    expected_kind = TOOL_OUTPUT_KINDS.get(tool)
    unexpected = sorted({item.kind for item in result.items} - ({expected_kind} if expected_kind else set()))
    if unexpected:
        raise ValueError(f"{tool} parser emitted undeclared finding kind(s): {unexpected}")
    return result


# ------------------------------------------------------------------------------------------
# Cumulative store
# ------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RoundDelta:
    round_no: int
    new: tuple[str, ...]          # identities never seen in ANY earlier round or tool
    duplicate: int                # identities already known (provenance still extended)
    malformed: int
    total_before: int
    total_after: int
    changed: tuple[str, ...] = ()

    @property
    def changed_count(self) -> int:
        return len(self.changed)

    @property
    def new_count(self) -> int:
        return len(self.new)


class CumulativeStore:
    def __init__(self, stage: str, kind: str) -> None:
        if kind not in IDENTITY:
            raise KeyError(f"no identity rule for kind {kind!r}")
        self.stage, self.kind = stage, kind
        self._items: dict[str, dict[str, Any]] = {}
        self._malformed: list[dict[str, Any]] = []
        self._malformed_total = 0
        self._rounds: dict[int, set[str]] = {}

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, identity: str) -> bool:
        return identity in self._items

    def merge(
        self,
        round_no: int,
        tool: str,
        parsed: ParseResult | Iterable[Item],
        *,
        execution: dict[str, Any] | None = None,
    ) -> RoundDelta:
        """Merge one execution while preserving provenance and conflicting evidence."""
        items = parsed.items if isinstance(parsed, ParseResult) else list(parsed)
        malformed = parsed.malformed if isinstance(parsed, ParseResult) else []
        before = len(self._items)
        new: list[str] = []
        changed: list[str] = []
        dup = 0
        seen_this_call: set[str] = set()
        metadata = dict(execution or {})
        source = {
            "tool": tool, "round": int(round_no),
            "execution_id": str(metadata.get("execution_id") or ""),
            "strategy_id": str(metadata.get("strategy_id") or ""),
            "target": str(metadata.get("target") or ""),
            "timestamp": str(metadata.get("timestamp") or ""),
            "raw_digest": str(metadata.get("raw_digest") or ""),
        }
        source = {key: value for key, value in source.items() if value not in ("", None)}
        for item in items:
            if item.kind != self.kind:
                raise ValueError(f"store for {self.kind!r} got a {item.kind!r} item")
            if item.identity in seen_this_call:
                continue
            seen_this_call.add(item.identity)
            rec = self._items.get(item.identity)
            if rec is None:
                self._items[item.identity] = {
                    "identity": item.identity, "data": dict(item.data), "first_round": round_no,
                    "sources": [dict(source)], "evidence_variants": [],
                }
                new.append(item.identity)
                self._rounds.setdefault(round_no, set()).add(item.identity)
                continue
            dup += 1
            if source not in rec["sources"]:
                rec["sources"].append(dict(source))
            data = rec.setdefault("data", {})
            evidence_changed = False
            for key, value in item.data.items():
                old = data.get(key)
                if old in (None, "", []):
                    if value not in (None, "", []):
                        data[key] = value
                        evidence_changed = True
                elif isinstance(old, list) and isinstance(value, list):
                    merged = sorted({json.dumps(v, sort_keys=True, default=str): v for v in old + value}.values(),
                                    key=lambda v: json.dumps(v, sort_keys=True, default=str))
                    if merged != old:
                        data[key] = merged
                        evidence_changed = True
                elif old != value:
                    variant = {"field": key, "value": value, "source": dict(source)}
                    variants = rec.setdefault("evidence_variants", [])
                    if variant not in variants:
                        variants.append(variant)
                        evidence_changed = True
            if evidence_changed:
                changed.append(item.identity)
        for m in malformed:
            self._malformed_total += 1
            if len(self._malformed) < MAX_MALFORMED_KEPT:
                self._malformed.append({**m, "tool": tool, "round": round_no})
        return RoundDelta(round_no, tuple(sorted(new)), dup, len(malformed), before,
                          len(self._items), tuple(sorted(set(changed))))

    def snapshot_identities(self) -> list[str]:
        return sorted(self._items)

    def snapshot_item(self, identity: str) -> dict[str, Any]:
        """Return a defensive copy of one canonical finding record."""
        record = self._items.get(identity)
        if record is None:
            return {}
        copied = json.loads(json.dumps(record, sort_keys=True, default=str))
        copied["kind"] = self.kind
        return copied

    def new_in_round(self, round_no: int) -> tuple[str, ...]:
        return tuple(sorted(self._rounds.get(round_no, ())))

    # -- deterministic output --------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        items = []
        for identity in sorted(self._items):
            rec = self._items[identity]
            items.append({
                **rec,
                "sources": sorted(rec["sources"], key=lambda s: (
                    s.get("round", 0), s.get("tool", ""), s.get("execution_id", ""),
                    s.get("strategy_id", ""), s.get("target", ""))),
                "evidence_variants": sorted(
                    rec.get("evidence_variants", []),
                    key=lambda v: (v.get("field", ""), json.dumps(v.get("value"), sort_keys=True, default=str),
                                   v.get("source", {}).get("tool", ""))),
            })
        return {"schema_version": SCHEMA_VERSION, "stage": self.stage, "kind": self.kind,
                "count": len(items), "items": items,
                "malformed_total": self._malformed_total,
                "malformed": sorted(self._malformed, key=lambda m: (m["round"], m["tool"], m["line"]))}

    def to_json(self) -> str:
        return json.dumps(self.snapshot(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"

    def fingerprint(self) -> str:
        stable_items = []
        for item in self.snapshot()["items"]:
            sources = [{k: v for k, v in source.items() if k != "timestamp"} for source in item["sources"]]
            variants = []
            for variant in item.get("evidence_variants", []):
                source = {k: v for k, v in variant.get("source", {}).items() if k != "timestamp"}
                variants.append({**variant, "source": source})
            stable_items.append((item["identity"], item["data"], sources, variants))
        stable = {"stage": self.stage, "kind": self.kind, "items": stable_items}
        return hashlib.sha256(json.dumps(stable, sort_keys=True, default=str).encode()).hexdigest()

    def save(self, workspace: Any, relative_path: str) -> None:
        workspace.write_json_atomic(relative_path, self.snapshot())

    @classmethod
    def load(cls, workspace: Any, relative_path: str) -> CumulativeStore:
        data = json.loads(workspace.resolve_path(relative_path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported cumulative-store schema")
        if not isinstance(data.get("stage"), str) or not isinstance(data.get("kind"), str):
            raise ValueError("cumulative-store stage/kind is invalid")
        if not isinstance(data.get("items"), list):
            raise ValueError("cumulative-store items must be a list")
        store = cls(data["stage"], data["kind"])
        for rec in data["items"]:
            if not isinstance(rec, dict) or not isinstance(rec.get("identity"), str):
                raise ValueError("cumulative-store item is malformed")
            if not isinstance(rec.get("data"), dict) or not isinstance(rec.get("sources"), list):
                raise ValueError("cumulative-store item data/provenance is malformed")
            identity = rec["identity"]
            store._items[identity] = {
                "identity": identity, "data": dict(rec["data"]),
                "first_round": int(rec.get("first_round", 1)),
                "sources": [dict(source) for source in rec["sources"] if isinstance(source, dict)],
                "evidence_variants": [dict(v) for v in rec.get("evidence_variants", [])
                                      if isinstance(v, dict)],
            }
            store._rounds.setdefault(int(rec.get("first_round", 1)), set()).add(identity)
        malformed = data.get("malformed", [])
        if not isinstance(malformed, list):
            raise ValueError("cumulative-store malformed section is invalid")
        if any(not isinstance(row, dict) or not isinstance(row.get("line"), str)
               or not isinstance(row.get("reason"), str) for row in malformed):
            raise ValueError("cumulative-store malformed entry is invalid")
        store._malformed = [dict(row) for row in malformed]
        store._malformed_total = int(data.get("malformed_total", len(store._malformed)))
        if store._malformed_total < len(store._malformed):
            raise ValueError("cumulative-store malformed counter is inconsistent")
        return store


__all__ = ["CumulativeStore", "IDENTITY", "Item", "PARSERS", "ParseResult", "RoundDelta", "make_item",
            "TOOL_OUTPUT_KINDS", "normalize_host", "normalize_url", "parse_arjun", "parse_httpx",
           "parse_naabu", "parse_nmap", "parse_nuclei", "parse_sqlmap", "parse_subdomains",
           "parse_testssl", "parse_tool_output", "parse_urls", "parse_whatweb",
           "validate_parser_coverage"]

"""Normalize scanner stdout into bounded, provenance-linked observations.

Raw stdout/stderr remain immutable artifacts. Normalized records are advisory
observations only; this module never promotes scanner output to a verified
vulnerability finding.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SCHEMA_VERSION = "1.0"
_MAX_RECORDS = 5000
_MAX_TEXT = 2000
_SECRET_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*bearer\s+|(?:api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|password)\s*[:=]\s*|cookie\s*[:=]\s*)"
    r"[^\s,;]+"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_ENUMERATION_TOOLS = {"amass", "assetfinder", "findomain", "theharvester", "subfinder", "bbot"}
_HOST_TOKEN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$", re.IGNORECASE
)


def _normalize_enumeration_output(tool: str, text: str,
                                  source_artifact: str | None) -> tuple[list[dict[str, Any]], str]:
    records: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(value: Any, source: Any = None, line_no: int = 0) -> None:
        if not isinstance(value, str):
            return
        host = value.strip().lower().rstrip(".")
        if host.startswith("*."):
            host = host[2:]
        if "://" in host:
            host = urlsplit(host).hostname or ""
        else:
            host = host.split("/", 1)[0].split(":", 1)[0]
        if not host or not _HOST_TOKEN_RE.fullmatch(host) or host in seen:
            return
        seen.add(host)
        records.append(_record(tool, line_no, "asset_observation", {
            "host": host, "source": source or tool,
        }, source_artifact))

    parsed_any_json = False
    malformed_json = False
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        document = None
    if isinstance(document, dict):
        json_lines = [(1, document)]
    elif isinstance(document, list):
        json_lines = [(1, row) for row in document if isinstance(row, dict)]
    else:
        json_lines = []
    source_lines = json_lines if json_lines else [
        (line_no, raw) for line_no, raw in enumerate(text.splitlines(), 1)
    ]
    for line_no, raw in source_lines:
        if isinstance(raw, dict):
            parsed_any_json = True
            row = raw
            if tool == "theharvester":
                for key in ("host", "hostname", "domain", "subdomain", "name"):
                    add(row.get(key), row.get("source"), line_no)
                for key in ("hosts", "hostnames", "domains", "subdomains"):
                    values = row.get(key)
                    if isinstance(values, str):
                        values = [values]
                    if isinstance(values, list):
                        for value in values:
                            if isinstance(value, dict):
                                value = value.get("host") or value.get("hostname") or value.get("domain") or value.get("name")
                            add(value, row.get("source"), line_no)
            elif str(row.get("type", "")).upper() == "DNS_NAME":
                value = row.get("data")
                if isinstance(value, dict):
                    value = value.get("host") or value.get("hostname") or value.get("name")
                add(value, row.get("source") or row.get("module"), line_no)
            else:
                add(row.get("host") or row.get("domain") or row.get("name") or row.get("name_value") or row.get("subdomain"),
                    row.get("source"), line_no)
            continue
        line = raw.strip().rstrip(",")
        if not line:
            continue
        if line.startswith(("{", "[")):
            try:
                item = json.loads(line)
                parsed_any_json = True
            except json.JSONDecodeError:
                malformed_json = True
                continue
            rows = item if isinstance(item, list) else [item]
            for row in rows:
                if not isinstance(row, dict):
                    continue
                if tool == "theharvester":
                    for key in ("host", "hostname", "domain", "subdomain", "name"):
                        add(row.get(key), row.get("source"), line_no)
                    for key in ("hosts", "hostnames", "domains", "subdomains"):
                        values = row.get(key)
                        if isinstance(values, str):
                            values = [values]
                        if isinstance(values, list):
                            for value in values:
                                if isinstance(value, dict):
                                    value = value.get("host") or value.get("hostname") or value.get("domain") or value.get("name")
                                add(value, row.get("source"), line_no)
                elif str(row.get("type", "")).upper() == "DNS_NAME":
                    value = row.get("data")
                    if isinstance(value, dict):
                        value = value.get("host") or value.get("hostname") or value.get("name")
                    add(value, row.get("source") or row.get("module"), line_no)
                else:
                    add(row.get("host") or row.get("domain") or row.get("name") or row.get("name_value") or row.get("subdomain"),
                        row.get("source"), line_no)
            continue
        if tool != "theharvester" or ("@" not in line and "://" not in line):
            candidate = line.split()[0].lower().rstrip(".")
            if candidate.startswith("*."):
                candidate = candidate[2:]
            if "://" in candidate:
                candidate = urlsplit(candidate).hostname or ""
            else:
                candidate = candidate.split("/", 1)[0].split(":", 1)[0]
            if not _HOST_TOKEN_RE.fullmatch(candidate):
                malformed_json = True
            else:
                add(candidate, tool, line_no)

    if records:
        return records, "partial" if malformed_json else "parsed"
    if not text.strip():
        return [], "empty"
    return [], "unstructured" if not parsed_any_json or malformed_json else "parsed_empty"


def _safe_url_raw(raw: str) -> str:
    """Keep URL structure and query names while removing query values."""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return raw[:1024]
        host = parsed.hostname
        if not host:
            return raw[:1024]
        netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        query_keys = [(key, "") for key, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        return urlunsplit((
            parsed.scheme, netloc, parsed.path[:1024],
            urlencode(query_keys, doseq=True), "",
        ))[:2048]
    except ValueError:
        return raw[:1024]


def _safe_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", "")
    text = _SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _URL_RE.sub(lambda match: _safe_url_raw(match.group(0)), text)
    return text[:limit]


def _safe_url(value: Any) -> str:
    return _safe_url_raw(str(value)[:4096])


def _json_rows(stdout: str, *, max_records: int | None = _MAX_RECORDS) -> tuple[list[tuple[int, Any]], str]:
    text = stdout.strip()
    if not text:
        return [], "empty"
    try:
        value = json.loads(text)
        if isinstance(value, list):
            rows = value if max_records is None else value[:max_records]
            return [(1, row) for row in rows], "parsed"
        if isinstance(value, dict):
            return [(1, value)], "parsed"
    except json.JSONDecodeError:
        pass

    rows: list[tuple[int, Any]] = []
    malformed = 0
    for line_no, line in enumerate(stdout.splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(value, (dict, list)):
            rows.append((line_no, value))
        if max_records is not None and len(rows) >= max_records:
            break
    if rows:
        return rows, "partial" if malformed else "parsed"
    return [], "unstructured"


def _record(tool: str, line: int, kind: str, values: dict[str, Any],
            source_artifact: str | None) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in values.items():
        if value is None:
            continue
        if key in {"url", "matched_at", "endpoint"}:
            safe[key] = _safe_url(value)
        elif isinstance(value, (bool, int, float)):
            safe[key] = value
        elif isinstance(value, list):
            safe[key] = [_safe_text(item, 256) for item in value[:32]]
        elif isinstance(value, dict):
            safe[key] = _safe_text(json.dumps(value, sort_keys=True), 1000)
        else:
            safe[key] = _safe_text(value)
    result = {
        "record_type": kind,
        "tool": tool,
        "source_line": line,
        "verification_status": "unverified",
        "values": safe,
    }
    if source_artifact:
        result["source_artifact"] = source_artifact
    return result


def _normalize_json_record(tool: str, line: int, item: Any,
                           source_artifact: str | None) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None

    if tool == "nuclei":
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        return _record(tool, line, "vulnerability_candidate", {
            "template_id": item.get("template-id") or item.get("templateID"),
            "name": info.get("name"),
            "severity": info.get("severity"),
            "matched_at": item.get("matched-at") or item.get("matched"),
            "type": item.get("type"),
            "host": item.get("host"),
        }, source_artifact)

    if tool in {"httpx", "whatweb"}:
        plugins = item.get("plugins") if isinstance(item.get("plugins"), dict) else None
        return _record(tool, line, "service_observation", {
            "url": item.get("url") or item.get("target"),
            "status_code": item.get("status_code") or item.get("status"),
            "title": item.get("title"),
            "webserver": item.get("webserver") or item.get("server"),
            "technologies": item.get("tech") or item.get("technologies") or plugins,
            "ip": item.get("host") or item.get("ip"),
        }, source_artifact)

    if tool in {"subfinder", "assetfinder", "amass", "amass-db", "findomain"}:
        return _record(tool, line, "asset_observation", {
            "host": item.get("host") or item.get("domain") or item.get("name"),
            "ip": item.get("ip"),
            "source": item.get("source"),
        }, source_artifact)

    if tool in {"naabu", "nmap"}:
        return _record(tool, line, "service_observation", {
            "host": item.get("host") or item.get("ip"),
            "port": item.get("port"),
            "protocol": item.get("protocol") or item.get("proto"),
            "service": item.get("service") or item.get("name"),
            "state": item.get("state"),
        }, source_artifact)

    if tool == "ffuf":
        rows = item.get("results") if isinstance(item.get("results"), list) else [item]
        # The caller expands FFUF's nested result list below.
        if rows and len(rows) == 1 and rows[0] is item:
            return _record(tool, line, "content_discovery_observation", {
                "url": item.get("url"),
                "status": item.get("status"),
                "length": item.get("length"),
                "words": item.get("words"),
                "lines": item.get("lines"),
            }, source_artifact)
        return None

    if tool in {"katana", "gau", "waybackurls", "feroxbuster", "dirsearch"}:
        return _record(tool, line, "endpoint_observation", {
            "url": item.get("url") or item.get("endpoint") or item.get("input"),
            "method": item.get("method"),
            "status": item.get("status_code") or item.get("status"),
            "source": item.get("source") or tool,
        }, source_artifact)

    if tool == "testssl.sh":
        return _record(tool, line, "tls_observation", {
            "id": item.get("id"),
            "severity": item.get("severity"),
            "finding": item.get("finding") or item.get("finding_text"),
            "ip": item.get("ip"),
            "port": item.get("port"),
        }, source_artifact)

    if tool == "arjun":
        params = item.get("params") or item.get("parameters")
        return _record(tool, line, "parameter_observation", {
            "url": item.get("url") or item.get("target"),
            "parameters": params,
        }, source_artifact)

    if tool == "sqlmap":
        return _record(tool, line, "scanner_observation", {
            "message": item.get("message") or item.get("status"),
            "parameter": item.get("parameter"),
            "technique": item.get("technique"),
        }, source_artifact)

    # Preserve unknown JSON in a bounded, explicitly generic observation.
    return _record(tool, line, "generic_observation", {
        "keys": sorted(str(key)[:80] for key in item)[:64],
    }, source_artifact)


def _normalize_nmap_xml(
    stdout: str, source_artifact: str | None, *, max_records: int | None = _MAX_RECORDS
) -> list[dict[str, Any]]:
    try:
        root = ET.fromstring(stdout)  # noqa: S314
    except ET.ParseError:
        return []
    rows: list[dict[str, Any]] = []
    hosts = root.findall("host")
    if max_records is not None:
        hosts = hosts[:max_records]
    for host in hosts:
        address = next((node.get("addr") for node in host.findall("address")
                        if node.get("addr")), None)
        status_node = host.find("status")
        host_state = status_node.get("state") if status_node is not None else None
        for port in host.findall("./ports/port"):
            state_node, service_node = port.find("state"), port.find("service")
            values = {
                "host": address,
                "host_state": host_state,
                "port": port.get("portid"),
                "protocol": port.get("protocol"),
                "state": state_node.get("state") if state_node is not None else None,
                "service": service_node.get("name") if service_node is not None else None,
                "product": service_node.get("product") if service_node is not None else None,
                "version": service_node.get("version") if service_node is not None else None,
            }
            rows.append(_record("nmap", 0, "service_observation", values, source_artifact))
    return rows


def normalize_scanner_output(
    tool_name: str,
    stdout: str,
    *,
    source_artifact: str | None = None,
    max_records: int | None = _MAX_RECORDS,
) -> dict[str, Any]:
    """Return a redacted normalized view without silently dropping records.

    ``max_records=None`` processes every record in the already byte-bounded raw
    scanner output. A positive integer remains available for legacy callers that
    explicitly request a bounded preview.
    """
    if max_records is not None and (type(max_records) is not int or max_records < 1):
        raise ValueError("max_records must be a positive integer or None")
    tool = _safe_text(tool_name, 64).lower()
    text = stdout if isinstance(stdout, str) else ""
    if tool in _ENUMERATION_TOOLS:
        records, status = _normalize_enumeration_output(tool, text, source_artifact)
        return {
            "schema_version": _SCHEMA_VERSION,
            "tool": tool,
            "parse_status": status,
            "record_count": len(records),
            "records": records,
            "evidence_policy": "candidate_only",
            "verification_required": True,
        }
    if tool == "nmap" and text.lstrip().startswith("<?xml"):
        records = _normalize_nmap_xml(text, source_artifact, max_records=max_records)
        status = "parsed" if records else "unstructured"
    else:
        rows, status = _json_rows(text, max_records=max_records)
        records: list[dict[str, Any]] = []
        for line_no, item in rows:
            if tool == "ffuf" and isinstance(item, dict) and isinstance(item.get("results"), list):
                children = item["results"]
                if max_records is not None:
                    children = children[:max_records - len(records)]
                for child in children:
                    if isinstance(child, dict):
                        records.append(_record(tool, line_no, "content_discovery_observation", {
                            "url": child.get("url"),
                            "status": child.get("status"),
                            "length": child.get("length"),
                            "words": child.get("words"),
                            "lines": child.get("lines"),
                        }, source_artifact))
                continue
            record = _normalize_json_record(tool, line_no, item, source_artifact)
            if record is not None:
                records.append(record)
            if max_records is not None and len(records) >= max_records:
                break

        # For non-JSON tools, retain only bounded, redacted line observations.
        if not records and status == "unstructured" and text.strip():
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            records = [
                _record(tool, index, "text_observation", {"message": line[:_MAX_TEXT]}, source_artifact)
                for index, line in enumerate(
                    lines if max_records is None else lines[:max_records], 1
                )
            ]

    return {
        "schema_version": _SCHEMA_VERSION,
        "tool": tool,
        "parse_status": status,
        "record_count": len(records),
        "records": records if max_records is None else records[:max_records],
        "evidence_policy": "candidate_only",
        "verification_required": True,
    }


__all__ = ["normalize_scanner_output"]

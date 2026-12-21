"""Complete SBOM normalization and dependency-graph construction.

This module deliberately performs parsing only. It never installs packages, resolves
versions over the network, or treats a vulnerable component as proof of runtime impact.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

_MAX_TEXT = 512
_PURL_RE = re.compile(r"^pkg:[a-z0-9.+-]+/[^\s?#]{1,1024}$", re.I)


def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _component_id(ref: str, name: str, version: str, purl: str) -> str:
    material = ref or purl or f"{name}@{version}"
    return "pkg_" + hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:24]


def _cyclonedx(payload: dict[str, Any]) -> tuple[list[dict], list[dict], list[dict], dict]:
    raw_components = payload.get("components", [])
    raw_dependencies = payload.get("dependencies", [])
    raw_vulnerabilities = payload.get("vulnerabilities", [])
    if not isinstance(raw_components, list) or not isinstance(raw_dependencies, list):
        raise ValueError("CycloneDX components and dependencies must be arrays")
    if not isinstance(raw_vulnerabilities, list):
        raw_vulnerabilities = []
    components: list[dict] = []
    refs: dict[str, str] = {}
    for raw in raw_components:
        if not isinstance(raw, dict):
            continue
        name, version = _text(raw.get("name")), _text(raw.get("version"), 256)
        purl = _text(raw.get("purl"), 2048)
        if purl and not _PURL_RE.fullmatch(purl):
            purl = ""
        ref = _text(raw.get("bom-ref"), 2048) or purl or f"{name}@{version}"
        if not name and not purl:
            continue
        cid = _component_id(ref, name, version, purl)
        if ref in refs:
            continue
        refs[ref] = cid
        hashes = []
        for item in (raw.get("hashes") or []):
            if isinstance(item, dict):
                algorithm = _text(item.get("alg"), 32).upper()
                content = _text(item.get("content"), 256)
                if algorithm and content:
                    hashes.append({"algorithm": algorithm, "content": content})
        licenses = []
        for item in (raw.get("licenses") or []):
            if not isinstance(item, dict):
                continue
            lic = item.get("license") if isinstance(item.get("license"), dict) else {}
            identifier = _text(lic.get("id"), 128)
            lic_name = _text(lic.get("name"), 256)
            if identifier or lic_name:
                licenses.append({"id": identifier, "name": lic_name})
        components.append({
            "id": cid, "bom_ref": ref[:2048],
            "type": _text(raw.get("type"), 64) or "library",
            "name": name, "version": version, "purl": purl,
            "scope": _text(raw.get("scope"), 32),
            "hashes": hashes, "licenses": licenses,
        })

    edges: set[tuple[str, str]] = set()
    unresolved = 0
    for raw in raw_dependencies:
        if not isinstance(raw, dict):
            continue
        source = refs.get(_text(raw.get("ref"), 2048))
        if not source:
            unresolved += 1
            continue
        for target_ref in (raw.get("dependsOn") or []):
            target = refs.get(_text(target_ref, 2048))
            if target:
                edges.add((source, target))
            else:
                unresolved += 1

    vulnerabilities: list[dict] = []
    for raw in raw_vulnerabilities:
        if not isinstance(raw, dict):
            continue
        vuln_id = _text(raw.get("id"), 256)
        if not vuln_id:
            continue
        severity = "UNKNOWN"
        for rating in (raw.get("ratings") or []):
            if isinstance(rating, dict) and rating.get("severity"):
                severity = _text(rating["severity"], 32).upper()
                break
        affects = []
        for item in (raw.get("affects") or []):
            if isinstance(item, dict):
                cid = refs.get(_text(item.get("ref"), 2048))
                if cid:
                    affects.append(cid)
        vulnerabilities.append({
            "id": vuln_id, "source": _text((raw.get("source") or {}).get("name"), 128)
            if isinstance(raw.get("source"), dict) else "",
            "severity": severity, "affects": sorted(set(affects)),
            "description": _text(raw.get("description"), 1500),
        })
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    return components, [{"source": a, "target": b} for a, b in sorted(edges)], vulnerabilities, {
        "spec_version": _text(payload.get("specVersion"), 32),
        "serial_number": _text(payload.get("serialNumber"), 128),
        "timestamp": _text(metadata.get("timestamp"), 64),
    }


def _spdx(payload: dict[str, Any]) -> tuple[list[dict], list[dict], list[dict], dict]:
    packages = payload.get("packages", [])
    relationships = payload.get("relationships", [])
    if not isinstance(packages, list) or not isinstance(relationships, list):
        raise ValueError("SPDX packages and relationships must be arrays")
    components, refs = [], {}
    for raw in packages:
        if not isinstance(raw, dict):
            continue
        name = _text(raw.get("name"))
        version = _text(raw.get("versionInfo"), 256)
        ref = _text(raw.get("SPDXID"), 2048)
        if not name or not ref:
            continue
        purl = ""
        for ext in (raw.get("externalRefs") or []):
            if isinstance(ext, dict) and str(ext.get("referenceType", "")).lower() in {
                "purl", "package-url"
            }:
                candidate = _text(ext.get("referenceLocator"), 2048)
                if _PURL_RE.fullmatch(candidate):
                    purl = candidate
                    break
        cid = _component_id(ref, name, version, purl)
        refs[ref] = cid
        components.append({
            "id": cid, "bom_ref": ref, "type": "library",
            "name": name, "version": version, "purl": purl,
            "scope": "", "hashes": [], "licenses": [],
        })
    edges = set()
    for rel in relationships:
        if not isinstance(rel, dict) or str(rel.get("relationshipType", "")).upper() != "DEPENDS_ON":
            continue
        source = refs.get(_text(rel.get("spdxElementId"), 2048))
        target = refs.get(_text(rel.get("relatedSpdxElement"), 2048))
        if source and target:
            edges.add((source, target))
    return components, [{"source": a, "target": b} for a, b in sorted(edges)], [], {
        "spdx_version": _text(payload.get("spdxVersion"), 32),
        "document_namespace": _text(payload.get("documentNamespace"), 512),
    }


def normalize_sbom(payload: Any) -> dict[str, Any]:
    """Normalize CycloneDX or SPDX JSON without arbitrary component/edge quotas."""
    if not isinstance(payload, dict):
        raise ValueError("SBOM root must be a JSON object")
    fmt = _text(payload.get("bomFormat"), 32).lower()
    if fmt == "cyclonedx":
        components, edges, vulnerabilities, metadata = _cyclonedx(payload)
        source_format = "CycloneDX"
    elif payload.get("spdxVersion"):
        components, edges, vulnerabilities, metadata = _spdx(payload)
        source_format = "SPDX"
    else:
        raise ValueError("Unsupported SBOM format")
    return {
        "schema_version": 1, "source_format": source_format,
        "component_count": len(components), "dependency_count": len(edges),
        "vulnerability_count": len(vulnerabilities),
        "metadata": metadata, "components": components,
        "dependencies": edges, "vulnerabilities": vulnerabilities,
    }


def build_dependency_graph(sbom: dict[str, Any]) -> dict[str, Any]:
    """Create a deterministic directed graph from normalized SBOM relationships."""
    components = sbom.get("components", [])
    dependencies = sbom.get("dependencies", [])
    if not isinstance(components, list) or not isinstance(dependencies, list):
        raise ValueError("Normalized SBOM has invalid graph collections")
    ids = {item.get("id") for item in components if isinstance(item, dict)}
    edges = [
        {"source": edge["source"], "target": edge["target"]}
        for edge in dependencies if isinstance(edge, dict)
        and edge.get("source") in ids and edge.get("target") in ids
    ]
    incoming = {edge["target"] for edge in edges}
    roots = sorted(ids - incoming)
    return {
        "schema_version": 1, "status": "inventory_only",
        "node_count": len(ids), "edge_count": len(edges),
        "root_component_ids": roots,
        "nodes": components, "edges": edges,
        "warning": "Dependency relationships do not prove runtime reachability or exploitability.",
    }


__all__ = ["normalize_sbom", "build_dependency_graph"]

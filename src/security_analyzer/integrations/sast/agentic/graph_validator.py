"""Structural validation of the application graph; invalid parts are reported and pruned, never silently kept."""
from __future__ import annotations

from typing import Any

from security_analyzer.integrations.sast.agentic.graph_schema import (
    ANALYSIS_STATUSES,
    EDGE_TYPES,
    GRAPH_SCHEMA_VERSION,
    NODE_TYPES,
    PROVENANCE_SOURCES,
)


def _common(row: dict[str, Any], kind: str, errs: list[str]) -> None:
    rid = row.get("id", "?")
    if row.get("analysis_status") not in ANALYSIS_STATUSES:
        errs.append(f"{kind} {rid}: invalid analysis_status {row.get('analysis_status')!r}")
    if not isinstance(row.get("confidence"), (int, float)) or not 0 <= row["confidence"] <= 1:
        errs.append(f"{kind} {rid}: confidence out of range")
    prov = row.get("provenance") or {}
    if prov.get("source") not in PROVENANCE_SOURCES:
        errs.append(f"{kind} {rid}: missing provenance source")
    if prov.get("source") == "source_analysis" and kind == "node" and row.get("type") in (
            "route", "business_logic", "sink", "potential_vulnerability") and not (row.get("location") or {}).get("path"):
        errs.append(f"{kind} {rid}: source node without location")
    if prov.get("source") in ("runtime_observation", "openapi") and not row.get("evidence_refs"):
        errs.append(f"{kind} {rid}: runtime-derived row without evidence reference")


def validate_graph(graph: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    if graph.get("schema_version") != GRAPH_SCHEMA_VERSION:
        errs.append("unsupported schema_version")
    ids: set[str] = set()
    for n in graph.get("nodes", []):
        if n.get("id") in ids:
            errs.append(f"duplicate node id {n.get('id')}")
        ids.add(n.get("id"))
        if n.get("type") not in NODE_TYPES:
            errs.append(f"node {n.get('id')}: invalid type {n.get('type')!r}")
        _common(n, "node", errs)
    eids: set[str] = set()
    for e in graph.get("edges", []):
        if e.get("id") in eids:
            errs.append(f"duplicate edge id {e.get('id')}")
        eids.add(e.get("id"))
        if e.get("type") not in EDGE_TYPES:
            errs.append(f"edge {e.get('id')}: invalid type {e.get('type')!r}")
        if e.get("src") not in ids or e.get("dst") not in ids:
            errs.append(f"edge {e.get('id')}: dangling endpoint")
        _common(e, "edge", errs)
    return errs


def prune_invalid(graph: dict[str, Any]) -> dict[str, Any]:
    """Drop rows that fail validation and record why; the graph stays usable and honest about the loss."""
    errs = validate_graph(graph)
    if not errs:
        graph["validation"] = {"valid": True, "errors": [], "dropped_nodes": 0, "dropped_edges": 0}
        return graph
    bad = {e.split(" ")[1].rstrip(":") for e in errs if e.startswith(("node ", "edge "))}
    n0, e0 = len(graph["nodes"]), len(graph["edges"])
    graph["nodes"] = [n for n in graph["nodes"] if n["id"] not in bad]
    keep = {n["id"] for n in graph["nodes"]}
    graph["edges"] = [e for e in graph["edges"] if e["id"] not in bad and e["src"] in keep and e["dst"] in keep]
    graph["validation"] = {"valid": False, "errors": errs[:200], "dropped_nodes": n0 - len(graph["nodes"]),
                           "dropped_edges": e0 - len(graph["edges"])}
    return graph

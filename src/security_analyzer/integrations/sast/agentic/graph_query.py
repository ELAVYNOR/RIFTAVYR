"""Least-privilege graph substructures for specialist agents (read-only; never confirmed vulnerabilities)."""
from __future__ import annotations

from typing import Any

MAX_NODES = 60
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
SINKS_BY_AGENT = {"injection_specialist": {"sql", "command", "file", "code_eval", "deserialization"},
                  "ssrf_specialist": {"http"}, "xss_specialist": {"template", "redirect"}}
VIEWS: dict[str, dict[str, set[str]]] = {
    "authorization_specialist": {"nodes": {"route", "endpoint", "authentication", "authorization", "identity", "middleware"},
                                 "edges": {"guarded_by", "authorizes", "accessed_as", "implemented_by"}},
    "authentication_specialist": {"nodes": {"route", "endpoint", "authentication", "identity", "middleware"},
                                  "edges": {"guarded_by", "accessed_as", "implemented_by"}},
    "injection_specialist": {"nodes": {"user_input", "route", "business_logic", "database", "sink", "potential_vulnerability"},
                             "edges": {"feeds", "calls", "reaches_sink", "may_expose"}},
    "ssrf_specialist": {"nodes": {"user_input", "route", "business_logic", "external_service", "sink", "potential_vulnerability"},
                        "edges": {"feeds", "calls", "reaches_sink", "may_expose"}},
    "xss_specialist": {"nodes": {"user_input", "route", "business_logic", "sink", "potential_vulnerability"},
                       "edges": {"feeds", "calls", "reaches_sink", "may_expose"}},
    "business_logic_specialist": {"nodes": {"route", "business_logic", "endpoint", "database"},
                                  "edges": {"calls", "implemented_by", "reaches_sink"}},
    "api_security_specialist": {"nodes": {"route", "endpoint", "authentication", "authorization", "middleware"},
                                "edges": {"implemented_by", "guarded_by", "authorizes"}},
}


def _adjacent(graph: dict[str, Any], seeds: set[str]) -> set[str]:
    out = set(seeds)
    for _ in range(4):  # bounded breadth-first expansion
        grown = set(out)
        for e in graph["edges"]:
            if e["src"] in out:
                grown.add(e["dst"])
            elif e["dst"] in out:
                grown.add(e["src"])
        if grown == out:
            break
        out = grown
    return out


def view_for(graph: dict[str, Any] | None, agent_id: str, *, route_key: str = "", method: str = "",
             source_file: str = "", max_nodes: int = MAX_NODES) -> dict[str, Any] | None:
    if not graph or agent_id not in VIEWS:
        return None
    rule = VIEWS[agent_id]
    sink_types = SINKS_BY_AGENT.get(agent_id)
    nodes = {n["id"]: n for n in graph["nodes"]}
    seeds = {n["id"] for n in graph["nodes"]
             if n["type"] in ("route", "endpoint")
             and ((route_key and n["attrs"].get("route_key") == route_key
                   and (not method or method.upper() in n["attrs"].get("methods", [method.upper()])))
                  or (source_file and (n.get("location") or {}).get("path") == source_file))}
    if not seeds:
        return None
    keep = _adjacent(graph, seeds)

    def allowed(n: dict[str, Any]) -> bool:
        if n["type"] not in rule["nodes"]:
            return False
        if n["type"] == "sink" and sink_types is not None and n["attrs"].get("sink_type") not in sink_types:
            return False
        if agent_id == "business_logic_specialist" and n["type"] == "route":
            return bool(STATE_CHANGING & set(n["attrs"].get("methods", [])))
        return True

    sel = [nodes[i] for i in sorted(keep) if i in nodes and allowed(nodes[i])][:max_nodes]
    ids = {n["id"] for n in sel}
    edges = [e for e in graph["edges"] if e["type"] in rule["edges"] and e["src"] in ids and e["dst"] in ids]
    return {"graph_version": graph["schema_version"], "hypothesis_only": True, "nodes": sel, "edges": edges,
            "evidence_ids": sorted({r for x in sel + edges for r in x["evidence_refs"]}),
            "truncated": len(keep) > len(sel)}


def mismatches(graph: dict[str, Any], kind: str | None = None) -> list[dict[str, Any]]:
    rows = graph.get("mismatches", [])
    return [m for m in rows if kind is None or m["kind"] == kind]

"""Builds the unified application graph from existing SAST analyses plus runtime observations (no second analyzer)."""
from __future__ import annotations

from typing import Any

from security_analyzer.integrations.sast.agentic import route_analysis
from security_analyzer.integrations.sast.agentic.graph_schema import (
    GRAPH_SCHEMA_VERSION,
    SINK_NODE_TYPE,
    location,
    make_edge,
    make_node,
)
from security_analyzer.integrations.sast.agentic.graph_validator import prune_invalid

ANALYZED_LANGUAGES = frozenset({"python", "javascript", "typescript"})
RUNTIME_SOURCES = {"browser/crawl_routes.json": "browser_capture", "discovery/http_probes.json": "api_discovery"}


def load_runtime_observations(workspace: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Read existing browser/API-discovery artifacts defensively; unreadable inputs become warnings, not failures."""
    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    for rel, origin in RUNTIME_SOURCES.items():
        try:
            data = workspace.read_json(rel)
            sha = workspace.file_sha256(rel)
        except (OSError, ValueError, KeyError):
            continue
        items = data if isinstance(data, list) else next(
            (v for k, v in data.items() if isinstance(v, list) and v and isinstance(v[0], dict)), [])
        found = route_analysis.normalize_runtime([i for i in items if isinstance(i, dict)], origin=origin,
                                                 artifact=rel, sha256=sha)
        if not found:
            warnings.append(f"{rel}: no recognizable endpoint rows")
        rows += found
    return rows, warnings


def _fn_node(rel: str, name: str, analyses: dict[str, Any]) -> dict[str, Any]:
    fn = (analyses.get(rel, {}).get("functions") or {}).get(name, {})
    return make_node("business_logic", f"{rel}:{name}", label=f"{name}()", loc=location(rel, fn.get("line"), fn.get("end_line")),
                     confidence=0.7, attrs={"function": name})


def build_graph(*, scan_id: str, inventory: dict[str, Any], analyses: dict[str, dict[str, Any]],
                routes: list[dict[str, Any]], flows: list[dict[str, Any]], call_graph: dict[str, Any],
                runtime: list[dict[str, Any]] | None = None, parse_errors: list[dict[str, Any]] | None = None,
                warnings: list[str] | None = None) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[str, dict[str, Any]] = {}

    def add_n(n: dict[str, Any]) -> str:
        nodes.setdefault(n["id"], n)
        return n["id"]

    def add_e(e: dict[str, Any]) -> None:
        edges.setdefault(e["id"], e)

    route_nodes: dict[tuple[str, str], str] = {}
    for r in routes:
        fn = (analyses.get(r["file"], {}).get("functions") or {}).get(r["handler"], {})
        rid = add_n(make_node("route", f"{r['file']}:{r['handler']}:{r['path']}",
                              label=f"{','.join(r['methods'])} {r['path']}",
                              loc=location(r["file"], fn.get("line", r["line"]), fn.get("end_line")), endpoint=r["path"],
                              confidence=0.8, attrs={"route_key": r["route_key"], "methods": list(r["methods"]),
                                                     "handler": r["handler"], "path": r["path"],
                                                     "unauthenticated": not r["auth_required"]}))
        for m in r["methods"]:
            route_nodes[(r["route_key"], m)] = rid
        hid = add_n(_fn_node(r["file"], r["handler"], analyses))
        add_e(make_edge("calls", rid, hid, loc=location(r["file"], r["line"]), endpoint=r["path"], confidence=0.8))
        for marker in r.get("auth_markers") or []:
            mid = add_n(make_node("middleware", f"{r['file']}:{marker}", label=str(marker), loc=location(r["file"], r["line"]),
                                  confidence=0.6, attrs={"marker": str(marker)}))
            add_e(make_edge("guarded_by", rid, mid, endpoint=r["path"], confidence=0.6))
        if r["auth_required"]:
            aid = add_n(make_node("authentication", f"{r['file']}:{r['handler']}", label=f"authentication for {r['handler']}",
                                  loc=location(r["file"], r["line"]), confidence=0.7))
            add_e(make_edge("guarded_by", rid, aid, endpoint=r["path"], confidence=0.7))
        if r["authz_checked"]:
            zid = add_n(make_node("authorization", f"{r['file']}:{r['handler']}", label=f"authorization for {r['handler']}",
                                  loc=location(r["file"], r["line"]), confidence=0.6))
            add_e(make_edge("authorizes", zid, rid, endpoint=r["path"], confidence=0.6))

    for f in flows:
        rkey = route_analysis.route_key(f["route"].split(" ", 1)[-1])
        method = f["route"].split(" ", 1)[0].split(",")[0]
        rid = route_nodes.get((rkey, method)) or next((v for (k, _), v in route_nodes.items() if k == rkey), None)
        if rid is None:
            continue
        chain = [add_n(_fn_node(f["file"], name, analyses)) for name in f["call_chain"]]
        add_e(make_edge("calls", rid, chain[0], endpoint=f["route"], confidence=0.7))
        for a, b in zip(chain, chain[1:], strict=False):
            add_e(make_edge("calls", a, b, endpoint=f["route"], confidence=0.7))
        for o in f["origins"]:
            uid = add_n(make_node("user_input", f"{f['route']}:{o}", label=o, loc=location(f["file"], f["line"]),
                                  endpoint=f["route"], confidence=0.7, attrs={"origin": o}))
            add_e(make_edge("feeds", uid, rid, loc=location(f["file"], f["line"]), endpoint=f["route"], confidence=0.7))
        heuristic = f.get("method") == "regex"
        conf = 0.3 if heuristic else (0.4 if f["status"] == "sanitized" else 0.7)
        sid = add_n(make_node(SINK_NODE_TYPE.get(f["sink_type"], "sink"), f"{f['file']}:{f['line']}:{f['sink_type']}",
                              label=f"{f['sink_type']} sink {f['sink_call']}", loc=location(f["file"], f["line"]),
                              endpoint=f["route"], confidence=conf,
                              attrs={"sink_type": f["sink_type"], "sanitizers": f["sanitizers"], "flow_status": f["status"],
                                     "expression": f.get("sink_expr", "")}))
        add_e(make_edge("reaches_sink", chain[-1], sid, loc=location(f["file"], f["line"]), endpoint=f["route"],
                        confidence=conf, attrs={"sanitized": f["status"] == "sanitized", "call_chain": f["call_chain"]}))
        vid = add_n(make_node("potential_vulnerability", f"{f['file']}:{f['line']}:{f['sink_type']}:{f['cwe']}",
                              label=f"potential {f['cwe']} at {f['file']}:{f['line']}", loc=location(f["file"], f["line"]),
                              endpoint=f["route"], confidence=conf, attrs={"cwe": f["cwe"], "sink_type": f["sink_type"]}))
        add_e(make_edge("may_expose", sid, vid, loc=location(f["file"], f["line"]), endpoint=f["route"], confidence=conf))

    handler_params = {(r["file"], r["handler"]): (analyses.get(r["file"], {}).get("functions", {}).get(r["handler"], {}) or {}).get("params", [])
                      for r in routes}
    runtime = runtime or []
    corr = route_analysis.match_runtime(routes, handler_params, runtime)
    matched = {(m["route_key"], m["method"]): m for m in corr["matches"]}
    for obs in runtime:
        key = route_analysis.route_key(obs["path"])
        prov = {"source": "openapi" if obs["origin"] == "openapi" else "runtime_observation", "artifact": obs["artifact"],
                "sha256": obs["sha256"]}
        eid = add_n(make_node("endpoint", f"{key}:{obs['method']}", label=f"{obs['method']} {obs['path']}", endpoint=obs["path"],
                              method=obs["method"], identity=obs["identity_id"], evidence_refs=[obs["evidence_ref"]],
                              confidence=0.9, status="observed", source=prov["source"], artifact=prov["artifact"],
                              sha256=prov["sha256"],
                              attrs={"route_key": key, "methods": [obs["method"]], "parameters": obs["parameters"],
                                     "origin": obs["origin"], "status_codes": [obs["status"]] if obs["status"] else []}))
        if nodes[eid]["evidence_refs"] != sorted({*nodes[eid]["evidence_refs"], obs["evidence_ref"]}):
            nodes[eid]["evidence_refs"] = sorted({*nodes[eid]["evidence_refs"], obs["evidence_ref"]})
        for p in obs["parameters"]:
            uid = add_n(make_node("user_input", f"{key}:{obs['method']}:{p}", label=f"parameter {p}", endpoint=obs["path"],
                                  evidence_refs=[obs["evidence_ref"]], confidence=0.8, status="observed",
                                  source=prov["source"], artifact=prov["artifact"], sha256=prov["sha256"],
                                  attrs={"origin": "runtime_parameter", "parameter": p}))
            add_e(make_edge("feeds", uid, eid, endpoint=obs["path"], evidence_refs=[obs["evidence_ref"]], confidence=0.8,
                            status="observed", source=prov["source"], artifact=prov["artifact"], sha256=prov["sha256"]))
        idn = add_n(make_node("identity", obs["identity_id"], label=obs["identity_id"], identity=obs["identity_id"],
                              evidence_refs=[obs["evidence_ref"]], confidence=0.9, status="observed",
                              source=prov["source"], artifact=prov["artifact"], sha256=prov["sha256"]))
        add_e(make_edge("accessed_as", eid, idn, endpoint=obs["path"], identity=obs["identity_id"],
                        evidence_refs=[obs["evidence_ref"]], confidence=0.9, status="observed", source=prov["source"],
                        artifact=prov["artifact"], sha256=prov["sha256"], attrs={"http_status": obs["status"]}))
        rid = route_nodes.get((key, obs["method"]))
        if rid and (key, obs["method"]) in matched:
            add_e(make_edge("implemented_by", eid, rid, endpoint=obs["path"], identity=obs["identity_id"],
                            evidence_refs=[obs["evidence_ref"]], confidence=0.8, status="correlated", source="correlation"))
        else:
            nodes[eid]["analysis_status"] = "unresolved"

    unsupported: dict[str, int] = {}
    for fobj in inventory["files"]:
        if fobj["language"] not in ANALYZED_LANGUAGES:
            unsupported[fobj["language"]] = unsupported.get(fobj["language"], 0) + 1
    graph = {"schema_version": GRAPH_SCHEMA_VERSION, "scan_id": scan_id, "hypothesis_only": True,
             "nodes": sorted(nodes.values(), key=lambda n: n["id"]), "edges": sorted(edges.values(), key=lambda e: e["id"]),
             "mismatches": corr["mismatches"], "unsupported_languages": dict(sorted(unsupported.items())),
             "parse_errors": parse_errors or [], "unresolved_calls": len(call_graph.get("unresolved", [])),
             "warnings": list(warnings or []), "runtime_observations": len(runtime)}
    graph = prune_invalid(graph)
    graph["counts"] = {"nodes": len(graph["nodes"]), "edges": len(graph["edges"]), "mismatches": len(graph["mismatches"])}
    return graph

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Any

from security_analyzer.integrations.sast.agentic import (
    architecture,
    artifacts,
    call_graph,
    finding_enrichment,
    research,
    reviewer,
    route_analysis,
    source_sink,
    threat_analysis,
    trust_boundaries,
    validation,
)
from security_analyzer.integrations.sast.agentic.graph_builder import build_graph, load_runtime_observations
from security_analyzer.integrations.sast.agentic.repository_inventory import build_inventory
from security_analyzer.integrations.sast.agentic.workflow import PHASES, correlate_runtime, dedupe_and_calibrate

CATEGORY_NORM = {"sql_injection": "sql_injection", "command_injection": "command_injection",
                 "path_traversal": "path_traversal", "server_side_request_forgery": "server_side_request_forgery",
                 "cross_site_scripting": "cross_site_scripting"}


def to_reconciliation_raw(reviewed: list[dict[str, Any]], artifact_path: str, artifact_sha256: str) -> list[dict[str, Any]]:
    """Accepted and human-review hypotheses become Step 1 observations. Never CONFIRMED: source evidence is a lead."""
    rows = []
    for h in reviewed:
        if h["status"] == "rejected":
            continue
        src = h["source_location"]
        rows.append({
            "finding_id": h["hypothesis_id"], "title": f"{h['research'].get('weakness') or h['category']} in {h['file']}:{h['line']}",
            "category": CATEGORY_NORM.get(h["category"], h["category"]), "severity": h["severity"],
            "confidence": 0.7 if h["status"] == "accepted" else 0.4,
            "verdict": "LIKELY" if h["status"] == "accepted" else "NEEDS_HUMAN_REVIEW", "cwe": h["cwe"],
            "tool": "agentic_sast", "stage_id": "agentic_sast", "description": "; ".join(h["supporting_evidence"]),
            "evidence_ids": ["srcev_" + hashlib.sha256(f"{src['path']}:{src['start_line']}:{src['sha256']}".encode()).hexdigest()[:16]],
            "metadata": {"source_location": {"path": src["path"], "start_line": src["start_line"]},
                         "call_chain": h["call_chain"], "route": h["route"], "review": h["review"]},
            "artifact_path": artifact_path, "artifact_sha256": artifact_sha256,
        })
    return rows


def run_agentic_analysis(workspace: Any, source_root: str | Path, *, scan_id: str | None = None,
                         scanner_findings: list[dict[str, Any]] | None = None, sarif: list[Any] | None = None,
                         runtime_routes: list[dict[str, Any]] | None = None, openapi: list[dict[str, Any]] | None = None,
                         reconcile: bool = True) -> dict[str, Any]:
    root = Path(source_root).resolve(strict=True)
    scan_id = scan_id or str(workspace.scan_id)
    inv = build_inventory(root)
    hashes = {f["path"]: f["sha256"] for f in inv["files"]}
    session = {"session_id": "sast_" + uuid.uuid4().hex[:16], "scan_id": scan_id, "repository_sha256": inv["repository_sha256"],
               "workflow_phases": list(PHASES)}
    analyses: dict[str, dict[str, Any]] = {}
    parse_errors = []
    for f in inv["files"]:
        text = (root / f["path"]).read_text(encoding="utf-8", errors="replace")
        if f["language"] == "python":
            analyses[f["path"]] = source_sink.analyze_python(f["path"], text)
        elif f["language"] in ("javascript", "typescript"):
            analyses[f["path"]] = source_sink.analyze_javascript(f["path"], text)
        if analyses.get(f["path"], {}).get("error"):
            parse_errors.append({"path": f["path"], "error": analyses[f["path"]]["error"]})
    routes = route_analysis.build_route_inventory(analyses)
    flows = source_sink.trace_flows(analyses)
    flows += [fl for a in analyses.values() if a.get("routes") and not a.get("functions") for fl in a["flows"]]
    arch = architecture.build_architecture(inv, analyses)
    graph = call_graph.build_call_graph(analyses)
    boundaries = trust_boundaries.build_trust_boundaries(routes, flows)
    runtime_obs, graph_warnings = load_runtime_observations(workspace)
    runtime_obs += route_analysis.normalize_runtime(runtime_routes, openapi, origin="runtime")
    handler_params = {
        (route["file"], route["handler"]): (
            analyses.get(route["file"], {}).get("functions", {}).get(route["handler"], {}) or {}
        ).get("params", [])
        for route in routes
    }
    runtime_correlation = route_analysis.match_runtime(routes, handler_params, runtime_obs)
    mismatches = runtime_correlation["mismatches"]
    app_graph = build_graph(scan_id=scan_id, inventory=inv, analyses=analyses, routes=routes, flows=flows,
                            call_graph=graph, runtime=runtime_obs, parse_errors=parse_errors, warnings=graph_warnings)
    imported, rejected_sarif = [], []
    for doc in sarif or []:
        i, r = validation.import_sarif(root, doc)
        imported += i
        rejected_sarif += r
    auth_mismatches = [
        {**item, "route": item.get("route") or item.get("path") or "",
         "method": str(item.get("method") or "GET").upper()}
        for item in mismatches if item.get("kind") == "auth_mismatch"
    ]
    hyps = threat_analysis.generate_hypotheses(flows, routes, auth_mismatches, (scanner_findings or []) + imported)
    hyps = finding_enrichment.enrich(root, research.research(hyps), hashes)
    reviewed = reviewer.review(root, hyps, hashes)
    reviewed = correlate_runtime(dedupe_and_calibrate(reviewed), runtime_obs)
    counts = {"files": inv["file_count"], "routes": len(routes), "flows": len(flows), "hypotheses": len(hyps),
              "accepted": sum(h["status"] == "accepted" for h in reviewed),
              "needs_human_review": sum(h["status"] == "needs_human_review" for h in reviewed),
              "rejected": sum(h["status"] == "rejected" for h in reviewed), "parse_errors": len(parse_errors),
              "sarif_rejected": len(rejected_sarif), "graph_nodes": app_graph["counts"]["nodes"],
              "graph_edges": app_graph["counts"]["edges"], "graph_mismatches": app_graph["counts"]["mismatches"],
              "runtime_matches": len(runtime_correlation["matches"]),
              "runtime_mismatches": len(runtime_correlation["mismatches"]),
              "unsupported_language_files": sum(app_graph["unsupported_languages"].values())}
    docs = {"inventory": {**inv, "parse_errors": parse_errors}, "architecture": arch, "routes": routes,
            "boundaries": boundaries, "source_sink": flows, "call_graph": graph,
            "threat_model": {"hypothesis_count": len(hyps), "auth_runtime_mismatches": auth_mismatches,
                             "runtime_correlation": runtime_correlation,
                             "rejected_sarif": rejected_sarif},
            "hypotheses": hyps, "reviewed": reviewed, "graph": app_graph}
    manifest = artifacts.write_artifacts(workspace, session, docs, counts)
    if not validation.repo_unchanged(root, hashes):
        raise RuntimeError("source repository changed during analysis")
    result = {"session": session, "manifest": manifest, "reviewed": reviewed, "counts": counts}
    if reconcile:
        from security_analyzer.reconciliation import reconcile_workspace
        result["reconciliation"] = reconcile_workspace(workspace, scan_id)["counts"]
    return result

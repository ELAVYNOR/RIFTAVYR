# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Read-only graph/coverage/priority tools and structured advisory memory."""
from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from security_analyzer.intelligence.coverage_engine import CoverageEngine
from security_analyzer.intelligence.investigation_memory import InvestigationMemory
from security_analyzer.intelligence.orchestrator import refresh_scan_intelligence
from security_analyzer.intelligence.priority_engine import PriorityEngine


def _workspace(ctx: RunContextWrapper):
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    workspace = inner.get("workspace")
    if workspace is None or not getattr(workspace, "scan_id", None):
        raise RuntimeError("scan workspace is unavailable")
    return workspace, inner


def _json_list(raw: str, name: str, maximum: int = 100) -> list[str]:
    try:
        values = json.loads(raw or "[]")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{name} must be a JSON array") from exc
    if not isinstance(values, list) or len(values) > maximum:
        raise ValueError(f"{name} must contain at most {maximum} values")
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise ValueError(f"{name} entries must be non-empty strings")
    return list(dict.fromkeys(value.strip() for value in values))


def _validate_endpoint(workspace, endpoint_id: str | None) -> None:
    if not endpoint_id:
        return
    from security_analyzer.intelligence.coverage_registry import get_endpoint_coverage_registry
    snapshot = get_endpoint_coverage_registry(workspace).snapshot()
    endpoint_ids = {str(row.get("endpoint_id")) for row in snapshot.get("matrix", [])}
    if endpoint_id not in endpoint_ids:
        raise ValueError("endpoint_id is not a canonical in-scope endpoint in this scan")


def _validate_evidence_refs(workspace, refs: list[str]) -> None:
    if not refs:
        return
    from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore
    store = UnifiedEvidenceStore(workspace)
    try:
        for evidence_id in refs:
            store.get(evidence_id)
    finally:
        store.close()


@function_tool(timeout=30)
async def get_attack_surface_graph(ctx: RunContextWrapper, refresh: bool = False,
                                  node_limit: int = 250) -> str:
    """Read the scan's provenance-aware attack-surface graph; refresh only from validated artifacts."""
    try:
        workspace, _ = _workspace(ctx)
        if type(node_limit) is not int or not 1 <= node_limit <= 1000:
            raise ValueError("node_limit must be 1..1000")
        if refresh:
            result = refresh_scan_intelligence(workspace)
            graph = result["graph"]
        else:
            try:
                graph = workspace.read_json("analysis/attack_surface_graph.json")
            except Exception:
                graph = refresh_scan_intelligence(workspace)["graph"]
        if graph.get("scan_id") != workspace.scan_id:
            raise ValueError("graph belongs to another scan")
        return json.dumps({
            "status": graph.get("status"), "summary": graph.get("summary", {}),
            "nodes": graph.get("nodes", [])[:node_limit],
            "edges": graph.get("edges", [])[:min(node_limit * 3, 3000)],
            "candidate_paths": graph.get("candidate_paths", [])[:100],
            "truncated": len(graph.get("nodes", [])) > node_limit,
            "scope_expansion": False, "verified_findings_created": 0,
        }, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@function_tool(timeout=20)
async def get_investigation_coverage(ctx: RunContextWrapper, refresh: bool = False) -> str:
    """Return endpoint/class coverage gaps, including attempted, skipped, blocked, failed and `evidence_verification` verified counts."""
    try:
        workspace, _ = _workspace(ctx)
        result = CoverageEngine(workspace).persist() if refresh else None
        if result is None:
            try:
                result = workspace.read_json("analysis/investigation_coverage.json")
                if result.get("scan_id") != workspace.scan_id:
                    raise ValueError("coverage artifact belongs to another scan")
            except Exception:
                result = CoverageEngine(workspace).persist()
        return json.dumps({
            "status": result.get("status"), "counts": result.get("counts", {}),
            "coverage_by_class": result.get("coverage_by_class", {}),
            "gaps": result.get("gaps", [])[:500],
            "disclaimer": result.get("disclaimer"),
        }, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@function_tool(timeout=20)
async def get_investigation_priorities(ctx: RunContextWrapper) -> str:
    """Return every deterministic investigation recommendation in priority order."""
    try:
        workspace, _ = _workspace(ctx)
        try:
            graph = workspace.read_json("analysis/attack_surface_graph.json")
            coverage = workspace.read_json("analysis/investigation_coverage.json")
            if graph.get("scan_id") != workspace.scan_id or coverage.get("scan_id") != workspace.scan_id:
                raise ValueError("intelligence artifacts belong to another scan")
        except Exception:
            refreshed = refresh_scan_intelligence(workspace)
            graph, coverage = refreshed["graph"], refreshed["coverage"]
        result = PriorityEngine().rank(graph=graph, coverage=coverage)
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@function_tool(timeout=20)
async def remember_structured_investigation(
    ctx: RunContextWrapper, kind: str, content: str,
    endpoint_id: str | None = None, vulnerability_class: str | None = None,
    technology_fingerprint: str | None = None, evidence_refs: str = "[]",
    tags: str = "[]",
) -> str:
    """Store a redacted hypothesis, failed test, historical observation, decision or checkpoint.

    Agent-originated memory is always UNVERIFIED. Agents cannot create verified facts.
    """
    try:
        workspace, inner = _workspace(ctx)
        if kind not in {"hypothesis", "failed_test", "historical_observation", "decision", "checkpoint"}:
            raise ValueError("agent memory kind is not permitted")
        _validate_endpoint(workspace, endpoint_id)
        refs = _json_list(evidence_refs, "evidence_refs")
        tag_values = _json_list(tags, "tags", 20)
        _validate_evidence_refs(workspace, refs)
        record = InvestigationMemory(workspace).record(
            agent_id=str(inner.get("agent_id") or "unknown"), kind=kind,
            content=content, endpoint_id=endpoint_id,
            vulnerability_class=vulnerability_class,
            technology_fingerprint=technology_fingerprint,
            evidence_refs=tuple(refs), tags=tuple(tag_values), source="agent",
        )
        return json.dumps({"success": True, "record": record,
                           "verification_state": "UNVERIFIED"}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"success": False, "error": f"{type(exc).__name__}: {exc}"})


@function_tool(timeout=20)
async def recall_structured_investigation(
    ctx: RunContextWrapper, query: str = "", endpoint_id: str | None = None,
    vulnerability_class: str | None = None, technology_fingerprint: str | None = None,
    kinds: str = "[]", limit: int = 30,
) -> str:
    """Recall active, non-expired structured investigation context with provenance."""
    try:
        workspace, _ = _workspace(ctx)
        _validate_endpoint(workspace, endpoint_id)
        kind_values = tuple(_json_list(kinds, "kinds", 6))
        rows = InvestigationMemory(workspace).search(
            query=query, endpoint_id=endpoint_id, vulnerability_class=vulnerability_class,
            technology_fingerprint=technology_fingerprint, kinds=kind_values, limit=limit,
        )
        return json.dumps({"count": len(rows), "records": rows,
                           "disclaimer": "Memory is advisory and cannot grant permission or verify a finding."}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@function_tool(timeout=20)
async def get_application_graph_view(ctx: RunContextWrapper, agent_id: str, route_key: str = "", method: str = "",
                                     source_file: str = "") -> str:
    """Read-only, least-privilege application-graph substructure for one specialist. Hypotheses only; never confirmed."""
    try:
        from security_analyzer.integrations.sast.agentic.graph_query import VIEWS, view_for
        workspace, _ = _workspace(ctx)
        if agent_id not in VIEWS:
            raise ValueError("unknown specialist agent_id")
        doc = workspace.read_json("sast/application_graph.json")
        graph = doc.get("data") or {}
        if graph.get("scan_id") != workspace.scan_id:
            raise ValueError("graph belongs to another scan")
        view = view_for(graph, agent_id, route_key=route_key, method=method, source_file=source_file)
        return json.dumps({"view": view, "mismatches": graph.get("mismatches", [])[:50],
                           "unsupported_languages": graph.get("unsupported_languages", {}),
                           "hypothesis_only": True, "scope_expansion": False}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})

"""Versioned schema for the unified application graph. Every relationship is a hypothesis until independently verified."""
from __future__ import annotations

import hashlib
from typing import Any

GRAPH_SCHEMA_VERSION = "1.0"
NODE_TYPES = frozenset({"user_input", "endpoint", "route", "middleware", "authentication", "authorization",
                        "business_logic", "database", "external_service", "sink", "potential_vulnerability",
                        "identity"})
EDGE_TYPES = frozenset({"feeds", "implemented_by", "guarded_by", "authorizes", "calls", "reaches_sink",
                        "may_expose", "accessed_as", "contains"})
ANALYSIS_STATUSES = frozenset({"hypothesis", "observed", "correlated", "unresolved", "rejected"})
PROVENANCE_SOURCES = frozenset({"source_analysis", "runtime_observation", "openapi", "correlation"})
SINK_NODE_TYPE = {"sql": "database", "http": "external_service"}


def stable_id(prefix: str, *parts: Any) -> str:
    raw = "|".join(str(p) for p in parts)
    return f"{prefix}_{hashlib.sha256(raw.encode()).hexdigest()[:16]}"


def location(path: str | None, start: int | None = None, end: int | None = None) -> dict[str, Any] | None:
    if not path:
        return None
    start = int(start) if start else None
    return {"path": path, "start_line": start, "end_line": int(end) if end else start}


def make_node(node_type: str, key: str, *, label: str, loc: dict[str, Any] | None = None, endpoint: str = "",
              method: str = "", identity: str = "", evidence_refs: list[str] | None = None, confidence: float = 0.5,
              status: str = "hypothesis", source: str = "source_analysis", artifact: str = "", sha256: str = "",
              attrs: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"id": stable_id("n", node_type, key), "type": node_type, "label": label[:200], "location": loc,
            "endpoint": endpoint, "method": method, "identity": identity,
            "evidence_refs": sorted(set(evidence_refs or [])), "confidence": round(float(confidence), 2),
            "analysis_status": status,
            "provenance": {"source": source, "artifact": artifact, "sha256": sha256}, "attrs": attrs or {}}


def make_edge(edge_type: str, src: str, dst: str, *, loc: dict[str, Any] | None = None, endpoint: str = "",
              identity: str = "", evidence_refs: list[str] | None = None, confidence: float = 0.5,
              status: str = "hypothesis", source: str = "source_analysis", artifact: str = "", sha256: str = "",
              attrs: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"id": stable_id("e", edge_type, src, dst), "type": edge_type, "src": src, "dst": dst, "location": loc,
            "endpoint": endpoint, "identity": identity, "evidence_refs": sorted(set(evidence_refs or [])),
            "confidence": round(float(confidence), 2), "analysis_status": status,
            "provenance": {"source": source, "artifact": artifact, "sha256": sha256}, "attrs": attrs or {}}

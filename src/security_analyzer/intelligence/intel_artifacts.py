"""Writes raw JS/OpenAPI/GraphQL intelligence as JSON under intel/ (Stage 2.2)."""
from __future__ import annotations

import json
from typing import Any


def _safe(value: Any) -> Any:
    """JSON-round-trip so dataclasses/sets/odd objects never break the atomic write."""
    def default(o: Any) -> Any:
        if hasattr(o, "to_dict"):
            return o.to_dict()
        if isinstance(o, (set, frozenset, tuple)):
            return sorted(map(str, o))
        return str(o)
    return json.loads(json.dumps(value, default=default))


def _read_prev(workspace: Any, rel: str) -> dict[str, Any]:
    try:
        path = workspace.scan_dir / rel if hasattr(workspace, "scan_dir") else None
        if path is not None and path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    return {}


def _op_key(op: dict[str, Any]) -> str:
    operation_identity = (
        op.get("operation_id") or op.get("graphql_field") or op.get("url")
    )
    return f"{str(op.get('method', 'GET')).upper()} {op.get('path') or op.get('url')} {operation_identity}"


def _schema_diff(prev_ops: list[dict[str, Any]], cur_ops: list[dict[str, Any]]) -> dict[str, Any]:
    p = {_op_key(o): o for o in prev_ops if isinstance(o, dict)}
    c = {_op_key(o): o for o in cur_ops if isinstance(o, dict)}
    changed = [k for k in c.keys() & p.keys()
               if sorted(map(str, c[k].get("query_params") or [])) != sorted(map(str, p[k].get("query_params") or []))
               or sorted(map(str, c[k].get("path_params") or [])) != sorted(map(str, p[k].get("path_params") or []))]
    return {"added": sorted(c.keys() - p.keys()), "removed": sorted(p.keys() - c.keys()),
            "changed_params": sorted(changed)}


def write_intel_artifacts(
    workspace: Any, *, scan_id: str, specs: Any, openapi_ops: list[Any], openapi_findings: list[Any],
    gql_endpoints: Any, gql_ops: list[Any], gql_findings: list[Any],
    bundle_records: list[Any], js_routes: list[str], js_findings: list[Any],
) -> list[str]:
    """Persist parsed output so later stages can read files instead of rerunning analyzers."""
    oa_ops, gq_ops = _safe(openapi_ops), _safe(gql_ops)
    js_f = _safe(js_findings)
    secrets = [f for f in js_f if isinstance(f, dict)
               and any(t in json.dumps(f).lower() for t in ("secret", "api_key", "token", "credential"))]
    payloads = {
        "intel/openapi.json": {
            "scan_id": scan_id, "specs": _safe(specs), "operations": oa_ops,
            "findings": _safe(openapi_findings),
            "schema_diff": _schema_diff(_read_prev(workspace, "intel/openapi.json").get("operations", []), oa_ops),
        },
        "intel/graphql.json": {
            "scan_id": scan_id, "endpoints": _safe(gql_endpoints), "operations": gq_ops,
            "findings": _safe(gql_findings),
            "schema_diff": _schema_diff(_read_prev(workspace, "intel/graphql.json").get("operations", []), gq_ops),
        },
        "intel/js_bundles.json": {
            "scan_id": scan_id, "bundles": _safe(bundle_records), "endpoints": sorted(set(map(str, js_routes))),
            "secrets_in_js": secrets, "findings": js_f,
        },
    }
    for rel, data in payloads.items():
        workspace.write_json_atomic(rel, data)
    return list(payloads)

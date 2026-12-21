from __future__ import annotations

import re
from typing import Any

_PARAM = re.compile(r"<[^>]+>|\{[^}]+\}|:[A-Za-z_]\w*")


def route_key(path: str) -> str:
    p = _PARAM.sub("{}", path.strip().split("?")[0])
    return "/" + p.strip("/").lower()


def build_route_inventory(analyses: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for rel in sorted(analyses):
        for r in analyses[rel].get("routes", []):
            rows.append({**r, "route_key": route_key(r["path"]),
                         "classification": "authenticated" if r["auth_required"] else "unauthenticated"})
    return rows


def compare_with_runtime(routes: list[dict[str, Any]], runtime: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """runtime rows: {"path": "...", "method": "GET", "anonymous_status": 200}. Only exact normalized matches compare."""
    mismatches = []
    index = {(r["route_key"], m): r for r in routes for m in r["methods"]}
    for obs in runtime or []:
        key = (route_key(str(obs.get("path", ""))), str(obs.get("method", "GET")).upper())
        r = index.get(key)
        status = obs.get("anonymous_status")
        if r and r["auth_required"] and isinstance(status, int) and 200 <= status < 300:
            mismatches.append({"route": r["path"], "method": key[1], "file": r["file"], "line": r["line"],
                               "source_claim": "authentication required", "runtime_observation": f"anonymous HTTP {status}"})
    return mismatches


# ---- runtime <-> source correlation (Step 2) -----------------------------------------------------------------
import hashlib  # noqa: E402
from urllib.parse import parse_qsl, urlparse  # noqa: E402

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def normalize_runtime(rows: list[dict[str, Any]] | None, openapi_docs: list[dict[str, Any]] | None = None, *,
                      origin: str = "runtime", artifact: str = "", sha256: str = "") -> list[dict[str, Any]]:
    """Browser/API-discovery rows and OpenAPI documents -> one runtime observation shape with evidence references."""
    out: list[dict[str, Any]] = []
    for raw in rows or []:
        if not isinstance(raw, dict):
            continue
        url = str(raw.get("url") or "")
        parsed = urlparse(url) if url else None
        path = str(raw.get("path") or (parsed.path if parsed else "") or "")
        if not path:
            continue
        params = list(raw.get("parameters") or raw.get("params") or [])
        if parsed and parsed.query:
            params += [k for k, _ in parse_qsl(parsed.query)]
        method = str(raw.get("method") or "GET").upper()
        identity = str(raw.get("identity_id") or raw.get("identity") or "anonymous")
        status = raw.get("status", raw.get("status_code", raw.get("anonymous_status")))
        ref = str(raw.get("evidence_ref") or "rtev_" + hashlib.sha256(
            f"{origin}|{artifact}|{path}|{method}|{identity}|{status}".encode()).hexdigest()[:16])
        out.append({"path": path, "method": method, "parameters": sorted({str(p) for p in params}),
                    "identity_id": identity, "status": status if isinstance(status, int) else None,
                    "origin": str(raw.get("origin") or origin), "evidence_ref": ref,
                    "artifact": artifact, "sha256": sha256, "auth_declared": raw.get("auth_declared")})
    for doc in openapi_docs or []:
        for p, ops in (doc.get("paths") or {}).items():
            for m, op in (ops or {}).items():
                if m.upper() not in HTTP_METHODS or not isinstance(op, dict):
                    continue
                names = [x.get("name") for x in (op.get("parameters") or []) if isinstance(x, dict) and x.get("name")]
                ref = "rtev_" + hashlib.sha256(f"openapi|{p}|{m}".encode()).hexdigest()[:16]
                out.append({"path": str(p), "method": m.upper(), "parameters": sorted(set(names)),
                            "identity_id": "anonymous", "status": None, "origin": "openapi", "evidence_ref": ref,
                            "artifact": artifact, "sha256": sha256,
                            "auth_declared": bool(op.get("security") or doc.get("security"))})
    return out


def match_runtime(routes: list[dict[str, Any]], handler_params: dict[tuple[str, str], list[str]],
                  runtime: list[dict[str, Any]]) -> dict[str, Any]:
    """Match normalized runtime rows to source routes and report every disagreement explicitly."""
    index = {(r["route_key"], m): r for r in routes for m in r["methods"]}
    by_key: dict[str, list[dict[str, Any]]] = {}
    for r in routes:
        by_key.setdefault(r["route_key"], []).append(r)
    matches, mismatches, seen = [], [], set()
    for obs in runtime:
        key = route_key(obs["path"])
        r = index.get((key, obs["method"]))
        base = {"route_key": key, "method": obs["method"], "path": obs["path"], "evidence_refs": [obs["evidence_ref"]]}
        if r is None:
            others = by_key.get(key)
            if others:
                mismatches.append({**base, "kind": "method_mismatch", "source_methods": sorted({m for o in others for m in o["methods"]}),
                                   "file": others[0]["file"], "line": others[0]["line"]})
            else:
                mismatches.append({**base, "kind": "runtime_without_source"})
            continue
        seen.add((key, obs["method"]))
        matches.append({**base, "file": r["file"], "line": r["line"], "handler": r["handler"], "identity_id": obs["identity_id"]})
        known = set(handler_params.get((r["file"], r["handler"]), []))
        if obs["parameters"] and known and not (set(obs["parameters"]) & known):
            mismatches.append({**base, "kind": "parameter_mismatch", "runtime_parameters": obs["parameters"],
                               "source_parameters": sorted(known), "file": r["file"], "line": r["line"]})
        if r["auth_required"] and obs["identity_id"] == "anonymous" and isinstance(obs["status"], int) and 200 <= obs["status"] < 300:
            mismatches.append({**base, "kind": "auth_mismatch", "file": r["file"], "line": r["line"],
                               "source_claim": "authentication required", "runtime_observation": f"anonymous HTTP {obs['status']}"})
    if runtime:
        for (key, m), r in sorted(index.items()):
            if (key, m) not in seen:
                mismatches.append({"kind": "source_not_observed", "route_key": key, "method": m, "path": r["path"],
                                   "file": r["file"], "line": r["line"], "evidence_refs": []})
    return {"matches": matches, "mismatches": mismatches}

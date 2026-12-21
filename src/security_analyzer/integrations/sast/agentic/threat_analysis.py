from __future__ import annotations

import hashlib
from typing import Any

CATEGORY = {"sql": "sql_injection", "command": "command_injection", "file": "path_traversal",
            "http": "server_side_request_forgery", "code_eval": "code_injection", "deserialization": "insecure_deserialization",
            "template": "cross_site_scripting", "redirect": "open_redirect"}
SEVERITY = {"sql": "HIGH", "command": "CRITICAL", "file": "HIGH", "http": "MEDIUM", "code_eval": "CRITICAL",
            "deserialization": "HIGH", "template": "MEDIUM", "redirect": "LOW"}
ADMIN_HINTS = ("admin", "internal", "manage", "delete", "users")


def _hid(*parts: Any) -> str:
    return "hyp_" + hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:16]


def generate_hypotheses(flows: list[dict[str, Any]], routes: list[dict[str, Any]], mismatches: list[dict[str, Any]],
                        scanner_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hyps: list[dict[str, Any]] = []
    for f in flows:
        supporting = [f"user input {','.join(f['origins']) or 'unknown'} reaches {f['sink_type']} sink at {f['file']}:{f['line']}"]
        contradicting = []
        if f["status"] == "sanitized":
            contradicting.append("sanitization applied: " + ", ".join(f["sanitizers"]))
        if f.get("method") == "regex":
            contradicting.append("heuristic regex analysis; no AST proof")
        if f.get("auth_required"):
            contradicting.append("route requires authentication (reduces exposure, not exploitability)")
        hyps.append({"hypothesis_id": _hid("flow", f["file"], f["line"], f["sink_type"], f["route"], *f["call_chain"]),
                     "origin": "source_to_sink", "category": CATEGORY.get(f["sink_type"], f["sink_type"]), "cwe": f["cwe"],
                     "severity": SEVERITY.get(f["sink_type"], "MEDIUM"), "file": f["file"], "line": f["line"],
                     "route": f["route"], "call_chain": f["call_chain"], "flow": f,
                     "supporting_evidence": supporting, "contradicting_evidence": contradicting,
                     "scanner": "agentic_sast", "status": "proposed"})
    for r in routes:
        risky = any(h in r["path"].lower() for h in ADMIN_HINTS) or any(m in ("DELETE", "PUT", "PATCH") for m in r["methods"])
        if risky and not r["authz_checked"]:
            hyps.append({"hypothesis_id": _hid("authz", r["file"], r["line"], r["path"]), "origin": "authorization_review",
                         "category": "broken_access_control", "cwe": "CWE-862" if r["auth_required"] else "CWE-306",
                         "severity": "MEDIUM", "file": r["file"], "line": r["line"], "route": f"{','.join(r['methods'])} {r['path']}",
                         "call_chain": [r["handler"]], "flow": None,
                         "supporting_evidence": [f"privileged-looking route without authorization marker ({'authenticated' if r['auth_required'] else 'unauthenticated'})"],
                         "contradicting_evidence": ["authorization may be enforced inside the handler or middleware not visible statically"],
                         "scanner": "agentic_sast", "status": "proposed"})
    for m in mismatches:
        hyps.append({"hypothesis_id": _hid("mismatch", m["file"], m["line"], m["route"]), "origin": "runtime_correlation",
                     "category": "broken_authentication", "cwe": "CWE-306", "severity": "HIGH", "file": m["file"], "line": m["line"],
                     "route": f"{m['method']} {m['route']}", "call_chain": [], "flow": None,
                     "supporting_evidence": [m["source_claim"], m["runtime_observation"]], "contradicting_evidence": [],
                     "scanner": "agentic_sast", "status": "proposed"})
    for s in scanner_findings:
        hyps.append({"hypothesis_id": _hid("scanner", s.get("scanner"), s.get("rule_id"), s.get("path"), s.get("line")),
                     "origin": "scanner", "category": s.get("category") or str(s.get("rule_id", "scanner_finding")),
                     "cwe": s.get("cwe", ""), "severity": str(s.get("severity", "MEDIUM")).upper(), "file": s.get("path", ""),
                     "line": s.get("line"), "route": "", "call_chain": [], "flow": None,
                     "supporting_evidence": [f"{s.get('scanner', 'scanner')} rule {s.get('rule_id')}: {str(s.get('message', ''))[:200]}"],
                     "contradicting_evidence": [], "scanner": str(s.get("scanner") or "sast"), "status": "proposed"})
    return hyps

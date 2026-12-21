from __future__ import annotations

from typing import Any

CWE_KB = {
    "CWE-89": ("SQL Injection", "Use parameterized queries; never build SQL from request data."),
    "CWE-78": ("OS Command Injection", "Avoid shells; pass argument lists and validate against an allow-list."),
    "CWE-22": ("Path Traversal", "Resolve paths against a fixed base directory and reject escapes; use secure_filename."),
    "CWE-918": ("Server-Side Request Forgery", "Allow-list destination hosts and block internal address ranges."),
    "CWE-95": ("Eval Injection", "Remove eval/exec on user data; use safe parsers."),
    "CWE-502": ("Insecure Deserialization", "Use safe formats (JSON) and never unpickle untrusted data."),
    "CWE-79": ("Cross-Site Scripting", "Use auto-escaping templates; do not mark user data as safe."),
    "CWE-601": ("Open Redirect", "Redirect only to allow-listed relative targets."),
    "CWE-306": ("Missing Authentication", "Require authentication on every non-public route."),
    "CWE-862": ("Missing Authorization", "Enforce role/ownership checks server-side on privileged operations."),
}


def research(hypotheses: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for h in hypotheses:
        name, fix = CWE_KB.get(h.get("cwe", ""), ("", ""))
        h["research"] = {"weakness": name, "remediation": fix, "source": "built-in CWE knowledge base"}
    return hypotheses

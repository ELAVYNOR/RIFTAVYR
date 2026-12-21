"""Identify potentially security-relevant parameter names without exposing values."""
from __future__ import annotations

import re
from typing import Any

_SECRET = re.compile(r"(?:token|secret|password|passwd|api.?key|session|cookie|auth|csrf|xsrf|jwt|otp)", re.I)
_RULES = {
    "object_reference": ({"id", "uid", "user_id", "account_id", "order_id", "invoice_id", "tenant_id"}, 5),
    "authorization_state": ({"role", "permission", "scope", "owner", "admin", "tenant"}, 5),
    "redirect": ({"url", "uri", "next", "return", "return_to", "redirect", "redirect_uri", "callback", "continue"}, 4),
    "file_path": ({"file", "filename", "path", "filepath", "document", "template", "include"}, 4),
    "workflow_value": ({"price", "amount", "quantity", "discount", "coupon", "coupon_code", "cart", "status", "state", "step"}, 3),
    "query_input": ({"q", "query", "search", "filter", "sort", "order", "expression"}, 2),
}


class ParameterAnalyzer:
    def analyze(self, parameters: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(parameters, dict):
            raise ValueError("parameters must be an object")
        candidates = []
        seen = set()
        for location in ("query", "body"):
            rows = parameters.get(location, [])
            if not isinstance(rows, list):
                continue
            for row in rows[:500]:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("name") or "")[:128]
                normalized = name.lower().replace("-", "_")
                if not name or _SECRET.search(normalized) or normalized in seen:
                    continue
                seen.add(normalized)
                matches = [
                    {"category": category, "score": score}
                    for category, (names, score) in _RULES.items()
                    if normalized in names or any(normalized.endswith("_" + item) for item in names)
                ]
                if matches:
                    best = max(matches, key=lambda item: item["score"])
                    candidates.append({
                        "name": name, "locations": [location],
                        "category": best["category"], "priority_score": best["score"],
                        "value_exposed": False,
                    })
        candidates.sort(key=lambda item: (-item["priority_score"], item["name"].lower()))
        return {
            "candidates": candidates[:100],
            "count": len(candidates),
            "interpretation": "triage_priority_only_not_a_vulnerability_finding",
        }

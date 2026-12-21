"""Deterministic, explainable prioritization of in-scope investigation gaps."""
from __future__ import annotations

from typing import Any

_CLASS_WEIGHT = {
    "idor": 10, "authorization": 10, "authentication": 9, "ssrf": 9,
    "sql_injection": 9, "business_logic": 9, "xss": 8, "file_upload": 7,
    "ssti": 7, "xxe": 7, "path_traversal": 7, "csrf": 6,
    "information_disclosure": 5, "open_redirect": 4, "rate_limiting": 5,
}
_SENSITIVE = ("admin", "internal", "payment", "checkout", "order", "account", "user", "tenant", "billing", "transfer", "wallet", "profile")


class PriorityEngine:
    """Rank candidates; score is advisory and cannot authorize execution."""

    def rank(self, *, graph: dict[str, Any], coverage: dict[str, Any],
             max_tasks: int | None = None, budget_units: int | None = None) -> dict[str, Any]:
        """Rank every unresolved candidate; optional legacy args are advisory only.

        Priority ordering never deletes work. A downstream scheduler may use scores
        and its live resource governor to choose what to run next, but all candidates
        remain present in this planning artifact.
        """
        nodes = {n.get("node_id"): n for n in graph.get("nodes", []) if isinstance(n, dict)}
        endpoints = {n.get("key"): n for n in nodes.values() if n.get("type") == "endpoint"}
        gaps = coverage.get("gaps", []) if isinstance(coverage, dict) else []
        hypothesis_scores = {}
        for hypothesis in coverage.get("hypotheses", []) if isinstance(coverage, dict) else []:
            if isinstance(hypothesis, dict):
                key = (str(hypothesis.get("endpoint_id") or ""), str(hypothesis.get("vulnerability_class") or "").lower())
                try:
                    hypothesis_scores[key] = max(hypothesis_scores.get(key, 0.0), float(hypothesis.get("score") or 0.0))
                except (TypeError, ValueError):
                    pass
        parameter_counts: dict[str, int] = {}
        high_value_params: dict[str, set[str]] = {}
        for edge in graph.get("edges", []):
            if not isinstance(edge, dict) or edge.get("relation") != "accepts_parameter":
                continue
            target = nodes.get(edge.get("to"), {})
            attrs = target.get("attributes", {}) if isinstance(target, dict) else {}
            endpoint_id = str(attrs.get("endpoint_id") or "")
            param = str(attrs.get("parameter_name") or target.get("label") or "").lower()
            if endpoint_id:
                parameter_counts[endpoint_id] = parameter_counts.get(endpoint_id, 0) + 1
                if param in {"id", "user_id", "account_id", "tenant_id", "role", "owner", "amount", "price", "redirect", "url", "file", "path", "state", "status"}:
                    high_value_params.setdefault(endpoint_id, set()).add(param)
        candidates: dict[tuple[str, str], dict[str, Any]] = {}
        for gap in gaps:
            if not isinstance(gap, dict):
                continue
            endpoint_id = str(gap.get("endpoint_id") or "")
            endpoint_node = endpoints.get(endpoint_id)
            if endpoint_node is None:
                continue
            category = str(gap.get("vulnerability_class") or "general").lower()
            if gap.get("kind") == "endpoint_never_tested":
                category = "general"
            key = (endpoint_id, category)
            path = str(endpoint_node.get("attributes", {}).get("url") or endpoint_node.get("label") or "")
            attrs = endpoint_node.get("attributes", {})
            score = 20.0
            reasons = ["in-scope endpoint has an unresolved coverage gap"]
            class_score = _CLASS_WEIGHT.get(category, 4)
            score += class_score * 2.0
            reasons.append(f"vulnerability class weight={class_score}")
            if any(term in path.lower() for term in _SENSITIVE):
                score += 12
                reasons.append("sensitive application path")
            method = str(attrs.get("method") or "GET").upper()
            if method in {"POST", "PUT", "PATCH", "DELETE"}:
                score += 8
                reasons.append("stateful HTTP method; workflow/access-control review may be valuable")
            if attrs.get("authenticated"):
                score += 6
                reasons.append("authenticated surface")
            param_count = parameter_counts.get(endpoint_id, 0)
            if param_count:
                score += min(4, param_count)
                reasons.append(f"{param_count} observed non-secret parameter name(s)")
            important_params = sorted(high_value_params.get(endpoint_id, set()))
            if important_params:
                score += min(8, 2 * len(important_params))
                reasons.append("high-value parameter names: " + ", ".join(important_params[:6]))
            hypothesis_score = hypothesis_scores.get(key, 0.0)
            if hypothesis_score > 0:
                score += min(10.0, hypothesis_score)
                reasons.append(f"linked threat-model hypothesis score={hypothesis_score:g}")
            if gap.get("kind") in {"hypothesis_without_verification", "agent_task_incomplete"}:
                score += 10
                reasons.append("existing hypothesis or incomplete task requires closure")
            if gap.get("kind") in {"test_incomplete", "stage_incomplete"}:
                score += 5
                reasons.append("previous attempt did not complete")
            if gap.get("kind") == "completed_test_missing_evidence":
                score += 7
                reasons.append("completed test lacks a durable evidence reference")
            score = min(100.0, score)
            row = candidates.setdefault(key, {
                "endpoint_id": endpoint_id, "endpoint": path, "method": method,
                "vulnerability_class": category, "score": score, "reasons": [],
                "gap_kinds": [], "estimated_cost": 1 if category == "general" else 2,
                "status": "recommendation_only",
            })
            row["score"] = max(row["score"], score)
            row["reasons"] = list(dict.fromkeys([*row["reasons"], *reasons]))[:12]
            row["gap_kinds"] = list(dict.fromkeys([*row["gap_kinds"], str(gap.get("kind") or "unknown")]))[:12]
        ranked = sorted(candidates.values(), key=lambda r: (-r["score"], r["endpoint_id"], r["vulnerability_class"]))
        selected = []
        spent = 0
        for row in ranked:
            cost = int(row["estimated_cost"])
            selected.append({**row, "budget_cost": cost, "rank": len(selected) + 1})
            spent += cost
        return {
            "schema_version": "1.0", "scan_id": graph.get("scan_id"),
            "status": "priority_recommendations_only",
            "budget": {
                "units": budget_units,
                "estimated_spent": spent,
                "remaining": (budget_units - spent) if budget_units is not None else None,
                "enforced": False,
            },
            "candidate_count": len(ranked), "selected_count": len(selected),
            "deferred_count": 0,
            "priorities": selected,
            "disclaimer": "Priority scores are deterministic planning hints. They do not establish exploitability, scope permission, or approval.",
        }

    # ---- Stage 2.3: cost-aware ranking of follow-up actions -------------------
    @staticmethod
    def follow_up_value(*, expected_severity: float, evidence_gap: float, est_tokens: int) -> float:
        """(expected-severity x evidence-gap) / estimated-token-cost, per 1k tokens."""
        sev = max(0.0, min(10.0, float(expected_severity)))
        gap = max(0.0, min(1.0, float(evidence_gap)))
        return round((sev * gap) / max(1, int(est_tokens)) * 1000.0, 4)

    def rank_follow_ups(self, candidates: list[dict[str, Any]], *, token_budget: int = 20000,
                        max_items: int = 5) -> list[dict[str, Any]]:
        """Rank cheap/high-value re-checks; policy gates still authorize execution."""
        scored = []
        for c in candidates:
            if not isinstance(c, dict):
                continue
            cls = str(c.get("vulnerability_class") or "general").lower()
            sev = c.get("expected_severity")
            sev = _CLASS_WEIGHT.get(cls, 4) if sev is None else sev
            value = self.follow_up_value(
                expected_severity=sev, evidence_gap=c.get("evidence_gap", 1.0),
                est_tokens=c.get("est_tokens", 2000))
            scored.append({**c, "expected_severity": sev, "value_per_1k_tokens": value})
        scored.sort(key=lambda r: (-r["value_per_1k_tokens"], int(r.get("est_tokens", 2000)),
                                   str(r.get("tool", "")), str(r.get("target", ""))))
        out, spent = [], 0
        for r in scored:
            cost = int(r.get("est_tokens", 2000))
            if len(out) >= max_items or spent + cost > token_budget:
                continue
            out.append({**r, "rank": len(out) + 1})
            spent += cost
        return out

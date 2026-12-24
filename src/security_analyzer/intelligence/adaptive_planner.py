"""Evidence-triggered adaptive investigation planning for RIFTAVYR.

This planner creates explainable, scan-scoped follow-up tasks. It never grants
network permissions and never promotes an observation to a verified finding.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.intelligence.coverage_registry import (
    canonical_vulnerability_class,
    get_endpoint_coverage_registry,
)
from security_analyzer.intelligence.specialist_profiles import (
    profile_skills,
    resolve_specialist_profile,
)
from security_analyzer.utils.redaction import scrub_text

ARTIFACT_PATH = "analysis/adaptive_investigation.json"
POLICY_PATH = "analysis/dynamic_planning_policy.json"
SCHEMA_VERSION = "1.0"

_DEFAULT_POLICY = {
    "enabled": True,
    "auto_dispatch": True,
    "max_active_dynamic_agents": 3,
    "max_depth": 2,
    "max_turns_per_task": 8,
    "max_noop_observations": 8,
    "deadline_at": "",
}

# Signal matching is deliberately deterministic. Agent text can create a
# hypothesis, never a confirmed vulnerability.
_RULES = (
    {
        "trigger_id": "graphql_surface",
        "category": "graphql",
        "skill": "protocols/graphql",
        "specialist": "GraphQL API Specialist",
        "base_score": 5,
        "path_terms": ("graphql",),
        "terms": ("graphql endpoint", "graphql schema", "graphql introspection",
                  "graphql query", "graphql mutation"),
        "reason": "GraphQL surface or schema signal requires protocol and authorization review.",
    },
    {
        "trigger_id": "jwt_authentication",
        "category": "authentication",
        "skill": "vulnerabilities/authentication_jwt",
        "specialist": "Authentication Specialist",
        "base_score": 5,
        "path_terms": ("oauth", "openid", "/token", "/auth", "/login"),
        "param_terms": ("jwt", "access_token", "refresh_token", "id_token"),
        "terms": ("jwt", "json web token", "bearer token", "refresh token",
                  "access token", "oauth callback", "openid"),
        "reason": "Authentication token or OAuth signal requires token-validation review.",
    },
    {
        "trigger_id": "object_identifier",
        "category": "idor",
        "skill": "vulnerabilities/idor",
        "specialist": "Authorization / IDOR Specialist",
        "base_score": 6,
        "path_regex": r"/(?:users?|accounts?|orders?|invoices?|customers?|members?|tenants?)/(?:\{[^}]+\}|:[a-z_]+|\d+|[0-9a-f-]{16,})",
        "param_terms": ("id", "user_id", "userid", "account_id", "tenant_id", "order_id", "customer_id"),
        "terms": ("object identifier", "user id parameter", "account id parameter",
                  "tenant id", "object-level authorization", "bola", "idor"),
        "reason": "Object identifier signal requires object-level authorization comparison.",
    },
    {
        "trigger_id": "webhook_destination",
        "category": "ssrf",
        "skill": "vulnerabilities/ssrf",
        "specialist": "SSRF / API Specialist",
        "base_score": 6,
        "terms": ("webhook destination", "callback url", "destination url",
                  "server-side fetch", "server side fetch", "fetches a supplied url",
                  "url parameter controls destination", "ssrf",
                  "server-side request forgery", "server side request forgery"),
        "param_terms": ("url", "uri", "dest", "destination", "callback", "webhook", "target"),
        "reason": "A server-side destination or callback signal requires a bounded SSRF investigation.",
    },
    {
        "trigger_id": "administrative_surface",
        "category": "authorization",
        "skill": "vulnerabilities/broken_function_level_authorization",
        "specialist": "Function-Level Authorization Specialist",
        "base_score": 6,
        "path_terms": ("/admin", "/administrator", "/management", "/internal"),
        "terms": ("administrative endpoint", "admin api", "privileged operation",
                  "role restricted endpoint", "function-level authorization", "bfla"),
        "reason": "Administrative or privileged surface requires function-level authorization review.",
    },
    {
        "trigger_id": "business_workflow",
        "category": "business_logic",
        "skill": "vulnerabilities/business_logic",
        "specialist": "Business Logic Specialist",
        "base_score": 5,
        "path_terms": ("/checkout", "/payment", "/orders", "/cart", "/coupon",
                       "/transfer", "/refund", "/subscription"),
        "param_terms": ("amount", "price", "quantity", "coupon", "discount", "order_id", "state"),
        "terms": ("payment workflow", "checkout workflow", "price manipulation",
                  "quantity manipulation", "coupon validation", "refund workflow",
                  "order state transition", "business logic"),
        "reason": "Sensitive workflow signal requires a read-only workflow and invariant review.",
    },
    {
        "trigger_id": "javascript_api",
        "category": "api_security",
        "skill": "custom/api_security",
        "specialist": "API Security Specialist",
        "base_score": 4,
        "terms": ("new javascript api", "javascript discovered api", "api endpoint in javascript",
                  "client-side api route", "fetch call discovered", "axios endpoint"),
        "reason": "A newly observed JavaScript API surface requires API contract and access-control review.",
    },
    {
        "trigger_id": "source_map_exposure",
        "category": "information_disclosure",
        "skill": "vulnerabilities/information_disclosure",
        "specialist": "Source Exposure Specialist",
        "base_score": 4,
        "terms": ("source map exposed", "sourcemap exposed", "source map publicly accessible",
                  ".map file exposed", "javascript source map", "sourcemap",
                  "source-map", "exposed sourcemap"),
        "reason": "Source-map exposure signal requires source and sensitive-information review.",
    },
    {
        "trigger_id": "open_redirect_signal",
        "category": "open_redirect",
        "skill": "vulnerabilities/open_redirect",
        "specialist": "Redirect Security Specialist",
        "base_score": 4,
        "param_terms": ("next", "return_url", "redirect_uri", "continue", "return_to"),
        "terms": ("open redirect", "unvalidated redirect", "redirect target controlled by parameter"),
        "reason": "A redirect destination signal requires a bounded redirect validation review.",
    },
    {
        "trigger_id": "injection_sink",
        "category": "sql_injection",
        "skill": "vulnerabilities/sql_injection",
        "specialist": "Injection Analysis Specialist",
        "base_score": 5,
        "terms": ("sql query parameter", "database query sink", "sql concatenation",
                  "raw sql parameter", "sql injection sink", "raw sql query sink",
                  "sql-injection", "sql injection", "sqli"),
        "reason": "A database query sink signal warrants a focused injection review.",
    },
)

_CLASS_SCORE = {
    "ssrf": 6, "idor": 6, "authorization": 6, "authentication": 5,
    "sql_injection": 5, "business_logic": 5, "graphql": 5,
    "information_disclosure": 4, "api_security": 4,
}
_SENSITIVE_PATH_TERMS = (
    "/admin", "/account", "/user", "/tenant", "/payment", "/billing",
    "/order", "/invoice", "/transfer", "/refund",
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _clean(value: Any, limit: int = 2000) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.replace("\x00", " ").replace("\r", " ").replace("\n", " ").split())[:limit]


def _valid_identifier(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value or ""))


def _priority(score: int) -> str:
    if score >= 10:
        return "critical"
    if score >= 8:
        return "high"
    if score >= 5:
        return "normal"
    return "low"


def _policy(raw: dict[str, Any] | None) -> dict[str, Any]:
    result = dict(_DEFAULT_POLICY)
    if isinstance(raw, dict):
        for key in ("enabled", "auto_dispatch"):
            if key in raw:
                if not isinstance(raw[key], bool):
                    raise ValueError(f"dynamic_planning.{key} must be boolean")
                result[key] = raw[key]
        bounds = {
            "max_active_dynamic_agents": (1, 10),
            "max_depth": (0, 5),
            "max_turns_per_task": (1, 80),
            "max_noop_observations": (1, 100),
        }
        for key, (minimum, maximum) in bounds.items():
            if key in raw:
                value = raw[key]
                if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                    raise ValueError(f"dynamic_planning.{key} must be in [{minimum}, {maximum}]")
                result[key] = value
        if raw.get("deadline_at"):
            deadline = str(raw["deadline_at"])
            datetime.fromisoformat(deadline.replace("Z", "+00:00"))
            result["deadline_at"] = deadline
    return result




class _TestWorkspaceCoverage:
    """Minimal fallback for test doubles; production always uses the Step 03 registry."""

    def snapshot(self) -> dict[str, Any]:
        return {"tasks": [], "endpoints": [], "matrix": []}

    def record_task(self, **kwargs: Any) -> dict[str, Any]:
        return dict(kwargs)

    def flush(self) -> None:
        return None


class AdaptiveInvestigationPlanner:
    """Persistent planner backed by scan workspace and Step 03 coverage registry."""

    def __init__(
        self,
        workspace: Any,
        *,
        policy: dict[str, Any] | None = None,
        assessment_mode: str | None = None,
    ) -> None:
        if workspace is None or not getattr(workspace, "scan_id", None):
            raise ValueError("an initialized scan workspace is required")
        if assessment_mode is None:
            project_root = getattr(workspace, "project_root", None)
            if project_root is not None:
                from pathlib import Path

                from security_analyzer.core.config_validation import load_assessment_mode
                selected = Path(project_root) / "config" / "settings.yaml"
                assessment_mode = load_assessment_mode(selected if selected.is_file() else None)
            else:
                from security_analyzer.agent_engine.core.scope_guard import current_assessment_mode
                assessment_mode = current_assessment_mode()
        if assessment_mode not in {"active", "inactive"}:
            raise ValueError("assessment_mode must be 'active' or 'inactive'")
        self.assessment_mode = assessment_mode
        self.safe_mode = assessment_mode == "active"
        self.workspace = workspace
        self.scan_id = str(workspace.scan_id)
        # The production workspace is path-resolvable and uses the shared
        # process cache. Lightweight test workspaces may expose only the
        # atomic JSON interface, so they get an isolated registry instance.
        self.coverage = (
            get_endpoint_coverage_registry(workspace)
            if callable(getattr(workspace, "resolve_path", None))
            else _TestWorkspaceCoverage()
        )
        self.policy = _policy(policy)
        self._lock = threading.RLock()
        self._tasks: dict[str, dict[str, Any]] = {}
        self._fingerprints: dict[str, str] = {}
        self._observations: list[dict[str, Any]] = []
        self._noop_count = 0
        self._stop_reason = ""
        self._pipeline_seed: dict[str, Any] = {}
        try:
            saved_policy = workspace.read_json(POLICY_PATH)
            if saved_policy.get("scan_id") == self.scan_id:
                self.policy = _policy(saved_policy.get("policy"))
        except (FileNotFoundError, AttributeError):
            pass
        try:
            data = workspace.read_json(ARTIFACT_PATH)
            if data.get("scan_id") == self.scan_id:
                self._tasks = {
                    str(k): dict(v) for k, v in (data.get("tasks") or {}).items()
                    if isinstance(k, str) and isinstance(v, dict)
                }
                self._fingerprints = {
                    str(k): str(v) for k, v in (data.get("fingerprints") or {}).items()
                }
                self._observations = [
                    dict(v) for v in (data.get("observations") or []) if isinstance(v, dict)
                ][-1000:]
                self._noop_count = int(data.get("noop_observations") or 0)
                self._stop_reason = str(data.get("stop_reason") or "")
                self._pipeline_seed = dict(data.get("pipeline_seed") or {})
        except (FileNotFoundError, TypeError, ValueError):
            pass

    def initialize(self, *, policy: dict[str, Any] | None = None) -> None:
        if policy is not None:
            self.policy = _policy(policy)
        self.workspace.write_json_atomic(POLICY_PATH, {
            "schema_version": SCHEMA_VERSION,
            "scan_id": self.scan_id,
            "stage_id": "ai_agent_investigation",
            "policy": self.policy,
            "updated_at": _now(),
        })
        self.seed_initial_tasks()
        self.flush()

    def seed_initial_tasks(self) -> int:
        """Mirror Step 03 initial threat-model tasks without re-dispatching them."""
        try:
            snapshot = self.coverage.snapshot()
        except Exception:  # noqa: BLE001
            return 0
        added = 0
        endpoint_by_id = {
            str(item.get("endpoint_id")): item
            for item in snapshot.get("matrix", [])
            if isinstance(item, dict) and item.get("endpoint_id")
        }
        with self._lock:
            for row in snapshot.get("tasks", []):
                if not isinstance(row, dict):
                    continue
                task_id = _clean(row.get("task_id"), 128)
                endpoint_id = _clean(row.get("endpoint_id"), 128)
                category = canonical_vulnerability_class(row.get("vulnerability_class") or "")
                if not task_id or not endpoint_id or not category:
                    continue
                if task_id in self._tasks:
                    continue
                endpoint_row = endpoint_by_id.get(endpoint_id, {})
                task = {
                    "task_id": task_id,
                    "task_kind": "initial_threat_model",
                    "parent_task_id": row.get("parent_task_id") or None,
                    "endpoint_id": endpoint_id,
                    "endpoint_url": _clean(endpoint_row.get("url"), 2048),
                    "method": _clean(endpoint_row.get("method"), 16).upper(),
                    "vulnerability_class": category,
                    "trigger_id": "initial_threat_model",
                    "reason": _clean(row.get("reason") or "Initial deterministic threat-model task.", 1000),
                    "evidence_ids": list(row.get("evidence_ids") or [])[:100],
                    "specialist": _clean(row.get("assigned_agent_id") or "RIFTAVYR investigation agent", 100),
                    "skills": [],
                    "priority": row.get("priority") or "normal",
                    "required_permissions": self._required_permissions(),
                    "assessment_mode": self.assessment_mode,
                    "approval_required_for_active_testing": True,
                    "execution_budget": {"max_turns": self.policy["max_turns_per_task"]},
                    "completion_conditions": [
                        "Record the test outcome and supporting evidence.",
                        "Leave unresolved checks open for `evidence_verification` or human review.",
                    ],
                    "status": row.get("status") or "PLANNED",
                    "assigned_agent_id": row.get("assigned_agent_id") or "",
                    "depth": 0,
                    "created_at": row.get("created_at") or _now(),
                    "updated_at": _now(),
                    "dispatchable": False,
                }
                self._tasks[task_id] = task
                fp = self._fingerprint(endpoint_id, category, "anonymous")
                self._fingerprints.setdefault(fp, task_id)
                added += 1
        return added

    @staticmethod
    def _fingerprint(endpoint_id: str, category: str, identity_id: str) -> str:
        material = "|".join((endpoint_id, category, identity_id or "anonymous"))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _stop_reason_locked(self, coordinator: Any = None) -> str:
        if not self.policy["enabled"]:
            return "dynamic planning disabled by configuration"
        if self._stop_reason:
            return self._stop_reason
        deadline = self.policy.get("deadline_at")
        if deadline:
            try:
                if datetime.now(UTC) >= datetime.fromisoformat(str(deadline).replace("Z", "+00:00")):
                    return "dynamic planning time budget exhausted"
            except ValueError:
                return "invalid dynamic planning deadline"
        if coordinator is not None:
            if getattr(coordinator, "budget_stopped", False):
                return "scan LLM budget exhausted"
            if getattr(coordinator, "reserve_stopped", False):
                return "scan reserve budget exhausted"
            if getattr(coordinator, "operator_paused", False):
                return "scan paused by operator"
            if getattr(coordinator, "is_shutting_down", False):
                return "scan is shutting down"
        return ""

    def dispatch_stop_reason(self, coordinator: Any = None) -> str:
        """Check only hard execution gates; planning caps must not strand queued tasks."""
        if not self.policy.get("enabled", True):
            return "dynamic planning disabled by configuration"
        deadline = self.policy.get("deadline_at")
        if deadline:
            try:
                if datetime.now(UTC) >= datetime.fromisoformat(str(deadline).replace("Z", "+00:00")):
                    return "dynamic planning time budget exhausted"
            except ValueError:
                return "invalid dynamic planning deadline"
        if coordinator is not None:
            if getattr(coordinator, "budget_stopped", False):
                return "scan LLM budget exhausted"
            if getattr(coordinator, "reserve_stopped", False):
                return "scan reserve budget exhausted"
            if getattr(coordinator, "operator_paused", False):
                return "scan paused by operator"
            if getattr(coordinator, "is_shutting_down", False):
                return "scan is shutting down"
        return ""

    def stop_reason(self, coordinator: Any = None) -> str:
        with self._lock:
            reason = self._stop_reason_locked(coordinator)
            if reason and not self._stop_reason:
                self._stop_reason = reason
                self._save_locked()
            return reason

    def _required_permissions(self) -> list[str]:
        permissions = ["in_scope", "read_only"]
        if not self.safe_mode:
            permissions.append("state_changing")
        return permissions

    def _save_locked(self) -> None:
        self.workspace.write_json_atomic(ARTIFACT_PATH, {
            "schema_version": SCHEMA_VERSION,
            "scan_id": self.scan_id,
            "stage_id": "ai_agent_investigation",
            "assessment_mode": self.assessment_mode,
            "tasks": self._tasks,
            "fingerprints": self._fingerprints,
            "observations": self._observations[-1000:],
            "noop_observations": self._noop_count,
            "stop_reason": self._stop_reason,
            "pipeline_seed": self._pipeline_seed,
            "summary": self._summary_locked(),
            "updated_at": _now(),
        })

    def _summary_locked(self) -> dict[str, Any]:
        tasks = list(self._tasks.values())
        dynamic = [t for t in tasks if t.get("task_kind") == "dynamic"]
        return {
            "initial_tasks": len(tasks) - len(dynamic),
            "dynamic_tasks_created": len(dynamic),
            "dynamic_tasks_dispatched": sum(1 for t in dynamic if t.get("status") in {"RUNNING", "COMPLETED"}),
            "dynamic_tasks_pending": sum(1 for t in dynamic if t.get("status") == "PLANNED"),
            "dynamic_tasks_failed": sum(1 for t in dynamic if t.get("status") in {"FAILED", "BLOCKED", "CANCELLED"}),
            "observations_received": len(self._observations),
            "noop_observations": self._noop_count,
            "pipeline_evidence_records": int(self._pipeline_seed.get("evidence_records", 0)),
            "pipeline_tasks_created": int(self._pipeline_seed.get("tasks_created", 0)),
            "stop_reason": self._stop_reason,
        }

    def flush(self) -> None:
        with self._lock:
            self._save_locked()

    def record_exploit_chain_candidates(self, chains: list[dict[str, Any]]) -> dict[str, int]:
        """Persist chain-candidate context for later planning; never auto-dispatch it.

        Only stable IDs, finding/evidence references and candidate state are retained.
        A candidate chain is not a permission grant or an execution instruction.
        """
        safe_rows = []
        for row in chains:
            if not isinstance(row, dict) or not row.get("chain_id"):
                continue
            steps = []
            for step in row.get("steps", []):
                if not isinstance(step, dict) or not step.get("finding_id"):
                    continue
                steps.append({
                    "finding_id": str(step["finding_id"])[:128],
                    "category": str(step.get("category") or "")[:64],
                    "endpoint": str(step.get("endpoint") or "")[:2048],
                    "proof_level": int(step.get("proof_level", 0)),
                    "evidence_ids": [str(value)[:128] for value in step.get("evidence_ids", []) if value][:50],
                })
            if len(steps) < 2:
                continue
            safe_rows.append({"chain_id": str(row["chain_id"])[:128],
                              "state": str(row.get("state") or "candidate"), "steps": steps,
                              "dispatchable": False})
        with self._lock:
            self._pipeline_seed["exploit_chain_candidates"] = safe_rows[:500]
            self._pipeline_seed["exploit_chain_candidate_count"] = len(safe_rows)
            self._pipeline_seed["exploit_chain_candidates_updated_at"] = _now()
            self._save_locked()
        return {"candidate_count": len(safe_rows), "dispatchable_count": 0}

    def progress_counts(self) -> tuple[int, int]:
        """Return (finished, total) investigation tasks from the live task map.

        Kept for backward compatibility; prefer progress_detail() for display,
        which also reports running/failed/pending breakdowns and does not
        collapse an active-but-not-yet-terminal run to a bare (0, N).
        """
        detail = self.progress_detail()
        return detail["completed"], detail["total"]

    _TERMINAL_STATUSES = ("COMPLETED", "FAILED", "BLOCKED", "CANCELLED", "SKIPPED")

    def progress_detail(self) -> dict[str, int]:
        """Return a full status breakdown of investigation tasks from the live task map.

        Every count here reflects an actual recorded task status transition
        (see mark_status/mark_dispatched) -- nothing here is timer-based or
        interpolated. A caller with no tasks yet (total == 0) should treat the
        run as indeterminate rather than inferring a 0% stall.
        """
        with self._lock:
            tasks = list(self._tasks.values())
        counts = {"completed": 0, "running": 0, "failed": 0, "blocked": 0,
                  "cancelled": 0, "skipped": 0, "planned": 0, "total": len(tasks)}
        for task in tasks:
            status = task.get("status")
            if status == "COMPLETED":
                counts["completed"] += 1
            elif status == "RUNNING":
                counts["running"] += 1
            elif status == "FAILED":
                counts["failed"] += 1
            elif status == "BLOCKED":
                counts["blocked"] += 1
            elif status == "CANCELLED":
                counts["cancelled"] += 1
            elif status == "SKIPPED":
                counts["skipped"] += 1
            else:  # PLANNED or any other non-terminal/non-running status
                counts["planned"] += 1
        return counts

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps({
                "schema_version": SCHEMA_VERSION,
                "scan_id": self.scan_id,
                "stage_id": "ai_agent_investigation",
                "tasks": self._tasks,
                "observations": self._observations,
                "summary": self._summary_locked(),
                "stop_reason": self._stop_reason,
                "pipeline_seed": self._pipeline_seed,
            }))

    @staticmethod
    def _matching_rules(endpoint: dict[str, Any], summary: str) -> list[dict[str, Any]]:
        parsed = urlsplit(_clean(endpoint.get("canonical_url") or endpoint.get("url"), 2048))
        path = (parsed.path or "/").lower()
        query_names = endpoint.get("query_param_names") or []
        if not isinstance(query_names, list):
            query_names = []
        param_names = {_clean(x, 64).lower() for x in query_names if isinstance(x, str)}
        body_schema = endpoint.get("request_body_schema")
        if isinstance(body_schema, dict):
            properties = body_schema.get("properties")
            if isinstance(properties, dict):
                param_names.update(_clean(name, 64).lower() for name in properties)
        params = " ".join(sorted(param_names))
        haystack = f"{path} {summary.lower()} {params}"
        matched_rules = []
        for rule in _RULES:
            matched = any(term in haystack for term in rule.get("terms", ()))
            matched = matched or any(term in path for term in rule.get("path_terms", ()))
            matched = matched or bool(set(rule.get("param_terms", ())) & param_names)
            regex = rule.get("path_regex")
            if regex and re.search(regex, path, flags=re.I):
                matched = True
            if matched:
                matched_rules.append(rule)
        return matched_rules

    @staticmethod
    def _payload_summary(payload: Any) -> str:
        if not isinstance(payload, dict):
            return _clean(str(payload), 1800)
        keys = (
            "title", "name", "description", "summary", "template", "template_id",
            "template-id", "matcher_name", "matched_at", "matched-at", "url", "endpoint", "path",
            "info", "matcher",
            "parameter", "parameters", "tags", "type", "category", "operation",
            "operation_id", "method", "finding", "message", "details", "evidence",
            "severity", "technology",
        )
        parts: list[str] = []
        for key in keys:
            value = payload.get(key)
            if isinstance(value, (str, int, float, bool)):
                parts.append(f"{key}: {value}")
            elif isinstance(value, list):
                values = [str(item) for item in value[:20] if isinstance(item, (str, int, float))]
                if values:
                    parts.append(f"{key}: {', '.join(values)}")
            elif isinstance(value, dict):
                nested = [
                    f"{nested_key}={nested_value}"
                    for nested_key, nested_value in value.items()
                    if isinstance(nested_value, (str, int, float, bool))
                ]
                if nested:
                    parts.append(f"{key}: {'; '.join(nested)}")
        return _clean(scrub_text(" | ".join(parts)), 1800)

    def seed_from_stage_artifacts(
        self,
        validated_artifacts: dict[str, dict[str, Any]],
        *,
        inventory: Any,
        max_records: int | None = None,
    ) -> dict[str, int]:
        """Normalize validated prior-stage evidence and create initial adaptive tasks.

        The adapter uses the same deterministic evidence IDs as `evidence_verification`, so
        its later ingestion is idempotent rather than duplicating records.
        """
        from security_analyzer.verification.evidence_adapters import ingest_validated_artifacts
        from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

        store = UnifiedEvidenceStore(self.workspace)
        evidence_summary: dict[str, Any] = {}
        created = 0
        examined = 0
        try:
            evidence_summary = ingest_validated_artifacts(
                store, validated_artifacts
            )
            endpoints = [
                row.to_dict() if callable(getattr(row, "to_dict", None)) else dict(row)
                for row in inventory.all_endpoints()
            ]
            by_id = {str(row.get("endpoint_id")): row for row in endpoints if row.get("endpoint_id")}
            for evidence_id in evidence_summary.get("evidence_ids", []):
                examined += 1
                try:
                    envelope = store.get(evidence_id)
                except KeyError:
                    continue
                endpoint = by_id.get(str(envelope.endpoint_id or ""))
                if endpoint is None:
                    raw_url = str(envelope.target_url or "")
                    parsed = urlsplit(raw_url)
                    method = str(envelope.method or "").upper()
                    matches = [
                        row for row in endpoints
                        if row.get("scope_status") == "in_scope"
                        and not row.get("excluded", False)
                        and (not method or str(row.get("method", "")).upper() == method)
                        and (urlsplit(str(row.get("canonical_url") or row.get("url") or "")).hostname or "").lower()
                            == (parsed.hostname or "").lower()
                        and (urlsplit(str(row.get("canonical_url") or row.get("url") or "")).path or "/")
                            == (parsed.path or "/")
                    ]
                    endpoint = matches[0] if len(matches) == 1 else None
                if not isinstance(endpoint, dict):
                    continue
                if endpoint.get("scope_status") != "in_scope" or endpoint.get("excluded", False):
                    continue
                summary = self._payload_summary(envelope.payload)
                if len(summary) < 12 or not self._matching_rules(endpoint, summary):
                    continue
                result = self.observe(
                    endpoint=endpoint,
                    observation=summary,
                    evidence_id=envelope.evidence_id,
                    agent_id="stage17_pipeline",
                    evidence_ids=[],
                    identity_id="anonymous",
                    count_noop=False,
                )
                created += len(result.get("tasks") or [])
        finally:
            store.close()
        self._pipeline_seed = {
            "artifacts_considered": len(validated_artifacts),
            "evidence_records": int(evidence_summary.get("ingested", 0)),
            "records_examined": examined,
            "tasks_created": created,
            "records_skipped": len(evidence_summary.get("skipped") or []),
        }
        self.flush()
        return dict(self._pipeline_seed)

    def observe(
        self,
        *,
        endpoint: dict[str, Any],
        observation: str,
        evidence_id: str,
        agent_id: str,
        evidence_ids: list[str] | None = None,
        parent_task_id: str = "",
        identity_id: str = "anonymous",
        coordinator: Any = None,
        count_noop: bool = True,
    ) -> dict[str, Any]:
        """Turn a bounded, evidence-backed observation into deterministic tasks."""
        endpoint_id = _clean(endpoint.get("endpoint_id"), 128)
        endpoint_url = _clean(endpoint.get("canonical_url") or endpoint.get("url"), 2048)
        method = _clean(endpoint.get("method") or "GET", 16).upper()
        if not _valid_identifier(endpoint_id) or not endpoint_url or not _valid_identifier(agent_id):
            raise ValueError("observation requires a valid endpoint, URL and agent identifier")
        if not _valid_identifier(evidence_id):
            raise ValueError("a valid unified evidence identifier is required")
        if parent_task_id and not _valid_identifier(parent_task_id):
            raise ValueError("invalid parent_task_id")
        identity = _clean(identity_id or "anonymous", 64) or "anonymous"
        if not _valid_identifier(identity):
            raise ValueError("invalid identity_id")
        if identity != "anonymous":
            coverage_snapshot = self.coverage.snapshot()
            registered_identities = (
                (coverage_snapshot.get("summary") or {}).get("identity_coverage") or {}
            )
            identity_record = registered_identities.get(identity)
            if not isinstance(identity_record, dict):
                raise PermissionError("identity is not registered in the scan authentication inventory")
            if identity_record.get("authenticated") is not True or identity_record.get("session_valid") is not True:
                raise PermissionError("identity does not have a verified authenticated session")
        summary = _clean(scrub_text(observation), 2000)
        if len(summary) < 12:
            raise ValueError("observation must contain at least 12 characters")
        refs = sorted({evidence_id, *[
            _clean(item, 128) for item in (evidence_ids or [])
            if _valid_identifier(_clean(item, 128))
        ]})
        rules = self._matching_rules(endpoint, summary)
        path = (urlsplit(endpoint_url).path or "/").lower()

        with self._lock:
            if parent_task_id and parent_task_id not in self._tasks:
                raise ValueError("parent_task_id does not reference an existing adaptive task")
            stopped = self._stop_reason_locked(coordinator)
            observation_row = {
                "observation_id": "obs_" + hashlib.sha256(
                    f"{self.scan_id}|{evidence_id}".encode()
                ).hexdigest()[:20],
                "evidence_id": evidence_id,
                "endpoint_id": endpoint_id,
                "agent_id": agent_id,
                "parent_task_id": parent_task_id or None,
                "summary": summary,
                "created_at": _now(),
                "trigger_ids": [rule["trigger_id"] for rule in rules],
                "task_ids": [],
                "status": "RECEIVED",
            }
            if not any(row.get("evidence_id") == evidence_id for row in self._observations):
                self._observations.append(observation_row)
            if stopped:
                observation_row["status"] = "PLANNING_STOPPED"
                observation_row["stop_reason"] = stopped
                self._save_locked()
                return {"observation": observation_row, "tasks": [], "stop_reason": stopped}

            created: list[dict[str, Any]] = []
            for rule in rules:
                category = canonical_vulnerability_class(rule["category"])
                fingerprint = self._fingerprint(endpoint_id, category, identity)
                existing_id = self._fingerprints.get(fingerprint)
                if existing_id:
                    existing = self._tasks.get(existing_id, {})
                    if existing.get("status") in {"PLANNED", "RUNNING", "COMPLETED"}:
                        continue
                depth = 1
                if parent_task_id and parent_task_id in self._tasks:
                    depth = int(self._tasks[parent_task_id].get("depth") or 0) + 1
                if depth > self.policy["max_depth"]:
                    continue
                base = int(rule["base_score"])
                sensitive = any(term in path for term in _SENSITIVE_PATH_TERMS)
                authenticated = identity != "anonymous" or bool(endpoint.get("authenticated"))
                score = base + int(sensitive) + int(authenticated) + min(2, len(refs) - 1)
                task_id = "dyn_" + hashlib.sha256(
                    f"{self.scan_id}|{endpoint_id}|{category}|{identity}|{rule['trigger_id']}".encode()
                ).hexdigest()[:20]
                if task_id in self._tasks:
                    continue
                specialist_profile = resolve_specialist_profile(category)
                specialist_name = specialist_profile.name if specialist_profile else rule["specialist"]
                specialist_skill_list = (
                    profile_skills(specialist_profile)
                    if specialist_profile else [rule["skill"]]
                )
                task = {
                    "task_id": task_id,
                    "task_kind": "dynamic",
                    "specialist_profile": specialist_profile.profile_id if specialist_profile else "",
                    "parent_task_id": parent_task_id or None,
                    "endpoint_id": endpoint_id,
                    "endpoint_url": endpoint_url,
                    "method": method,
                    "identity_id": identity,
                    "vulnerability_class": category,
                    "trigger_id": rule["trigger_id"],
                    "reason": rule["reason"],
                    "discovery_summary": summary,
                    "evidence_ids": refs,
                    "specialist": specialist_name,
                    "skills": specialist_skill_list,
                    "priority_score": score,
                    "priority": _priority(score),
                    "required_permissions": self._required_permissions(),
                    "assessment_mode": self.assessment_mode,
                    "approval_required_for_active_testing": True,
                    "execution_budget": {
                        "max_turns": self.policy["max_turns_per_task"],
                    },
                    "completion_conditions": [
                        "Record the test outcome using the coverage tool.",
                        "Attach valid unified evidence IDs for observations and test results.",
                        "Report unresolved checks as open items.",
                        "Do not mark a vulnerability confirmed; `evidence_verification` is the verification authority.",
                    ],
                    "status": "PLANNED",
                    "assigned_agent_id": "",
                    "depth": depth,
                    "dispatchable": True,
                    "dispatch_attempts": 0,
                    "history": [{"status": "PLANNED", "recorded_at": _now(), "reason": "Created from a new evidence-backed discovery."}],
                    "created_at": _now(),
                    "updated_at": _now(),
                }
                self._tasks[task_id] = task
                self._fingerprints[fingerprint] = task_id
                try:
                    self.coverage.record_task(
                        task_id=task_id,
                        endpoint_id=endpoint_id,
                        vulnerability_class=category,
                        identity_id=identity,
                        status="PLANNED",
                        agent_id="",
                        parent_task_id=parent_task_id,
                        priority=task["priority"],
                        reason=task["reason"],
                        evidence_ids=refs,
                    )
                except Exception:  # noqa: BLE001
                    # Roll back local creation rather than leave a task that the
                    # Step 03 coverage ledger cannot represent.
                    self._tasks.pop(task_id, None)
                    self._fingerprints.pop(fingerprint, None)
                    task = None
                    continue
                created.append(dict(task))
                observation_row["task_ids"].append(task_id)

            if created:
                observation_row["status"] = "TASKS_CREATED"
                self._noop_count = 0
            else:
                observation_row["status"] = "NO_FOLLOW_UP"
                if count_noop:
                    self._noop_count += 1
            if count_noop and self._noop_count >= self.policy["max_noop_observations"]:
                self._stop_reason = "no useful new tasks generated within configured observation budget"
            self._save_locked()
            return {
                "observation": observation_row,
                "tasks": created,
                "stop_reason": self._stop_reason,
            }

    def pending_dispatchable(self, *, limit: int = 10) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
            raise ValueError("limit must be between 1 and 20")
        rank = {"critical": 0, "high": 1, "normal": 2, "low": 3}
        with self._lock:
            rows = [
                dict(task) for task in self._tasks.values()
                if task.get("task_kind") == "dynamic"
                and task.get("dispatchable") is True
                and task.get("status") == "PLANNED"
            ]
        rows.sort(key=lambda task: (
            rank.get(task.get("priority"), 4),
            task.get("created_at", ""),
            task.get("task_id", ""),
        ))
        return rows[:limit]

    def finalize_if_quiescent(self) -> str:
        """Record a deterministic stop when all generated specialist work is terminal."""
        with self._lock:
            dynamic = [task for task in self._tasks.values() if task.get("task_kind") == "dynamic"]
            if dynamic and not any(task.get("status") in {"PLANNED", "RUNNING"} for task in dynamic):  # noqa: SIM102
                if not self._stop_reason:
                    self._stop_reason = "all dynamically generated investigation tasks are terminal"
                    self._save_locked()
            return self._stop_reason

    def mark_dispatched(self, task_id: str, agent_id: str) -> dict[str, Any]:
        if not _valid_identifier(task_id) or not _valid_identifier(agent_id):
            raise ValueError("invalid task or agent identifier")
        with self._lock:
            task = self._tasks[task_id]
            if task.get("status") != "PLANNED":
                raise ValueError("only planned tasks can be dispatched")
            task.setdefault("history", []).append({
                "status": task.get("status", "PLANNED"),
                "recorded_at": _now(),
                "reason": "Dispatched to a bounded specialist agent.",
            })
            task["history"] = task["history"][-50:]
            task["status"] = "RUNNING"
            task["assigned_agent_id"] = agent_id
            task["dispatch_attempts"] = int(task.get("dispatch_attempts") or 0) + 1
            task["updated_at"] = _now()
            self.coverage.record_task(
                task_id=task_id,
                endpoint_id=task["endpoint_id"],
                vulnerability_class=task["vulnerability_class"],
                identity_id=task.get("identity_id") or "anonymous",
                status="RUNNING",
                agent_id=agent_id,
                parent_task_id=task.get("parent_task_id") or "",
                priority=task["priority"],
                reason=task["reason"],
                evidence_ids=task["evidence_ids"],
            )
            self._save_locked()
            return dict(task)


    def reconcile_interrupted_tasks(
        self, *, active_agent_ids: set[str], max_dispatch_attempts: int = 2,
    ) -> dict[str, int]:
        """Requeue bounded RUNNING tasks whose specialist did not survive restart.

        A task is never replayed while its assigned agent is still active. The
        retry count is bounded so repeated crashes cannot create an infinite loop.
        """
        if not isinstance(active_agent_ids, set) or any(
            not isinstance(item, str) for item in active_agent_ids
        ):
            raise ValueError("active_agent_ids must be a set of agent identifiers")
        if type(max_dispatch_attempts) is not int or not 1 <= max_dispatch_attempts <= 5:
            raise ValueError("max_dispatch_attempts must be between 1 and 5")
        result = {"requeued": 0, "failed": 0, "still_running": 0}
        with self._lock:
            for task_id, task in self._tasks.items():
                if task.get("status") != "RUNNING":
                    continue
                assigned = str(task.get("assigned_agent_id") or "")
                if assigned and assigned in active_agent_ids:
                    result["still_running"] += 1
                    continue
                attempts = int(task.get("dispatch_attempts") or 0)
                retry = attempts < max_dispatch_attempts
                next_status = "PLANNED" if retry else "FAILED"
                reason = (
                    "Specialist agent was interrupted; task safely returned to the queue."
                    if retry else
                    "Specialist agent was interrupted and the bounded dispatch retry limit was reached."
                )
                task.setdefault("history", []).append({
                    "status": "RUNNING",
                    "recorded_at": _now(),
                    "reason": reason,
                })
                task["history"] = task["history"][-50:]
                task["status"] = next_status
                task["failure_reason"] = reason
                task["assigned_agent_id"] = None
                task["updated_at"] = _now()
                self.coverage.record_task(
                    task_id=task_id,
                    endpoint_id=task["endpoint_id"],
                    vulnerability_class=task["vulnerability_class"],
                    identity_id=task.get("identity_id") or "anonymous",
                    status=next_status,
                    agent_id="",
                    parent_task_id=task.get("parent_task_id") or "",
                    priority=task["priority"],
                    reason=reason,
                    evidence_ids=task.get("evidence_ids") or [],
                )
                result["requeued" if retry else "failed"] += 1
            if result["requeued"] or result["failed"]:
                self._save_locked()
        return result

    def mark_status(self, task_id: str, status: str, *, reason: str = "") -> dict[str, Any]:
        normalized = _clean(status, 32).upper()
        if normalized not in {"PLANNED", "RUNNING", "COMPLETED", "FAILED", "SKIPPED", "BLOCKED", "CANCELLED"}:
            raise ValueError("invalid adaptive task status")
        with self._lock:
            task = self._tasks[task_id]
            task.setdefault("history", []).append({
                "status": task.get("status", "PLANNED"),
                "recorded_at": _now(),
                "reason": _clean(reason, 1000) or f"Transitioned to {normalized}.",
            })
            task["history"] = task["history"][-50:]
            task["status"] = normalized
            task["failure_reason"] = _clean(reason, 1000)
            task["updated_at"] = _now()
            self.coverage.record_task(
                task_id=task_id,
                endpoint_id=task["endpoint_id"],
                vulnerability_class=task["vulnerability_class"],
                identity_id=task.get("identity_id") or "anonymous",
                status=normalized,
                agent_id=task.get("assigned_agent_id", ""),
                parent_task_id=task.get("parent_task_id") or "",
                priority=task["priority"],
                reason=task.get("failure_reason") or task["reason"],
                evidence_ids=task.get("evidence_ids") or [],
            )
            self._save_locked()
            return dict(task)

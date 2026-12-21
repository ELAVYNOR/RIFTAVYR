"""Endpoint-level, vulnerability-class and identity coverage registry.

The registry is machine-observed where the pipeline records executions and
explicitly labels agent self-reports. It is scan-scoped, resumable, and keeps
NOT_APPLICABLE distinct from NOT_TESTED.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import weakref
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.utils.redaction import scrub_text

REGISTRY_PATH = "coverage/endpoint_coverage.json"
SCHEMA_VERSION = "1.0"

VULNERABILITY_CLASSES = (
    "authentication",
    "authorization",
    "idor",
    "vertical_privilege_escalation",
    "business_logic",
    "sql_injection",
    "nosql_injection",
    "xss",
    "ssrf",
    "csrf",
    "ssti",
    "path_traversal",
    "xxe",
    "open_redirect",
    "information_disclosure",
    "file_upload",
    "rate_limiting",
)

TEST_STATUSES = frozenset({
    "PLANNED", "RUNNING", "COMPLETED", "FAILED", "SKIPPED",
    "NOT_APPLICABLE", "BLOCKED", "CANCELLED",
})
TASK_STATUSES = frozenset({
    "PLANNED", "RUNNING", "COMPLETED", "FAILED", "SKIPPED",
    "BLOCKED", "CANCELLED",
})
OUTCOMES = frozenset({
    "reported", "no_issue_found", "ruled_out", "not_applicable",
    "needs_follow_up", "unknown",
})

_CLASS_ALIASES = {
    "idor_bola": "idor",
    "bola": "idor",
    "object_level_authorization": "idor",
    "broken_object_level_authorization": "idor",
    "broken_authentication_enforcement": "authentication",
    "authentication_enforcement": "authentication",
    "auth": "authentication",
    "authn": "authentication",
    "authz": "authorization",
    "access_control": "authorization",
    "broken_function_level_authorization": "authorization",
    "vertical_privilege_escalation": "vertical_privilege_escalation",
    "business_logic_flaw": "business_logic",
    "command_injection": "sql_injection",
    "cross_site_scripting": "xss",
    "open_redirect": "open_redirect",
    "path_traversal_lfi_rfi": "path_traversal",
    "insecure_file_uploads": "file_upload",
    "weak_password_detection": "authentication",
    "idor_object_level_authorization": "idor",
    "object_level_access_control": "idor",
    "sql_injection_sqli": "sql_injection",
    "xss_cross_site_scripting": "xss",
    "server_side_request_forgery": "ssrf",
    "cross_site_request_forgery": "csrf",
    "authentication_bypass": "authentication",
    "authorization_bypass": "authorization",
    "function_level_authz": "authorization",
    "jwt_auth": "authentication",
}
_HIGH_RISK_PATH = re.compile(
    r"(?:^|/)(?:admin|administrator|internal|manage|management|payment|payments|"
    r"checkout|orders?|users?|accounts?|profile|tenant|billing|wallet|transfer)(?:/|$)",
    re.IGNORECASE,
)
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_CACHE_LOCK = threading.RLock()
_REGISTRY_CACHE: weakref.WeakValueDictionary[str, "EndpointCoverageRegistry"] = weakref.WeakValueDictionary()


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _clean(value: Any, limit: int = 512) -> str:
    if value is None:
        return ""
    return scrub_text(str(value).strip())[:limit]


def canonical_vulnerability_class(value: str) -> str:
    raw = re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")
    if not raw or len(raw) > 64:
        raise ValueError("vulnerability_class must be 1-64 normalized characters")
    return _CLASS_ALIASES.get(raw, raw)


def _test_key(endpoint_id: str, vulnerability_class: str, identity_id: str) -> str:
    material = "\x1f".join((endpoint_id, vulnerability_class, identity_id))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


class EndpointCoverageRegistry:
    """One scan's durable endpoint/test/task coverage state."""

    def __init__(self, workspace: Any) -> None:
        if workspace is None or not getattr(workspace, "scan_id", None):
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace
        self.scan_id = str(workspace.scan_id)
        self.path = workspace.resolve_path(REGISTRY_PATH)
        self._lock = threading.RLock()
        self._pending_mutations = 0
        self._checkpoint_interval = 16
        self._data: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "scan_id": self.scan_id,
            "created_at": _now(),
            "updated_at": _now(),
            "endpoints": {},
            "identities": {},
            "tests": {},
            "tasks": {},
            "hypotheses": {},
            "stage_runs": {},
            "unmapped_agent_coverage": [],
        }
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            payload = self.workspace.read_json(REGISTRY_PATH)
        except Exception as exc:
            raise ValueError(
                f"Cannot restore endpoint coverage registry ({type(exc).__name__})"
            ) from exc
        if payload.get("scan_id") != self.scan_id:
            raise ValueError("endpoint coverage registry belongs to a different scan")
        if payload.get("schema_version") not in {"1.0"}:
            raise ValueError("unsupported endpoint coverage registry schema")
        for key in ("endpoints", "identities", "tests", "tasks", "hypotheses", "stage_runs"):
            if not isinstance(payload.get(key, {}), dict):
                raise ValueError(f"coverage registry field {key!r} must be an object")
        if not isinstance(payload.get("unmapped_agent_coverage", []), list):
            raise ValueError("unmapped_agent_coverage must be an array")
        self._data.update(payload)

    def _save_locked(self) -> None:
        self._data["updated_at"] = _now()
        self.workspace.write_json_atomic(REGISTRY_PATH, self._data)
        self._pending_mutations = 0

    def _checkpoint_locked(self) -> None:
        """Batch hot-path test/task writes; stage boundaries force a full checkpoint."""
        self._pending_mutations += 1
        if self._pending_mutations >= self._checkpoint_interval:
            self._save_locked()

    @staticmethod
    def _endpoint_payload(endpoint: Any) -> dict[str, Any]:
        raw = endpoint.to_dict() if hasattr(endpoint, "to_dict") else endpoint
        if not isinstance(raw, dict):
            raise TypeError("endpoint must be an EndpointRecord or object")
        endpoint_id = _clean(raw.get("endpoint_id"), 128)
        if not _IDENTIFIER_RE.fullmatch(endpoint_id):
            raise ValueError("endpoint has an invalid endpoint_id")
        url = _clean(raw.get("canonical_url") or raw.get("url"), 2048)
        parsed = urlsplit(url)
        path = _clean(raw.get("path") or parsed.path or "/", 1024)
        hostname = _clean(raw.get("hostname") or parsed.hostname or "", 253).lower()
        method = _clean(raw.get("method") or "GET", 32).upper()
        if not hostname or not path:
            raise ValueError("endpoint is missing hostname or path")
        return {
            "endpoint_id": endpoint_id,
            "url": url,
            "hostname": hostname,
            "path": path,
            "method": method,
            "scope_status": _clean(raw.get("scope_status") or "in_scope", 32),
            "excluded": bool(raw.get("excluded", False)),
            "discovered": bool(raw.get("discovered", True)),
            "reachable": raw.get("reachable") if raw.get("reachable") in (True, False, None) else None,
            "authenticated": bool(raw.get("authenticated", False)),
            "auth_contexts": sorted({
                _clean(v, 128) for v in (raw.get("auth_contexts") or [])
                if _clean(v, 128)
            }),
            "discovery_sources": sorted({
                _clean(v, 128) for v in (raw.get("discovery_sources") or [])
                if _clean(v, 128)
            }),
            "tags": sorted({
                _clean(v, 128) for v in (raw.get("tags") or [])
                if _clean(v, 128)
            }),
            "first_seen": _clean(raw.get("first_observed"), 64) or _now(),
            "last_seen": _clean(raw.get("last_observed"), 64) or _now(),
        }

    def register_endpoints(self, endpoints: list[Any], *, persist: bool = True) -> int:
        """Merge a batch of canonical inventory endpoints without per-row disk writes."""
        merged = 0
        with self._lock:
            for raw in endpoints:
                try:
                    item = self._endpoint_payload(raw)
                except (TypeError, ValueError):
                    continue
                endpoint_id = item["endpoint_id"]
                existing = self._data["endpoints"].get(endpoint_id)
                if existing is None:
                    item["first_seen"] = _now()
                    self._data["endpoints"][endpoint_id] = item
                else:
                    was_placeholder = not bool(existing.get("discovered", True))
                    if was_placeholder:
                        existing.update(item)
                    for key in ("auth_contexts", "discovery_sources", "tags"):
                        existing[key] = sorted(set(existing.get(key, [])) | set(item[key]))
                    if item["reachable"] is True or existing.get("reachable") is None:
                        existing["reachable"] = item["reachable"]
                    existing["authenticated"] = bool(existing.get("authenticated") or item["authenticated"])
                    existing["excluded"] = bool(existing.get("excluded") or item["excluded"])
                    if item["scope_status"] != "in_scope":
                        existing["scope_status"] = item["scope_status"]
                    existing["discovered"] = bool(existing.get("discovered") or item["discovered"])
                    existing["last_seen"] = item["last_seen"]
                    existing["url"] = item["url"] or existing.get("url", "")
                merged += 1
            if merged and persist:
                self._save_locked()
        return merged

    def register_identity(
        self,
        identity_id: str,
        *,
        role: str = "",
        authenticated: bool = False,
        session_valid: bool | None = None,
        status: str = "",
        source: str = "auth_session_lifecycle",
    ) -> dict[str, Any]:
        identity = _clean(identity_id, 64)
        if not _IDENTIFIER_RE.fullmatch(identity):
            raise ValueError("invalid identity_id")
        with self._lock:
            row = self._data["identities"].get(identity, {})
            row.update({
                "identity_id": identity,
                "role": _clean(role, 64),
                "authenticated": bool(authenticated),
                "session_valid": session_valid if isinstance(session_valid, bool) else None,
                "status": _clean(status, 64),
                "source": _clean(source, 64),
                "updated_at": _now(),
            })
            self._data["identities"][identity] = row
            self._save_locked()
            return dict(row)

    def record_stage(
        self, stage_id: str, *, status: str, reason: str = "",
        metrics: dict[str, Any] | None = None,
    ) -> None:
        stage = _clean(stage_id, 128)
        if not stage:
            raise ValueError("stage_id is required")
        with self._lock:
            self._data["stage_runs"][stage] = {
                "stage_id": stage,
                "status": _clean(status, 32).upper(),
                "reason": _clean(reason, 1000),
                "metrics": dict(metrics or {}),
                "recorded_at": _now(),
            }
            self._save_locked()

    def record_test(
        self,
        *,
        endpoint_id: str,
        vulnerability_class: str,
        identity_id: str = "anonymous",
        status: str = "COMPLETED",
        outcome: str | None = None,
        source: str = "pipeline",
        stage_id: str = "",
        task_id: str = "",
        evidence_ids: list[str] | tuple[str, ...] = (),
        evidence: str = "",
        reason: str = "",
        agent_id: str = "",
        verification_status: str = "",
        finding_id: str = "",
    ) -> dict[str, Any]:
        endpoint = _clean(endpoint_id, 128)
        identity = _clean(identity_id or "anonymous", 64)
        if not _IDENTIFIER_RE.fullmatch(endpoint):
            raise ValueError("invalid endpoint_id")
        if not _IDENTIFIER_RE.fullmatch(identity):
            raise ValueError("invalid identity_id")
        category = canonical_vulnerability_class(vulnerability_class)
        state = _clean(status, 32).upper()
        if state not in TEST_STATUSES:
            raise ValueError(f"invalid test status: {status!r}")
        result = _clean(outcome, 64).lower().replace("-", "_").replace(" ", "_") if outcome else ""
        if result and result not in OUTCOMES:
            raise ValueError(f"invalid test outcome: {outcome!r}")
        evidence_text = _clean(evidence, 2000)
        why = _clean(reason, 1000)
        refs = sorted({
            _clean(item, 128) for item in evidence_ids
            if isinstance(item, str) and _clean(item, 128)
        })[:100]
        if result in {"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"} and not (evidence_text or refs or why):
            raise ValueError(f"outcome {result!r} requires evidence or a reason")
        if state == "NOT_APPLICABLE" and result != "not_applicable":
            raise ValueError("NOT_APPLICABLE status requires not_applicable outcome")
        if result == "not_applicable" and state != "NOT_APPLICABLE":
            raise ValueError("not_applicable outcome requires NOT_APPLICABLE status")
        if state in {"FAILED", "SKIPPED", "BLOCKED", "CANCELLED"} and not why:
            raise ValueError(f"status {state!r} requires a reason")
        key = _test_key(endpoint, category, identity)
        attempt = {
            "status": state,
            "outcome": result or None,
            "source": _clean(source, 64),
            "stage_id": _clean(stage_id, 128),
            "task_id": _clean(task_id, 128),
            "evidence_ids": refs,
            "evidence": evidence_text,
            "reason": why,
            "agent_id": _clean(agent_id, 128),
            "verification_status": _clean(verification_status, 32).upper(),
            "finding_id": _clean(finding_id, 128),
            "recorded_at": _now(),
        }
        with self._lock:
            known_endpoint = self._data["endpoints"].get(endpoint)
            if known_endpoint is not None and (
                known_endpoint.get("scope_status") == "out_of_scope"
                or known_endpoint.get("excluded", False)
            ):
                raise PermissionError("coverage cannot record tests for out-of-scope or excluded endpoints")
            if identity not in self._data["identities"] and identity not in {"agent_reported", "unassigned"}:
                self._data["identities"][identity] = {
                    "identity_id": identity,
                    "role": "",
                    "authenticated": False if identity == "anonymous" else None,
                    "session_valid": None,
                    "status": "unclassified",
                    "source": _clean(source, 64),
                    "updated_at": _now(),
                }
            if endpoint not in self._data["endpoints"]:
                self._data["endpoints"][endpoint] = {
                    "endpoint_id": endpoint, "url": "", "hostname": "",
                    "path": "", "method": "", "scope_status": "unknown",
                    "excluded": False, "discovered": False, "reachable": None,
                    "authenticated": False, "auth_contexts": [],
                    "discovery_sources": [], "tags": [],
                    "first_seen": _now(), "last_seen": _now(),
                }
            row = self._data["tests"].get(key)
            if row is None:
                row = {
                    "test_id": key,
                    "endpoint_id": endpoint,
                    "vulnerability_class": category,
                    "identity_id": identity,
                    "attempts": [],
                }
                self._data["tests"][key] = row
            row["attempts"].append(attempt)
            if len(row["attempts"]) > 100:
                row["attempts"] = row["attempts"][-100:]
            row.update(attempt)
            row["test_id"] = key
            row["endpoint_id"] = endpoint
            row["vulnerability_class"] = category
            row["identity_id"] = identity
            self._checkpoint_locked()
            return dict(row)

    def record_task(
        self,
        *,
        task_id: str,
        endpoint_id: str,
        vulnerability_class: str,
        identity_id: str = "anonymous",
        status: str = "PLANNED",
        agent_id: str = "",
        parent_task_id: str = "",
        priority: str | None = None,
        reason: str = "",
        evidence_ids: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        task = _clean(task_id, 128)
        endpoint = _clean(endpoint_id, 128)
        state = _clean(status, 32).upper()
        if not _IDENTIFIER_RE.fullmatch(task) or not _IDENTIFIER_RE.fullmatch(endpoint):
            raise ValueError("task_id and endpoint_id must be valid identifiers")
        if state not in TASK_STATUSES:
            raise ValueError(f"invalid task status: {status!r}")
        category = canonical_vulnerability_class(vulnerability_class)
        requested_priority = _clean(priority, 16).lower() if priority else ""
        if requested_priority and requested_priority not in {"low", "normal", "high", "critical"}:
            raise ValueError("invalid task priority")
        refs = sorted({
            _clean(value, 128) for value in evidence_ids
            if isinstance(value, str) and _clean(value, 128)
        })
        why = _clean(reason, 1000)
        with self._lock:
            endpoint_record = self._data["endpoints"].get(endpoint)
            if (
                endpoint_record is None
                or not endpoint_record.get("discovered", True)
                or endpoint_record.get("scope_status") != "in_scope"
                or endpoint_record.get("excluded", False)
            ):
                raise ValueError("task endpoint is not an eligible in-scope discovered endpoint")
            existing = self._data["tasks"].get(task, {})
            parent_id = _clean(parent_task_id, 128) or existing.get("parent_task_id", "")
            if parent_id and (parent_id == task or parent_id not in self._data["tasks"]):
                raise ValueError("parent_task_id does not reference a different existing task")
            identity = _clean(identity_id or existing.get("identity_id") or "anonymous", 64)
            if not _IDENTIFIER_RE.fullmatch(identity):
                raise ValueError("invalid task identity_id")
            created = existing.get("created_at") or _now()
            history = list(existing.get("history") or [])
            if existing and existing.get("status") != state:
                history.append({
                    "status": existing.get("status"),
                    "recorded_at": existing.get("updated_at") or created,
                    "reason": existing.get("reason", ""),
                })
            combined_evidence = sorted(set(existing.get("evidence_ids") or []) | set(refs))
            row = {
                "task_id": task,
                "parent_task_id": parent_id,
                "endpoint_id": endpoint,
                "vulnerability_class": category,
                "identity_id": identity,
                "assigned_agent_id": _clean(agent_id, 128) or existing.get("assigned_agent_id", ""),
                "priority": requested_priority or existing.get("priority") or "normal",
                "status": state,
                "reason": why or existing.get("reason", ""),
                "evidence_ids": combined_evidence,
                "history": history[-50:],
                "created_at": created,
                "updated_at": _now(),
            }
            if existing.get("hypothesis_id"):
                row["hypothesis_id"] = existing["hypothesis_id"]
            self._data["tasks"][task] = row
            self._checkpoint_locked()
            return dict(row)

    def ingest_hypotheses(
        self,
        hypotheses: list[dict[str, Any]],
        *,
        evidence_by_hypothesis: dict[str, list[str]] | None = None,
    ) -> dict[str, int]:
        """Persist validated threat-model hypotheses and create linked planned tasks."""
        evidence_map = evidence_by_hypothesis or {}
        mapped = unmapped = tasks_created = 0
        for item in hypotheses:
            if not isinstance(item, dict):
                continue
            hypothesis_id = _clean(item.get("hypothesis_id"), 128)
            endpoint_url = str(item.get("endpoint") or "").strip()
            method = str(item.get("method") or "GET").strip().upper()
            category_raw = _clean(item.get("category"), 128)
            if not _IDENTIFIER_RE.fullmatch(hypothesis_id) or not endpoint_url or not category_raw:
                continue
            category = canonical_vulnerability_class(category_raw)
            parsed = urlsplit(endpoint_url)
            host = (parsed.hostname or "").lower().rstrip(".")
            path = parsed.path or "/"
            matches: list[str] = []
            supplied_endpoint_id = _clean(item.get("endpoint_id"), 128)
            with self._lock:
                supplied = self._data["endpoints"].get(supplied_endpoint_id)
                if (
                    supplied is not None
                    and supplied.get("discovered", True)
                    and supplied.get("scope_status") == "in_scope"
                    and not supplied.get("excluded", False)
                    and supplied.get("method") == method
                    and supplied.get("hostname") == host
                    and supplied.get("path") == path
                ):
                    matches = [supplied_endpoint_id]
                else:
                    for candidate_id, endpoint in self._data["endpoints"].items():
                        if not endpoint.get("discovered", True) or endpoint.get("scope_status") != "in_scope":
                            continue
                        if endpoint.get("method") != method or endpoint.get("hostname") != host:
                            continue
                        if endpoint.get("url") == endpoint_url:
                            matches = [candidate_id]
                            break
                        if endpoint.get("path") == path:
                            matches.append(candidate_id)
            endpoint_id = matches[0] if len(matches) == 1 else ""
            mapped += int(bool(endpoint_id))
            unmapped += int(not bool(endpoint_id))
            try:
                score = float(item.get("score") or 0)
            except (TypeError, ValueError):
                score = 0.0
            priority = "high" if score >= 5 else "normal" if score >= 3 else "low"
            identity_id = _clean(item.get("identity_id") or "anonymous", 64)
            if not _IDENTIFIER_RE.fullmatch(identity_id):
                identity_id = "anonymous"
            task_id = f"hypothesis-{hypothesis_id}"
            evidence_ids = sorted({
                _clean(v, 128) for v in evidence_map.get(hypothesis_id, [])
                if _clean(v, 128)
            })
            row = {
                "hypothesis_id": hypothesis_id,
                "endpoint_id": endpoint_id or None,
                "endpoint": endpoint_url,
                "method": method,
                "identity_id": identity_id,
                "vulnerability_class": category,
                "assigned_agent_id": _clean(item.get("agent_id"), 128),
                "skill": _clean(item.get("skill"), 128),
                "capability": _clean(item.get("capability"), 128),
                "score": score,
                "priority": priority,
                "task_id": task_id if endpoint_id else None,
                "evidence_ids": evidence_ids,
                "status": _clean(item.get("status") or "hypothesis_only", 64).upper(),
                "verified": False,
                "verification_status": "UNVERIFIED",
                "finding_id": "",
                "mapping_status": "mapped" if endpoint_id else "unmapped",
                "created_at": _now(),
                "updated_at": _now(),
            }
            with self._lock:
                existing = self._data["hypotheses"].get(hypothesis_id, {})
                for key in ("verified", "verification_status", "finding_id", "verified_at", "created_at"):
                    if key in existing:
                        row[key] = existing[key]
                self._data["hypotheses"][hypothesis_id] = row
            if endpoint_id:
                with self._lock:
                    task_exists = task_id in self._data["tasks"]
                    if task_exists:
                        task = self._data["tasks"][task_id]
                        task["evidence_ids"] = sorted(
                            set(task.get("evidence_ids") or []) | set(evidence_ids)
                        )
                        task["hypothesis_id"] = hypothesis_id
                        task["updated_at"] = _now()
                if not task_exists:
                    try:
                        self.record_task(
                            task_id=task_id,
                            endpoint_id=endpoint_id,
                            vulnerability_class=category,
                            identity_id=identity_id,
                            status="PLANNED",
                            agent_id=str(item.get("agent_id") or ""),
                            priority=priority,
                            reason=f"Threat-model hypothesis {hypothesis_id}: {category}",
                            evidence_ids=evidence_ids,
                        )
                        with self._lock:
                            self._data["tasks"][task_id]["hypothesis_id"] = hypothesis_id
                            self._checkpoint_locked()
                        tasks_created += 1
                    except (ValueError, PermissionError):
                        pass
        with self._lock:
            self._checkpoint_locked()
        return {
            "hypotheses_total": len(hypotheses),
            "hypotheses_mapped": mapped,
            "hypotheses_unmapped": unmapped,
            "planned_tasks_created": tasks_created,
        }

    def record_agent_coverage(
        self, *, surface: str, risk_area: str, outcome: str, evidence: str = "",
        agent_id: str = "", agent_name: str = "",
    ) -> dict[str, Any]:
        """Map an agent self-report to an endpoint only when the match is unambiguous."""
        raw_input = _clean(surface, 1024)
        method = ""
        path = raw_input
        first, _, rest = raw_input.partition(" ")
        if rest and first.isalpha() and len(first) <= 16:
            method, path = first.upper(), rest.strip()
        parsed = urlsplit(path)
        if parsed.scheme and parsed.netloc:
            path = parsed.path or "/"
        path = path.split("?", 1)[0].rstrip("/") or "/"
        raw_surface = f"{method} {path}" if method else path
        matches = []
        with self._lock:
            for endpoint_id, endpoint in self._data["endpoints"].items():
                if not endpoint.get("discovered", True) or endpoint.get("scope_status") != "in_scope":
                    continue
                if method and endpoint.get("method") != method:
                    continue
                endpoint_path = str(endpoint.get("path") or "")
                if endpoint_path == path:
                    matches.append(endpoint_id)
        if len(matches) != 1:
            with self._lock:
                self._data["unmapped_agent_coverage"].append({
                    "surface": raw_surface,
                    "risk_area": _clean(risk_area, 128),
                    "outcome": _clean(outcome, 64),
                    "agent_id": _clean(agent_id, 128),
                    "agent_name": _clean(agent_name, 128),
                    "reason": "no_unique_endpoint_match",
                    "recorded_at": _now(),
                })
                self._data["unmapped_agent_coverage"] = self._data["unmapped_agent_coverage"][-1000:]
                self._save_locked()
            return {"mapped": False, "reason": "no_unique_endpoint_match"}
        category = canonical_vulnerability_class(risk_area)
        normalized = _clean(outcome, 64).lower().replace("-", "_").replace(" ", "_")
        status = "COMPLETED"
        if normalized == "not_applicable":
            status = "NOT_APPLICABLE"
        result = self.record_test(
            endpoint_id=matches[0], vulnerability_class=category,
            identity_id="agent_reported", status=status, outcome=normalized,
            source="agent_reported", evidence=evidence or "Agent-reported coverage entry",
            agent_id=agent_id,
        )
        return {"mapped": True, "endpoint_id": matches[0], "test_id": result["test_id"]}

    def record_verification(
        self, *, endpoint_id: str, vulnerability_class: str, identity_id: str,
        verdict: str, evidence_ids: list[str] | tuple[str, ...] = (),
        finding_id: str = "", reason: str = "",
    ) -> dict[str, Any]:
        verdict_text = _clean(verdict, 32).upper()
        verification = {
            "CONFIRMED": "VERIFIED",
            "FALSE_POSITIVE": "REJECTED",
            "NEEDS_HUMAN_REVIEW": "INCONCLUSIVE",
            "LIKELY": "INCONCLUSIVE",
            "INCONCLUSIVE": "INCONCLUSIVE",
        }.get(verdict_text, "INCONCLUSIVE")
        row = self.record_test(
            endpoint_id=endpoint_id,
            vulnerability_class=vulnerability_class,
            identity_id=identity_id or "anonymous",
            status="COMPLETED",
            outcome="reported" if verdict_text == "CONFIRMED" else "ruled_out" if verdict_text == "FALSE_POSITIVE" else "needs_follow_up",
            source="stage19_verification",
            stage_id="evidence_verification",
            evidence_ids=evidence_ids,
            evidence=reason or f"`evidence_verification` verdict: {verdict_text}",
            reason=(reason or f"`evidence_verification` verdict {verdict_text} remains inconclusive")
            if verification == "INCONCLUSIVE" else "",
            verification_status=verification,
            finding_id=finding_id,
        )
        category = canonical_vulnerability_class(vulnerability_class)
        with self._lock:
            for hypothesis in self._data["hypotheses"].values():
                if hypothesis.get("endpoint_id") == endpoint_id and hypothesis.get("vulnerability_class") == category:
                    hypothesis["verification_status"] = verification
                    hypothesis["verified"] = verification in {"VERIFIED", "REJECTED"}
                    hypothesis["finding_id"] = _clean(finding_id, 128)
                    hypothesis["verified_at"] = _now()
                    hypothesis["updated_at"] = _now()
                    task_id = hypothesis.get("task_id")
                    if task_id and task_id in self._data["tasks"]:
                        task = self._data["tasks"][task_id]
                        task.setdefault("history", []).append({
                            "status": task.get("status"),
                            "recorded_at": task.get("updated_at") or task.get("created_at", ""),
                            "reason": task.get("reason", ""),
                        })
                        task["history"] = task["history"][-50:]
                        task["status"] = "COMPLETED" if hypothesis["verified"] else "BLOCKED"
                        task["reason"] = (
                            f"`evidence_verification` resolved hypothesis as {verification}"
                            if hypothesis["verified"]
                            else f"`evidence_verification` could not independently resolve hypothesis: {reason[:500]}"
                        )
                        task["updated_at"] = _now()
            self._checkpoint_locked()
        return row


    def record_stage_identity_inventory(self, records: list[dict[str, Any]]) -> int:
        count = 0
        for item in records:
            identity = item.get("identity") if isinstance(item, dict) else None
            validation = item.get("validation") if isinstance(item, dict) else None
            if not isinstance(identity, dict):
                continue
            identity_id = identity.get("identity_id")
            if not isinstance(identity_id, str):
                continue
            validation_state = (
                validation.get("state")
                if isinstance(validation, dict)
                else validation if isinstance(validation, str) else ""
            )
            self.register_identity(
                identity_id,
                role=str(identity.get("role") or ""),
                authenticated=bool(identity.get("authenticated")),
                session_valid=(
                    bool(identity.get("session_valid"))
                    if "session_valid" in identity else None
                ),
                status=str(validation_state or identity.get("status") or ""),
            )
            count += 1
        return count

    def snapshot(self, *, max_endpoints: int | None = None) -> dict[str, Any]:
        """Return complete coverage. ``max_endpoints`` is a legacy ignored argument."""
        with self._lock:
            data = json.loads(json.dumps(self._data))
        endpoints = data["endpoints"]
        eligible = {
            key: value for key, value in endpoints.items()
            if value.get("discovered", True)
            and value.get("scope_status") == "in_scope"
            and not value.get("excluded", False)
        }
        tests = list(data["tests"].values())
        tasks = list(data["tasks"].values())
        hypotheses = list(data.get("hypotheses", {}).values())
        completed_endpoint_ids = {
            row["endpoint_id"] for row in tests
            if row.get("status") == "COMPLETED"
            and row.get("endpoint_id") in eligible
        }
        planned_endpoint_ids = {
            row["endpoint_id"] for row in tests
            if row.get("status") in {"PLANNED", "RUNNING", "COMPLETED", "FAILED", "SKIPPED", "BLOCKED"}
            and row.get("endpoint_id") in eligible
        } | {
            task["endpoint_id"] for task in tasks
            if task.get("endpoint_id") in eligible
        }
        status_counts = {status: 0 for status in sorted(TEST_STATUSES)}
        for row in tests:
            status = row.get("status")
            if status in status_counts:
                status_counts[status] += 1

        classes = sorted(
            set(VULNERABILITY_CLASSES)
            | {row.get("vulnerability_class", "") for row in tests if row.get("vulnerability_class")}
            | {row.get("vulnerability_class", "") for row in tasks if row.get("vulnerability_class")}
            | {row.get("vulnerability_class", "") for row in hypotheses if row.get("vulnerability_class")}
        )
        class_summary: dict[str, Any] = {}
        for category in classes:
            rows = [
                row for row in tests
                if row.get("vulnerability_class") == category
                and row.get("endpoint_id") in eligible
            ]
            by_status = {status: sum(1 for row in rows if row.get("status") == status) for status in status_counts}
            class_summary[category] = {
                "tests_recorded": len(rows),
                "planned_tasks": sum(
                    1 for task in tasks
                    if task.get("vulnerability_class") == category
                    and task.get("endpoint_id") in eligible
                    and task.get("status") in {"PLANNED", "RUNNING"}
                ),
                "endpoints_tested": len({
                    row["endpoint_id"] for row in rows if row.get("status") == "COMPLETED"
                }),
                "planned": by_status["PLANNED"],
                "running": by_status["RUNNING"],
                "completed": by_status["COMPLETED"],
                "failed": by_status["FAILED"],
                "skipped": by_status["SKIPPED"],
                "blocked": by_status["BLOCKED"],
                "cancelled": by_status["CANCELLED"],
                "not_applicable": by_status["NOT_APPLICABLE"],
                "not_tested": max(0, len(eligible) - len({
                    row["endpoint_id"] for row in rows
                })),
                "not_completed": max(0, len(eligible) - len({
                    row["endpoint_id"] for row in rows
                    if row.get("status") in {"COMPLETED", "NOT_APPLICABLE"}
                })),
            }

        identities = data["identities"]
        identity_summary: dict[str, Any] = {}
        for identity_id, identity in sorted(identities.items()):
            identity_rows = [
                row for row in tests
                if row.get("identity_id") == identity_id
                and row.get("endpoint_id") in eligible
            ]
            identity_summary[identity_id] = {
                "role": identity.get("role", ""),
                "authenticated": identity.get("authenticated"),
                "session_valid": identity.get("session_valid"),
                "tests_recorded": len(identity_rows),
                "endpoints_tested": len({
                    row["endpoint_id"] for row in identity_rows
                    if row.get("status") == "COMPLETED" and row.get("endpoint_id") in eligible
                }),
            }

        tasks_by_status = {status: sum(1 for task in tasks if task.get("status") == status) for status in sorted(TASK_STATUSES)}
        verified_tests = sum(1 for row in tests if row.get("verification_status") == "VERIFIED")
        verification_rows = sum(1 for row in tests if row.get("verification_status"))
        matrix = []
        for endpoint_id, endpoint in sorted(eligible.items(), key=lambda item: (item[1].get("hostname", ""), item[1].get("path", ""), item[1].get("method", ""))):
            endpoint_tests = [
                row for row in tests if row.get("endpoint_id") == endpoint_id
            ]
            class_states = {}
            for category in classes:
                rows = [
                    row for row in endpoint_tests
                    if row.get("vulnerability_class") == category
                ]
                if not rows:
                    planned = [
                        task for task in tasks
                        if task.get("endpoint_id") == endpoint_id
                        and task.get("vulnerability_class") == category
                        and task.get("status") in {"PLANNED", "RUNNING"}
                    ]
                    class_states[category] = {
                        "status": "PLANNED" if planned else "NOT_TESTED",
                        "outcome": None,
                        "task_ids": [task.get("task_id") for task in planned],
                        "identities": {},
                    }
                    continue
                states = {str(row.get("status") or "") for row in rows}
                if "COMPLETED" in states and states & {"PLANNED", "RUNNING", "FAILED", "SKIPPED", "BLOCKED"}:
                    overall_status = "PARTIAL"
                elif states == {"NOT_APPLICABLE"}:
                    overall_status = "NOT_APPLICABLE"
                elif "COMPLETED" in states:
                    overall_status = "COMPLETED"
                elif "RUNNING" in states:
                    overall_status = "RUNNING"
                elif "PLANNED" in states:
                    overall_status = "PLANNED"
                elif "FAILED" in states:
                    overall_status = "FAILED"
                elif "BLOCKED" in states:
                    overall_status = "BLOCKED"
                else:
                    overall_status = "SKIPPED"
                outcomes = sorted({
                    str(row.get("outcome")) for row in rows if row.get("outcome")
                })
                class_states[category] = {
                    "status": overall_status,
                    "outcome": outcomes[0] if len(outcomes) == 1 else outcomes or None,
                    "identities": {
                        str(row.get("identity_id")): {
                            "status": row.get("status"),
                            "outcome": row.get("outcome"),
                        }
                        for row in rows
                    },
                }
            matrix.append({
                "endpoint_id": endpoint_id,
                "method": endpoint.get("method", ""),
                "url": endpoint.get("url", ""),
                "path": endpoint.get("path", ""),
                "authenticated": endpoint.get("authenticated", False),
                "discovery_sources": endpoint.get("discovery_sources", []),
                "vulnerability_classes": class_states,
            })

        gaps: list[dict[str, Any]] = []
        for endpoint_id, endpoint in eligible.items():
            endpoint_rows = [row for row in tests if row.get("endpoint_id") == endpoint_id]
            completed = [row for row in endpoint_rows if row.get("status") == "COMPLETED"]
            high_risk = bool(_HIGH_RISK_PATH.search(str(endpoint.get("path") or ""))) or endpoint.get("method") in {"POST", "PUT", "PATCH", "DELETE"}
            if not completed:
                gaps.append({
                    "kind": "endpoint_never_tested",
                    "endpoint_id": endpoint_id,
                    "path": endpoint.get("path", ""),
                    "priority": "high" if high_risk else "normal",
                    "reason": "Endpoint is in scope but has no completed vulnerability-class test",
                })
            if endpoint.get("authenticated") and not any(
                row.get("status") == "COMPLETED"
                and data["identities"].get(row.get("identity_id"), {}).get("authenticated") is True
                for row in endpoint_rows
            ):
                gaps.append({
                    "kind": "authenticated_endpoint_tested_only_anonymously",
                    "endpoint_id": endpoint_id,
                    "path": endpoint.get("path", ""),
                    "priority": "high",
                    "reason": "Endpoint was discovered in an authenticated context but no completed non-anonymous test is recorded",
                })
        for row in tests:
            if row.get("endpoint_id") not in eligible:
                gaps.append({
                    "kind": "test_endpoint_not_in_inventory",
                    "endpoint_id": row.get("endpoint_id"),
                    "vulnerability_class": row.get("vulnerability_class"),
                    "source": row.get("source", ""),
                    "reason": "Coverage record does not resolve to an eligible canonical endpoint",
                })
                continue
            if row.get("status") in {"FAILED", "SKIPPED", "BLOCKED"}:
                gaps.append({
                    "kind": "test_incomplete",
                    "endpoint_id": row.get("endpoint_id"),
                    "vulnerability_class": row.get("vulnerability_class"),
                    "identity_id": row.get("identity_id"),
                    "status": row.get("status"),
                    "reason": row.get("reason") or "No failure/skip reason recorded",
                })
            if row.get("outcome") == "needs_follow_up" and not row.get("verification_status"):
                gaps.append({
                    "kind": "hypothesis_without_verification",
                    "endpoint_id": row.get("endpoint_id"),
                    "vulnerability_class": row.get("vulnerability_class"),
                    "identity_id": row.get("identity_id"),
                    "reason": row.get("evidence") or "Test remains unresolved",
                })
            if row.get("status") == "COMPLETED" and row.get("outcome") in {"no_issue_found", "ruled_out", "reported"} and not (row.get("evidence_ids") or row.get("evidence")):
                gaps.append({
                    "kind": "completed_test_missing_evidence",
                    "endpoint_id": row.get("endpoint_id"),
                    "vulnerability_class": row.get("vulnerability_class"),
                    "reason": "A completed test outcome has no evidence reference or summary",
                })
        for hypothesis in hypotheses:
            if hypothesis.get("mapping_status") != "mapped":
                gaps.append({
                    "kind": "hypothesis_endpoint_unmapped",
                    "hypothesis_id": hypothesis.get("hypothesis_id"),
                    "vulnerability_class": hypothesis.get("vulnerability_class"),
                    "reason": "Threat-model hypothesis could not be matched to one canonical in-scope endpoint",
                })
            elif hypothesis.get("verification_status") not in {"VERIFIED", "REJECTED"}:
                gaps.append({
                    "kind": "hypothesis_without_verification",
                    "hypothesis_id": hypothesis.get("hypothesis_id"),
                    "endpoint_id": hypothesis.get("endpoint_id"),
                    "vulnerability_class": hypothesis.get("vulnerability_class"),
                    "task_id": hypothesis.get("task_id"),
                    "verification_status": hypothesis.get("verification_status", "UNVERIFIED"),
                    "reason": "Threat-model hypotheses remain hypotheses until `evidence_verification` independently resolves them",
                })
        for task in tasks:
            if task.get("status") in {"PLANNED", "RUNNING", "FAILED", "SKIPPED", "BLOCKED"}:
                gaps.append({
                    "kind": "agent_task_incomplete",
                    "task_id": task.get("task_id"),
                    "endpoint_id": task.get("endpoint_id"),
                    "vulnerability_class": task.get("vulnerability_class"),
                    "status": task.get("status"),
                    "reason": task.get("reason") or "Task has not completed",
                })
        for stage_id, stage in data["stage_runs"].items():
            if stage.get("status") in {"FAILED", "SKIPPED", "PARTIAL"}:
                gaps.append({
                    "kind": "stage_incomplete",
                    "stage_id": stage_id,
                    "status": stage.get("status"),
                    "reason": stage.get("reason") or "Stage did not complete successfully",
                })
        if data.get("unmapped_agent_coverage"):
            gaps.append({
                "kind": "agent_coverage_unmapped",
                "count": len(data["unmapped_agent_coverage"]),
                "reason": "Agent-reported surfaces could not be mapped unambiguously to canonical endpoints",
            })

        discovered = sum(1 for endpoint in endpoints.values() if endpoint.get("discovered", True))
        return {
            "schema_version": SCHEMA_VERSION,
            "scan_id": self.scan_id,
            "generated_at": _now(),
            "summary": {
                "discovered_endpoints": discovered,
                "eligible_endpoints": len(eligible),
                "endpoints_with_test_plan": len(planned_endpoint_ids),
                "endpoints_with_completed_tests": len(completed_endpoint_ids),
                "endpoints_never_tested": max(0, len(eligible) - len(completed_endpoint_ids)),
                "endpoint_discovery_coverage": None,
                "endpoint_discovery_coverage_basis": "No independent ground-truth endpoint denominator is available",
                "test_plan_coverage": round(len(planned_endpoint_ids) / len(eligible), 6) if eligible else 0.0,
                "execution_coverage": round(len(completed_endpoint_ids) / len(eligible), 6) if eligible else 0.0,
                "test_status_counts": status_counts,
                "vulnerability_class_coverage": class_summary,
                "identity_coverage": identity_summary,
                "agent_task_coverage": {
                    "total": len(tasks),
                    "status_counts": tasks_by_status,
                    "completed": tasks_by_status.get("COMPLETED", 0),
                    "incomplete": sum(tasks_by_status.get(key, 0) for key in ("PLANNED", "RUNNING", "FAILED", "SKIPPED", "BLOCKED")),
                },
                "evidence_verification_coverage": {
                    "tests_with_verification": verification_rows,
                    "verified": verified_tests,
                    "inconclusive_or_rejected": verification_rows - verified_tests,
                    "hypotheses_total": len(hypotheses),
                    "hypotheses_verified_or_rejected": sum(
                        1 for item in hypotheses
                        if item.get("verification_status") in {"VERIFIED", "REJECTED"}
                    ),
                    "hypotheses_unresolved": sum(
                        1 for item in hypotheses
                        if item.get("verification_status") not in {"VERIFIED", "REJECTED"}
                    ),
                },
            },
            "matrix": matrix,
            "matrix_truncated": False,
            "hypotheses": sorted(
                hypotheses,
                key=lambda row: (
                    {"critical": 0, "high": 1, "normal": 2, "low": 3}.get(row.get("priority"), 4),
                    row.get("hypothesis_id", ""),
                ),
            ),
            "tasks": sorted(
                tasks,
                key=lambda row: (
                    {"critical": 0, "high": 1, "normal": 2, "low": 3}.get(row.get("priority"), 4),
                    row.get("task_id", ""),
                ),
            ),
            "gaps": gaps,
            "stage_runs": data["stage_runs"],
            "unmapped_agent_coverage": data["unmapped_agent_coverage"],
        }

    def flush(self) -> None:
        with self._lock:
            self._save_locked()


def get_endpoint_coverage_registry(workspace: Any) -> EndpointCoverageRegistry:
    """Return the process-wide registry for this scan workspace."""
    if workspace is None or not getattr(workspace, "scan_id", None):
        raise ValueError("an initialized scan workspace is required")
    path = str(workspace.resolve_path(REGISTRY_PATH))
    with _CACHE_LOCK:
        registry = _REGISTRY_CACHE.get(path)
        if registry is None:
            registry = EndpointCoverageRegistry(workspace)
            _REGISTRY_CACHE[path] = registry
        return registry

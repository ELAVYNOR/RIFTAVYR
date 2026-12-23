"""Deterministic, duplicate-aware decomposition for RIFTAVYR root investigations."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

from ai_agent.planning.specialist_profiles import (
    SpecialistProfile,
    profile_skills,
    resolve_specialist_profile,
)


@dataclass(frozen=True, slots=True)
class SpecialistTask:
    task_id: str
    profile_id: str
    name: str
    objective: str
    endpoint: str
    method: str
    skills: tuple[str, ...]
    priority: int
    depends_on: tuple[str, ...] = ()
    depends_on_profiles: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id, "profile_id": self.profile_id,
            "name": self.name, "objective": self.objective,
            "endpoint": self.endpoint, "method": self.method,
            "skills": list(self.skills), "priority": self.priority,
            "depends_on": list(self.depends_on),
            "depends_on_profiles": list(self.depends_on_profiles),
        }


def _safe_text(value: Any, limit: int = 1000) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.replace("\x00", " ").replace("\r", " ").replace("\n", " ").split())[:limit]


def _endpoint_key(url: str, method: str) -> str:
    parsed = urlsplit(url)
    return f"{method.upper()}://{(parsed.hostname or '').lower()}:{parsed.port or ''}{parsed.path or '/'}"


def _task_key(profile_id: str, endpoint: str, method: str) -> str:
    raw = f"{profile_id}|{_endpoint_key(endpoint, method)}"
    return hashlib.sha256(raw.encode()).hexdigest()


def decompose_investigation(
    *,
    hypotheses: Iterable[dict[str, Any]],
    endpoints: Iterable[dict[str, Any]] = (),
    previous_findings: Iterable[dict[str, Any]] = (),
    max_tasks: int = 4,
    existing_keys: set[str] | None = None,
) -> list[SpecialistTask]:
    """Build bounded specialist assignments from existing threat hypotheses.

    This is planning only. It does not dispatch, authorize or execute requests.
    """
    if isinstance(max_tasks, bool) or not 1 <= max_tasks <= 16:
        raise ValueError("max_tasks must be between 1 and 16")
    existing = existing_keys or set()
    endpoint_rows = [
        row for row in endpoints
        if isinstance(row, dict)
        and row.get("scope_status") == "in_scope"
        and row.get("excluded") is not True
    ]
    endpoint_metadata = {
        _endpoint_key(
            _safe_text(row.get("canonical_url") or row.get("url"), 2048),
            _safe_text(row.get("method") or "GET", 12),
        ): row
        for row in endpoint_rows
        if _safe_text(row.get("canonical_url") or row.get("url"), 2048)
    }
    allowed_endpoint_keys = set(endpoint_metadata)
    if not allowed_endpoint_keys:
        return []
    candidates: dict[tuple[str, str, str], dict[str, Any]] = {}
    hypothesis_rows = [row for row in hypotheses if isinstance(row, dict)]
    for finding in previous_findings:
        if not isinstance(finding, dict):
            continue
        hypothesis_rows.append({
            "hypothesis_id": finding.get("finding_id") or finding.get("id"),
            "category": finding.get("vulnerability_class") or finding.get("category") or finding.get("type"),
            "endpoint_url": finding.get("endpoint_url") or finding.get("url"),
            "method": finding.get("method") or "GET",
            "severity": finding.get("severity"),
            "reason": finding.get("root_cause") or finding.get("title") or finding.get("summary"),
            "technology": finding.get("technology"),
        })
    for hypothesis in hypothesis_rows:
        if not isinstance(hypothesis, dict):
            continue
        category = _safe_text(
            hypothesis.get("category") or hypothesis.get("vulnerability_class") or hypothesis.get("type"),
            100,
        )
        endpoint = _safe_text(
            hypothesis.get("endpoint_url") or hypothesis.get("endpoint") or hypothesis.get("url"),
            2048,
        )
        if not endpoint:
            urls = hypothesis.get("endpoints") or hypothesis.get("endpoint_urls") or []
            endpoint = _safe_text(urls[0], 2048) if isinstance(urls, list) and urls else ""
        if not endpoint or urlsplit(endpoint).scheme not in {"http", "https"}:
            continue
        method = _safe_text(hypothesis.get("method") or "GET", 12).upper()
        if not method.isalpha():
            method = "GET"
        if _endpoint_key(endpoint, method) not in allowed_endpoint_keys:
            continue
        endpoint_row = endpoint_metadata.get(_endpoint_key(endpoint, method), {})
        technologies = (
            endpoint_row.get("technologies")
            or endpoint_row.get("technology")
            or endpoint_row.get("tech_stack")
            or []
        )
        if isinstance(technologies, str):
            technologies = [technologies]
        technology_text = " ".join(_safe_text(item, 100) for item in technologies[:20]) if isinstance(technologies, list) else ""
        parameter_text = " ".join(_safe_text(item, 80) for item in (
            endpoint_row.get("query_param_names") or endpoint_row.get("parameters") or []
        )[:40]) if isinstance(endpoint_row.get("query_param_names") or endpoint_row.get("parameters") or [], list) else ""
        metadata_signal = " ".join(filter(None, (
            _safe_text(endpoint_row.get("path"), 300),
            _safe_text(endpoint_row.get("content_type"), 100),
            parameter_text,
            _safe_text(hypothesis.get("description") or hypothesis.get("reason"), 500),
        )))
        profile = resolve_specialist_profile(
            category,
            technology=technology_text + " " + _safe_text(hypothesis.get("technology"), 200),
            signal=metadata_signal,
        )
        if profile is None:
            continue
        key = _task_key(profile.profile_id, endpoint, method)
        if key in existing:
            continue
        row = candidates.setdefault((profile.profile_id, endpoint, method), {
            "profile": profile, "endpoint": endpoint, "method": method,
            "priority": 0, "reasons": [], "hypothesis_ids": [],
        })
        severity = str(hypothesis.get("severity") or hypothesis.get("severity_potential") or "").lower()
        row["priority"] = max(row["priority"], {"critical": 100, "high": 80, "medium": 60, "low": 40}.get(severity, 20))
        reason = _safe_text(hypothesis.get("reason") or hypothesis.get("description") or category, 300)
        if reason and reason not in row["reasons"]:
            row["reasons"].append(reason)
        hid = _safe_text(hypothesis.get("hypothesis_id") or hypothesis.get("id"), 100)
        if hid and hid not in row["hypothesis_ids"]:
            row["hypothesis_ids"].append(hid)

    ranked = sorted(candidates.values(), key=lambda row: (-row["priority"], row["profile"].profile_id, row["endpoint"]))
    selected = ranked[:max_tasks]
    task_ids = {
        (row["profile"].profile_id, row["endpoint"], row["method"]):
        "sp_" + _task_key(row["profile"].profile_id, row["endpoint"], row["method"])[:20]
        for row in selected
    }
    tasks = []
    for row in selected:
        profile: SpecialistProfile = row["profile"]
        endpoint = row["endpoint"]
        method = row["method"]
        key = _task_key(profile.profile_id, endpoint, method)
        task_id = "sp_" + key[:20]
        dependencies: tuple[str, ...] = ()
        dependency_profiles: tuple[str, ...] = ()
        if profile.profile_id == "authorization_idor":
            auth_id = task_ids.get(("authentication", endpoint, method))
            if auth_id:
                dependencies = (auth_id,)
                dependency_profiles = ("authentication",)
        reasons = "; ".join(row["reasons"][:3]) or "Threat-model hypothesis requires specialist review."
        objective = (
            f"Review {method} {endpoint} for {profile.description} "
            f"Signal: {reasons} Hypotheses: {', '.join(row['hypothesis_ids'][:8]) or 'not supplied'}. "
            "Remain within locked scope and read-only permissions. Do not claim confirmation; "
            "record evidence and unresolved proof gaps for independent verification."
        )
        tasks.append(SpecialistTask(
            task_id=task_id, profile_id=profile.profile_id, name=profile.name,
            objective=objective, endpoint=endpoint, method=method,
            skills=tuple(profile_skills(profile)), priority=row["priority"],
            depends_on=dependencies, depends_on_profiles=dependency_profiles,
        ))
    return tasks


def specialist_task_key(profile_id: str, endpoint: str, method: str = "GET") -> str:
    return _task_key(profile_id, endpoint, method)

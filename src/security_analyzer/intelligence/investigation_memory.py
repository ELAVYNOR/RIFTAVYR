"""Structured, expiring investigation memory with provenance and invalidation.

This store is advisory context. Only `evidence_verification`-backed records can be labelled as
verified facts; agent-authored records are always unverified.
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from security_analyzer.verification.unified_evidence import redact_evidence

_KINDS = frozenset({"verified_fact", "hypothesis", "failed_test", "historical_observation", "decision", "checkpoint"})
_AGENT_KINDS = frozenset({"hypothesis", "failed_test", "historical_observation", "decision", "checkpoint"})
_MAX_RECORDS = 5000
_MAX_CONTENT = 8000


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _safe_text(value: Any, limit: int = 512) -> str:
    return " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())[:limit]


class InvestigationMemory:
    """Append-only JSONL event log; invalidation and expiry are explicit events."""

    RELATIVE_PATH = "agent_runtime/investigation_memory.jsonl"

    def __init__(self, workspace, *, ttl_days: dict[str, int] | None = None) -> None:
        if workspace is None or not getattr(workspace, "scan_id", None):
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace
        self.path = workspace.resolve_path(self.RELATIVE_PATH)
        self.ttl_days = {"verified_fact": 90, "hypothesis": 14, "failed_test": 14,
                         "historical_observation": 30, "decision": 30, "checkpoint": 30}
        if ttl_days:
            for key, value in ttl_days.items():
                if key in self.ttl_days and type(value) is int and 1 <= value <= 3650:
                    self.ttl_days[key] = value
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, Any]] = {}
        self._events: list[dict[str, Any]] = []
        self._secure_permissions()
        self._load()
        self.expire()

    def _secure_permissions(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.path.parent, 0o700)
            if self.path.exists():
                os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _append(self, event: dict[str, Any]) -> None:
        self.workspace.append_jsonl(self.RELATIVE_PATH, event)
        self._events.append(event)
        self._secure_permissions()

    def _load(self) -> None:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, 1):
                if len(line) > 64 * 1024:
                    raise ValueError(f"investigation memory line {line_no} exceeds limit")
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"invalid investigation memory line {line_no}") from exc
                if not isinstance(row, dict) or row.get("scan_id") != self.workspace.scan_id:
                    continue
                event = row.get("event")
                if event == "record" and isinstance(row.get("record"), dict):
                    record = row["record"]
                    if record.get("kind") not in _KINDS:
                        continue
                    self._records[str(record.get("memory_id"))] = record
                elif event in {"invalidate", "expire"}:
                    record = self._records.get(str(row.get("memory_id")))
                    if record:
                        record["state"] = "invalidated" if event == "invalidate" else "expired"
                        record["state_reason"] = _safe_text(row.get("reason"), 512)
                        record["state_at"] = row.get("created_at")
                self._events.append(row)
        if len(self._records) > _MAX_RECORDS:
            self._records = dict(list(self._records.items())[-_MAX_RECORDS:])

    def _stage19_verified(self, *, endpoint_id: str, vulnerability_class: str,
                          finding_id: str, evidence_refs: tuple[str, ...]) -> bool:
        if not endpoint_id or not vulnerability_class or not finding_id or not evidence_refs:
            return False
        # Inspect the canonical coverage registry; agent memory cannot supply this state.
        data = self.workspace.read_json("coverage/endpoint_coverage.json")
        tests = data.get("tests", {}) if isinstance(data, dict) else {}
        for test in tests.values() if isinstance(tests, dict) else ():
            if (test.get("endpoint_id") == endpoint_id
                    and test.get("vulnerability_class") == vulnerability_class
                    and test.get("finding_id") == finding_id
                    and test.get("verification_status") == "VERIFIED"
                    and test.get("source") == "stage19_verification"
                    and test.get("stage_id") == "evidence_verification"
                    and test.get("status") == "COMPLETED"):
                known_refs = set(test.get("evidence_ids") or [])
                return bool(set(evidence_refs).intersection(known_refs)) if evidence_refs else True
        return False

    def record(self, *, agent_id: str, kind: str, content: str,
               endpoint_id: str | None = None, vulnerability_class: str | None = None,
               technology_fingerprint: str | None = None, evidence_refs: tuple[str, ...] = (),
               tags: tuple[str, ...] = (), ttl_days: int | None = None,
               source: str = "agent", finding_id: str | None = None) -> dict[str, Any]:
        if kind not in _KINDS:
            raise ValueError("unsupported structured memory kind")
        if kind in _AGENT_KINDS and source != "agent":
            raise ValueError("agent records must use source=agent")
        if not isinstance(agent_id, str) or not agent_id or len(agent_id) > 128:
            raise ValueError("invalid agent_id")
        if not isinstance(content, str) or not content.strip() or len(content) > _MAX_CONTENT:
            raise ValueError("content must be 1..8000 characters")
        if len(evidence_refs) > 100 or any(not isinstance(x, str) or not x or len(x) > 128 for x in evidence_refs):
            raise ValueError("invalid evidence references")
        if len(tags) > 20 or any(not isinstance(x, str) or not x.strip() or len(x) > 64 for x in tags):
            raise ValueError("invalid tags")
        ttl = self.ttl_days[kind] if ttl_days is None else ttl_days
        if type(ttl) is not int or not 1 <= ttl <= 3650:
            raise ValueError("ttl_days must be 1..3650")
        safe_content = redact_evidence(content)
        if not isinstance(safe_content, str):
            safe_content = str(safe_content)
        category = _safe_text(vulnerability_class, 64).lower() or None
        endpoint = _safe_text(endpoint_id, 128) or None
        context_fingerprint = None
        if endpoint:
            try:
                fingerprints = self.workspace.read_json("analysis/endpoint_fingerprints.json")
                context_fingerprint = _safe_text((fingerprints.get("endpoints") or {}).get(endpoint), 128) or None
            except Exception:  # noqa: BLE001
                context_fingerprint = None
        refs = tuple(dict.fromkeys(_safe_text(x, 128) for x in evidence_refs))
        verified = False
        if kind == "verified_fact":
            if source != "stage19" or not self._stage19_verified(
                endpoint_id=endpoint or "", vulnerability_class=category or "",
                finding_id=_safe_text(finding_id, 128), evidence_refs=refs,
            ):
                raise PermissionError("verified_fact requires a matching `evidence_verification` VERIFIED record")
            verified = True
        now = _now()
        record = {
            "memory_id": uuid.uuid4().hex, "scan_id": self.workspace.scan_id,
            "agent_id": agent_id, "kind": kind, "content": safe_content[:_MAX_CONTENT],
            "endpoint_id": endpoint, "vulnerability_class": category,
            "technology_fingerprint": _safe_text(technology_fingerprint, 128) or None,
            "context_fingerprint": context_fingerprint,
            "evidence_refs": list(refs), "tags": list(dict.fromkeys(_safe_text(t, 64) for t in tags)),
            "finding_id": _safe_text(finding_id, 128) or None,
            "source": source, "verification_state": "VERIFIED" if verified else "UNVERIFIED",
            "state": "active", "created_at": _iso(now),
            "expires_at": _iso(now + timedelta(days=ttl)), "ttl_days": ttl,
        }
        with self._lock:
            active = sum(row.get("state") == "active" for row in self._records.values())
            if active >= _MAX_RECORDS:
                raise ValueError("structured investigation memory limit reached")
            self._append({"event": "record", "scan_id": self.workspace.scan_id,
                          "created_at": _iso(now), "record": record})
            self._records[record["memory_id"]] = record
        return dict(record)

    def record_labelled(self, label: str, content: dict[str, Any], *, agent_id: str = "__stage19__",
                        endpoint_id: str | None = None, vulnerability_class: str | None = None,
                        finding_id: str | None = None, evidence_refs: tuple[str, ...] = ()) -> dict[str, Any]:
        """Keep hypotheses and failed attempts distinct from `evidence_verification` facts."""
        kinds = {"verified_fact": "verified_fact", "hypothesis": "hypothesis",
                 "failed_attempt": "failed_test"}
        if label not in kinds:
            raise ValueError(f"unknown memory label {label!r}; use one of {tuple(kinds)}")
        if not isinstance(content, dict):
            raise ValueError("labelled memory content must be an object")
        text = json.dumps(redact_evidence(content), sort_keys=True, separators=(",", ":"))[:_MAX_CONTENT]
        return self.record(
            agent_id=agent_id, kind=kinds[label], content=text,
            endpoint_id=endpoint_id, vulnerability_class=vulnerability_class,
            finding_id=finding_id, evidence_refs=evidence_refs,
            source="stage19" if label == "verified_fact" else "agent",
        )

    def _set_state(self, memory_id: str, event: str, reason: str) -> bool:
        with self._lock:
            row = self._records.get(memory_id)
            if row is None or row.get("state") != "active":
                return False
            now = _iso(_now())
            self._append({"event": event, "scan_id": self.workspace.scan_id,
                          "memory_id": memory_id, "reason": _safe_text(reason, 512),
                          "created_at": now})
            row["state"] = "invalidated" if event == "invalidate" else "expired"
            row["state_reason"] = _safe_text(reason, 512)
            row["state_at"] = now
            return True

    def expire(self) -> int:
        now = _now()
        expired = []
        with self._lock:
            for memory_id, row in self._records.items():
                if row.get("state") == "active":
                    try:
                        deadline = datetime.fromisoformat(str(row.get("expires_at")))
                    except ValueError:
                        deadline = now
                    if deadline <= now:
                        expired.append(memory_id)
        return sum(self._set_state(mid, "expire", "TTL elapsed") for mid in expired)

    def invalidate_endpoint(self, endpoint_id: str, *, reason: str,
                            current_fingerprint: str | None = None) -> int:
        endpoint = _safe_text(endpoint_id, 128)
        if not endpoint:
            raise ValueError("endpoint_id is required")
        targets = []
        with self._lock:
            for memory_id, row in self._records.items():
                old_fp = row.get("context_fingerprint") or row.get("technology_fingerprint")
                if (row.get("state") == "active" and row.get("endpoint_id") == endpoint
                        and (current_fingerprint is None or old_fp != current_fingerprint)):
                    targets.append(memory_id)
        return sum(self._set_state(mid, "invalidate", reason) for mid in targets)

    def search(self, *, query: str = "", endpoint_id: str | None = None,
               vulnerability_class: str | None = None, technology_fingerprint: str | None = None,
               kinds: tuple[str, ...] = (), include_history: bool = False,
               limit: int = 50) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("limit must be 1..200")
        self.expire()
        needle = query.casefold().strip()
        with self._lock:
            rows = [dict(row) for row in self._records.values()
                    if (include_history or row.get("state") == "active")
                    and (not endpoint_id or row.get("endpoint_id") == endpoint_id)
                    and (not vulnerability_class or row.get("vulnerability_class") == vulnerability_class)
                    and (not technology_fingerprint or row.get("technology_fingerprint") == technology_fingerprint)
                    and (not kinds or row.get("kind") in kinds)
                    and (not needle or needle in row.get("content", "").casefold()
                         or any(needle in str(tag).casefold() for tag in row.get("tags", [])))]
        rows.sort(key=lambda r: (r.get("verification_state") == "VERIFIED", r.get("created_at", "")), reverse=True)
        return rows[:limit]

    def record_verified_fact(self, *, endpoint_id: str, vulnerability_class: str,
                             finding_id: str, content: str,
                             evidence_refs: tuple[str, ...] = ()) -> dict[str, Any]:
        """Persist a fact only when the coverage registry contains a `evidence_verification` VERIFIED row."""
        existing = self.search(endpoint_id=endpoint_id, vulnerability_class=vulnerability_class,
                               kinds=("verified_fact",), limit=200)
        if any(row.get("finding_id") == finding_id for row in existing):
            return next(row for row in existing if row.get("finding_id") == finding_id)
        return self.record(
            agent_id="__stage19__", kind="verified_fact", content=content,
            endpoint_id=endpoint_id, vulnerability_class=vulnerability_class,
            evidence_refs=evidence_refs, source="stage19", finding_id=finding_id,
            ttl_days=self.ttl_days["verified_fact"],
        )

    def checkpoint(self, *, agent_id: str, content: str, task_id: str | None = None,
                   endpoint_id: str | None = None, evidence_refs: tuple[str, ...] = ()) -> dict[str, Any]:
        tags = (f"task:{task_id}",) if task_id else ()
        return self.record(agent_id=agent_id, kind="checkpoint", content=content,
                           endpoint_id=endpoint_id, evidence_refs=evidence_refs, tags=tags)

    def summary(self) -> dict[str, Any]:
        self.expire()
        with self._lock:
            rows = list(self._records.values())
        active = [r for r in rows if r.get("state") == "active"]
        return {
            "schema_version": "1.0", "scan_id": self.workspace.scan_id,
            "total_records": len(rows), "active_records": len(active),
            "expired_records": sum(r.get("state") == "expired" for r in rows),
            "invalidated_records": sum(r.get("state") == "invalidated" for r in rows),
            "verified_facts": sum(r.get("verification_state") == "VERIFIED" and r.get("state") == "active" for r in active),
            "unverified_records": sum(r.get("verification_state") != "VERIFIED" for r in active),
            "by_kind": {kind: sum(r.get("kind") == kind and r.get("state") == "active" for r in active) for kind in sorted(_KINDS)},
            "updated_at": _iso(_now()),
        }

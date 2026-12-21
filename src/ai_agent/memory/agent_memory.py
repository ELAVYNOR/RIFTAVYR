"""Persistent, scan-scoped, evidence-aware agent memory.

Memory is advisory context, not evidence and never a source of verified findings.
Records are append-only; corrections are represented by superseding records.
"""
from __future__ import annotations

import json
import os
import re
import threading
import uuid
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

_SECRET_VALUE_RE = re.compile(
    r"(?i)\b(authorization|cookie|set-cookie|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|password|secret)\b\s*[:=]\s*[\"\x27]?[^\"\x27&\s,}]+"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")

def _default_redactor(value: str) -> str:
    value = _BEARER_RE.sub("[REDACTED]", str(value))
    return _SECRET_VALUE_RE.sub(r"\1=[REDACTED]", value)



def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    memory_id: str
    scan_id: str
    agent_id: str
    kind: str
    content: str
    confidence: str
    evidence_refs: tuple[str, ...]
    created_at: str
    endpoint_id: str | None = None
    task_id: str | None = None
    visibility: str = "shared"
    importance: int = 3
    tags: tuple[str, ...] = ()
    supersedes_memory_id: str | None = None
    verification_state: str = "unverified"


class AgentMemory:
    """Append-only memory inside the active WorkspaceManager boundary.

    The protected original evidence store remains authoritative. Memory stores
    only redacted text and references to existing evidence IDs.
    """

    KINDS = frozenset({
        "observation", "decision", "constraint", "checkpoint",
        "rejected_hypothesis", "investigation_result",
    })
    CONFIDENCE = frozenset({"low", "medium", "high"})
    VISIBILITY = frozenset({"private", "shared"})
    MAX_RECORD_CHARS = 8_000
    MAX_RECORDS = 5_000
    MAX_TAGS = 20
    DECISION_MIN_CONTENT_CHARS = 40

    def __init__(self, workspace, *, redactor=None) -> None:
        if workspace is None or not workspace.scan_id:
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace
        self._redactor = redactor or _default_redactor
        self._lock = threading.RLock()
        self._records: list[MemoryRecord] = []
        self._secure_permissions()
        self._load()

    def _secure_permissions(self) -> None:
        path = self.workspace.resolve_path("agent_runtime/memory.jsonl")
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(path.parent, 0o700)
            if path.exists():
                os.chmod(path, 0o600)
        except OSError:
            # The scan workspace may be on a filesystem that does not support
            # POSIX mode bits; persistence still remains inside WorkspaceManager.
            pass

    def _load(self) -> None:
        path = self.workspace.resolve_path("agent_runtime/memory.jsonl")
        if not path.exists():
            return
        loaded: list[MemoryRecord] = []
        with path.open("r", encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, 1):
                if len(line) > 64 * 1024:
                    raise ValueError(f"memory record at line {line_no} exceeds limit")
                try:
                    item = json.loads(line)
                    if not isinstance(item, dict):
                        raise ValueError("record must be an object")
                    if item.get("scan_id") != self.workspace.scan_id:
                        continue
                    # Defaults keep memory written by the earlier Step 03/04
                    # implementation readable without a migration.
                    record = MemoryRecord(
                        memory_id=str(item["memory_id"]),
                        scan_id=str(item["scan_id"]),
                        agent_id=str(item["agent_id"]),
                        kind=str(item["kind"]),
                        content=str(self._redactor(str(item["content"]))),
                        confidence=str(item["confidence"]),
                        evidence_refs=tuple(item.get("evidence_refs", ())),
                        created_at=str(item["created_at"]),
                        endpoint_id=item.get("endpoint_id"),
                        task_id=item.get("task_id"),
                        visibility=str(item.get("visibility", "shared")),
                        importance=int(item.get("importance", 3)),
                        tags=tuple(item.get("tags", ())),
                        supersedes_memory_id=item.get("supersedes_memory_id"),
                        verification_state="unverified",
                    )
                    if (record.kind not in self.KINDS
                            or record.confidence not in self.CONFIDENCE
                            or record.visibility not in self.VISIBILITY
                            or not 1 <= record.importance <= 5
                            or len(record.content) > self.MAX_RECORD_CHARS):
                        raise ValueError("record violates memory schema")
                    loaded.append(record)
                except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                    raise ValueError(
                        f"invalid persisted agent memory at line {line_no}"
                    ) from exc
        self._records = loaded[-self.MAX_RECORDS:]

    def add(
        self, *, agent_id: str, kind: str, content: str,
        confidence: str = "medium", evidence_refs: tuple[str, ...] = (),
        endpoint_id: str | None = None, task_id: str | None = None,
        visibility: str = "shared", importance: int = 3,
        tags: tuple[str, ...] = (), supersedes_memory_id: str | None = None,
    ) -> MemoryRecord:
        if kind not in self.KINDS or confidence not in self.CONFIDENCE:
            raise ValueError("unsupported memory kind or confidence")
        if visibility not in self.VISIBILITY:
            raise ValueError("visibility must be 'private' or 'shared'")
        if (not isinstance(agent_id, str) or not agent_id or len(agent_id) > 128
                or not isinstance(content, str) or not content.strip()
                or len(content) > self.MAX_RECORD_CHARS):
            raise ValueError("invalid agent memory fields")
        if kind == "decision":
            if len(content.strip()) < self.DECISION_MIN_CONTENT_CHARS:
                raise ValueError(
                    "decision records must explain the reason "
                    f"(min {self.DECISION_MIN_CONTENT_CHARS} chars) — state what "
                    "triggered this decision and what you expect it to confirm"
                )
            if not evidence_refs:
                raise ValueError(
                    "decision records must cite at least one evidence_refs entry — "
                    "a decision with no evidence behind it is a guess, not a decision"
                )
        if type(importance) is not int or not 1 <= importance <= 5:
            raise ValueError("importance must be an integer from 1 to 5")
        if len(evidence_refs) > 100 or any(
            not isinstance(x, str) or not x or len(x) > 128 for x in evidence_refs
        ):
            raise ValueError("invalid evidence reference list")
        if len(tags) > self.MAX_TAGS or any(
            not isinstance(tag, str) or not tag.strip() or len(tag) > 64 for tag in tags
        ):
            raise ValueError("invalid memory tags")
        for value, label in ((endpoint_id, "endpoint_id"), (task_id, "task_id"),
                             (supersedes_memory_id, "supersedes_memory_id")):
            if value is not None and (
                not isinstance(value, str) or not value or len(value) > 128
                or any(ord(ch) < 32 for ch in value)
            ):
                raise ValueError(f"invalid {label}")
        with self._lock:
            if len(self._records) >= self.MAX_RECORDS:
                raise ValueError("scan memory record limit reached")
            if supersedes_memory_id and not any(
                item.memory_id == supersedes_memory_id for item in self._records
            ):
                raise ValueError("superseded memory record does not exist in this scan")
            safe_content = self._redactor(content)
            if not isinstance(safe_content, str):
                safe_content = str(safe_content)
            record = MemoryRecord(
                memory_id=uuid.uuid4().hex,
                scan_id=self.workspace.scan_id,
                agent_id=agent_id,
                kind=kind,
                content=safe_content,
                confidence=confidence,
                evidence_refs=tuple(dict.fromkeys(evidence_refs)),
                created_at=_now(),
                endpoint_id=endpoint_id,
                task_id=task_id,
                visibility=visibility,
                importance=importance,
                tags=tuple(dict.fromkeys(tag.strip() for tag in tags)),
                supersedes_memory_id=supersedes_memory_id,
                verification_state="unverified",
            )
            payload = asdict(record)
            payload["evidence_refs"] = list(record.evidence_refs)
            payload["tags"] = list(record.tags)
            self.workspace.append_jsonl("agent_runtime/memory.jsonl", payload)
            self._secure_permissions()
            self._records.append(record)
            self._records = self._records[-self.MAX_RECORDS:]
            return record

    def search(
        self, query: str = "", *, agent_id: str | None = None,
        endpoint_id: str | None = None, task_id: str | None = None,
        tags: tuple[str, ...] = (), include_private: bool = False,
        limit: int = 20,
    ) -> tuple[MemoryRecord, ...]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        needle = query.casefold().strip()
        wanted_tags = {str(tag).casefold() for tag in tags}
        with self._lock:
            rows = [
                row for row in self._records
                if (agent_id is None or row.agent_id == agent_id or row.visibility == "shared")
                and (include_private or row.visibility == "shared" or row.agent_id == agent_id)
                and (endpoint_id is None or row.endpoint_id == endpoint_id)
                and (task_id is None or row.task_id == task_id)
                and (not wanted_tags or bool(wanted_tags.intersection(t.casefold() for t in row.tags)))
                and (not needle or needle in row.content.casefold()
                     or any(needle in tag.casefold() for tag in row.tags))
            ]
        rows.sort(key=lambda row: (row.importance, row.created_at), reverse=True)
        return tuple(rows[:limit])

    def checkpoint(self, *, agent_id: str, content: str, task_id: str | None = None,
                   evidence_refs: tuple[str, ...] = ()) -> MemoryRecord:
        return self.add(
            agent_id=agent_id, kind="checkpoint", content=content,
            confidence="medium", task_id=task_id, evidence_refs=evidence_refs,
            visibility="shared", importance=5,
        )

    def summary(self) -> dict[str, Any]:
        with self._lock:
            rows = tuple(self._records)
        return {
            "schema_version": "1.1",
            "scan_id": self.workspace.scan_id,
            "record_count": len(rows),
            "by_kind": dict(sorted(Counter(row.kind for row in rows).items())),
            "by_visibility": dict(sorted(Counter(row.visibility for row in rows).items())),
            "agents": sorted({row.agent_id for row in rows}),
            "evidence_reference_count": sum(len(row.evidence_refs) for row in rows),
            "unverified_memory_records": len(rows),
            "contains_memory_content": False,
            "updated_at": _now(),
        }

"""Unified, immutable evidence ingestion and provenance store for RIFTAVYR.

Original payloads are private mode-0600 artifacts. The index and normalized
artifacts contain only redacted, agent-safe representations.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_analyzer.models.unified_evidence import EvidenceEnvelope

_ALLOWED_SOURCES = {
    "burp", "browser", "nuclei", "recon", "api_intelligence",
    "sast", "agent", "verification", "scanner", "infrastructure",
}
_SECRET_KEY = re.compile(
    r"(authorization|proxy.?authorization|cookie|set.?cookie|password|passwd|"
    r"token|secret|api.?key|access.?key|client.?secret|session|csrf|xsrf|"
    r"credential|private.?key|refresh.?token|raw.?b64|body_b64|request_raw|response_raw)", re.I,
)
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)([\"']?(?:password|passwd|token|secret|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|session(?:id)?|csrf|xsrf|cookie|authorization|proxy-authorization)[\"']?\s*[:=]\s*)"
    r"([\"'][^\"']*[\"']|[^&,\s;}]+)"
)
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False, default=str).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Evidence payload is not JSON serializable: {type(exc).__name__}") from exc


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return value[:2048]
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        if parsed.port:
            host = f"{host}:{parsed.port}"
        query = urlencode([(key, "[REDACTED]" if _SECRET_KEY.search(key) else val)
                           for key, val in parse_qsl(parsed.query, keep_blank_values=True)])
        return urlunsplit((parsed.scheme.lower(), host, parsed.path or "/", query, ""))[:2048]
    except ValueError:
        return "[REDACTED_URL]"


def redact_evidence(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact secrets and bound arbitrary producer payloads."""
    if _depth > 12:
        return "[MAX_DEPTH]"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 500:
                result["_truncated_fields"] = True
                break
            name = str(key)[:256]
            result[name] = "[REDACTED]" if _SECRET_KEY.search(name) else redact_evidence(item, _depth=_depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_evidence(item, _depth=_depth + 1) for item in list(value)[:5000]]
    if isinstance(value, str):
        text = _safe_url(value) if value.startswith(("http://", "https://")) else value
        text = _BEARER.sub(r"\1 [REDACTED]", text)
        text = _AWS_ACCESS_KEY.sub("[REDACTED_AWS_KEY]", text)
        text = _JWT.sub("[REDACTED_JWT]", text)
        text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
        return text[:20000]
    if isinstance(value, bytes):
        return {"binary": True, "bytes": len(value), "sha256": _sha256(value)}
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:2000]


def _correlation_key(*, source_payload: Any, target_url: str | None,
                     method: str | None, supplied: str | None) -> str | None:
    if supplied:
        return supplied[:128]
    if not target_url and not method:
        return None
    parsed = urlsplit(target_url or "")
    normalized_url = ""
    if parsed.hostname:
        host = parsed.hostname.lower()
        port = parsed.port
        default_port = 443 if parsed.scheme.lower() == "https" else 80
        normalized_url = f"{parsed.scheme.lower()}://{host}"
        if port and port != default_port:
            normalized_url += f":{port}"
        normalized_url += parsed.path or "/"
    material = {
        "method": (method or "").upper(), "url": normalized_url,
        "request_sha256": source_payload.get("request_sha256") if isinstance(source_payload, dict) else None,
        "response_sha256": source_payload.get("response_sha256") if isinstance(source_payload, dict) else None,
        "status_code": source_payload.get("status_code") if isinstance(source_payload, dict) else None,
    }
    if not normalized_url and not material["request_sha256"] and not material["response_sha256"]:
        return None
    return _sha256(_canonical_bytes(material))


class UnifiedEvidenceStore:
    """Scan-local evidence registry with immutable artifacts and relationships."""

    SCHEMA_VERSION = 1
    DB_RELATIVE_PATH = "verification/unified_evidence.sqlite3"

    def __init__(self, workspace: Any) -> None:
        self.workspace = workspace
        self.scan_id = str(getattr(workspace, "scan_id", "") or "").strip()
        if not self.scan_id:
            raise ValueError("UnifiedEvidenceStore requires an initialized scan workspace")
        self.base_dir = Path(workspace.resolve_path("verification/unified_evidence"))
        self.private_dir = self.base_dir / "private"
        self.normalized_dir = self.base_dir / "normalized"
        for directory in (self.base_dir, self.private_dir, self.normalized_dir):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                os.chmod(directory, 0o700)
        self.db_path = Path(workspace.resolve_path(self.DB_RELATIVE_PATH))
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.db_path), timeout=15, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._initialize()
        self._secure_permissions()

    def _secure_permissions(self) -> None:
        for path in (self.db_path, Path(str(self.db_path) + "-wal"), Path(str(self.db_path) + "-shm")):
            try:
                if path.exists():
                    os.chmod(path, 0o600)
            except OSError:
                pass

    def _initialize(self) -> None:
        version = int(self._db.execute("PRAGMA user_version").fetchone()[0])
        if version > self.SCHEMA_VERSION:
            raise RuntimeError(f"Unified evidence DB schema {version} is newer than supported")
        with self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS unified_evidence (
                    evidence_id TEXT PRIMARY KEY, scan_id TEXT NOT NULL,
                    source TEXT NOT NULL, evidence_type TEXT NOT NULL,
                    producer_id TEXT NOT NULL, created_at TEXT NOT NULL,
                    stage_id TEXT, endpoint_id TEXT, agent_id TEXT, task_id TEXT,
                    finding_id TEXT, parent_evidence_id TEXT, replay_of TEXT,
                    target_url TEXT, method TEXT, payload_sha256 TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL, correlation_key TEXT,
                    summary TEXT NOT NULL, private_artifact TEXT NOT NULL,
                    normalized_artifact TEXT NOT NULL, metadata_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_unified_evidence_scan_source
                    ON unified_evidence(scan_id, source, created_at);
                CREATE INDEX IF NOT EXISTS idx_unified_evidence_endpoint
                    ON unified_evidence(scan_id, endpoint_id);
                CREATE INDEX IF NOT EXISTS idx_unified_evidence_finding
                    ON unified_evidence(scan_id, finding_id);
                CREATE INDEX IF NOT EXISTS idx_unified_evidence_correlation
                    ON unified_evidence(scan_id, correlation_key);
                CREATE TABLE IF NOT EXISTS unified_evidence_relationships (
                    scan_id TEXT NOT NULL, source_evidence_id TEXT NOT NULL,
                    target_evidence_id TEXT NOT NULL, relationship_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(source_evidence_id, target_evidence_id, relationship_type),
                    FOREIGN KEY(source_evidence_id) REFERENCES unified_evidence(evidence_id),
                    FOREIGN KEY(target_evidence_id) REFERENCES unified_evidence(evidence_id)
                );
                CREATE INDEX IF NOT EXISTS idx_unified_relationship_target
                    ON unified_evidence_relationships(scan_id, target_evidence_id);
                CREATE TRIGGER IF NOT EXISTS unified_evidence_no_update
                    BEFORE UPDATE ON unified_evidence
                    BEGIN SELECT RAISE(ABORT, 'unified evidence is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS unified_evidence_no_delete
                    BEFORE DELETE ON unified_evidence
                    BEGIN SELECT RAISE(ABORT, 'unified evidence is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS unified_relationship_no_update
                    BEFORE UPDATE ON unified_evidence_relationships
                    BEGIN SELECT RAISE(ABORT, 'evidence relationships are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS unified_relationship_no_delete
                    BEFORE DELETE ON unified_evidence_relationships
                    BEGIN SELECT RAISE(ABORT, 'evidence relationships are immutable'); END;
            """)
            self._db.execute(f"PRAGMA user_version={self.SCHEMA_VERSION}")
        self._secure_permissions()

    @staticmethod
    def _validate_identifier(value: str | None, field: str) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        if not text or len(text) > 256 or any(ord(ch) < 32 for ch in text):
            raise ValueError(f"{field} must be 1-256 printable characters")
        return text

    def _atomic_private_write(self, path: Path, content: bytes) -> None:
        fd, temp_name = tempfile.mkstemp(prefix=".evidence-", dir=str(path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, path)
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
        except Exception:
            with contextlib.suppress(OSError):
                os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(temp_name)
            raise

    def ingest(
        self, *, source: str, evidence_type: str, payload: Any, producer_id: str,
        summary: str = "", stage_id: str | None = None, endpoint_id: str | None = None,
        agent_id: str | None = None, task_id: str | None = None,
        finding_id: str | None = None, parent_evidence_id: str | None = None,
        replay_of: str | None = None, target_url: str | None = None,
        method: str | None = None, metadata: dict[str, Any] | None = None,
        correlation_key: str | None = None,
    ) -> EvidenceEnvelope:
        source = str(source or "").strip().lower()
        if source not in _ALLOWED_SOURCES:
            raise ValueError(f"Unsupported evidence source: {source!r}")
        evidence_type = str(evidence_type or "").strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,79}", evidence_type):
            raise ValueError("evidence_type must be a canonical identifier")
        producer_id = self._validate_identifier(producer_id, "producer_id")  # type: ignore[assignment]
        stage_id = self._validate_identifier(stage_id, "stage_id")
        endpoint_id = self._validate_identifier(endpoint_id, "endpoint_id")
        agent_id = self._validate_identifier(agent_id, "agent_id")
        task_id = self._validate_identifier(task_id, "task_id")
        finding_id = self._validate_identifier(finding_id, "finding_id")
        parent_evidence_id = self._validate_identifier(parent_evidence_id, "parent_evidence_id")
        replay_of = self._validate_identifier(replay_of, "replay_of")
        method_value = str(method).upper()[:16] if method else None
        if method_value and not re.fullmatch(r"[A-Z]{1,16}", method_value):
            raise ValueError("method must contain 1-16 letters")
        safe_target = _safe_url(str(target_url)) if target_url else None
        original_bytes = _canonical_bytes(payload)
        if len(original_bytes) > _MAX_PAYLOAD_BYTES:
            raise ValueError("Evidence payload exceeds 4 MiB")
        payload_hash = _sha256(original_bytes)
        identity = f"{self.scan_id}|{source}|{evidence_type}|{producer_id}|{payload_hash}"
        evidence_id = "evu_" + _sha256(identity.encode())[:24]
        private_rel = f"verification/unified_evidence/private/{evidence_id}.json"
        normalized_rel = f"verification/unified_evidence/normalized/{evidence_id}.json"
        private_path = Path(self.workspace.resolve_path(private_rel))
        normalized_path = Path(self.workspace.resolve_path(normalized_rel))
        redacted_payload = redact_evidence(payload)
        safe_metadata = redact_evidence(metadata or {})
        safe_summary = str(summary or "")[:2000]
        corr = _correlation_key(source_payload=payload, target_url=safe_target,
                                method=method_value, supplied=correlation_key)
        created_at = datetime.now(UTC).isoformat()
        private_document = {"schema_version": "1.0", "scan_id": self.scan_id,
                            "evidence_id": evidence_id, "payload": payload}
        normalized_document = {
            "schema_version": "1.0", "scan_id": self.scan_id, "evidence_id": evidence_id,
            "source": source, "evidence_type": evidence_type, "producer_id": producer_id,
            "created_at": created_at, "stage_id": stage_id, "endpoint_id": endpoint_id,
            "agent_id": agent_id, "task_id": task_id, "finding_id": finding_id,
            "parent_evidence_id": parent_evidence_id, "replay_of": replay_of,
            "target_url": safe_target, "method": method_value,
            "payload_sha256": payload_hash, "payload_bytes": len(original_bytes),
            "correlation_key": corr, "summary": safe_summary,
            "metadata": safe_metadata, "payload": redacted_payload,
        }
        private_bytes = _canonical_bytes(private_document)
        normalized_bytes = _canonical_bytes(normalized_document)

        with self._lock:
            existing = self._db.execute(
                "SELECT payload_sha256 FROM unified_evidence WHERE evidence_id=?", (evidence_id,)
            ).fetchone()
            if existing:
                if existing["payload_sha256"] != payload_hash:
                    raise ValueError("Stable evidence ID collision with different payload")
                if not private_path.is_file() or not normalized_path.is_file():
                    raise RuntimeError("Indexed evidence artifact is missing; refusing silent repair")
                return self.get(evidence_id)
            self._atomic_private_write(private_path, private_bytes)
            self._atomic_private_write(normalized_path, normalized_bytes)
            try:
                with self._db:
                    self._db.execute("""
                        INSERT INTO unified_evidence (
                            evidence_id, scan_id, source, evidence_type, producer_id,
                            created_at, stage_id, endpoint_id, agent_id, task_id,
                            finding_id, parent_evidence_id, replay_of, target_url,
                            method, payload_sha256, payload_bytes, correlation_key,
                            summary, private_artifact, normalized_artifact,
                            metadata_json, payload_json
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        evidence_id, self.scan_id, source, evidence_type, producer_id,
                        created_at, stage_id, endpoint_id, agent_id, task_id, finding_id,
                        parent_evidence_id, replay_of, safe_target, method_value,
                        payload_hash, len(original_bytes), corr, safe_summary,
                        private_rel, normalized_rel,
                        json.dumps(safe_metadata, sort_keys=True, separators=(",", ":")),
                        json.dumps(redacted_payload, sort_keys=True, separators=(",", ":")),
                    ))
                    if parent_evidence_id:
                        self._insert_relationship(parent_evidence_id, evidence_id, "parent_of")
                    if replay_of:
                        self._insert_relationship(replay_of, evidence_id, "replay_of")
            except Exception:
                private_path.unlink(missing_ok=True)
                normalized_path.unlink(missing_ok=True)
                raise
            self._secure_permissions()
        return self.get(evidence_id)

    def _insert_relationship(self, source_id: str, target_id: str, relationship_type: str) -> None:
        allowed = {"parent_of", "replay_of", "supports", "correlated_with", "duplicate_of"}
        if relationship_type not in allowed:
            raise ValueError(f"Unsupported evidence relationship: {relationship_type}")
        for item in (source_id, target_id):
            row = self._db.execute(
                "SELECT 1 FROM unified_evidence WHERE evidence_id=? AND scan_id=?",
                (item, self.scan_id),
            ).fetchone()
            if not row:
                raise KeyError(f"Evidence record not found in this scan: {item}")
        self._db.execute("""
            INSERT OR IGNORE INTO unified_evidence_relationships
            (scan_id, source_evidence_id, target_evidence_id, relationship_type, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (self.scan_id, source_id, target_id, relationship_type, datetime.now(UTC).isoformat()))

    def link(self, source_evidence_id: str, target_evidence_id: str, relationship_type: str) -> None:
        with self._lock, self._db:
            self._insert_relationship(source_evidence_id, target_evidence_id, relationship_type)

    def get(self, evidence_id: str) -> EvidenceEnvelope:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM unified_evidence WHERE evidence_id=? AND scan_id=?",
                (str(evidence_id), self.scan_id),
            ).fetchone()
        if not row:
            raise KeyError(f"Evidence record not found: {evidence_id}")
        return EvidenceEnvelope(
            evidence_id=row["evidence_id"], scan_id=row["scan_id"],
            source=row["source"], evidence_type=row["evidence_type"],
            producer_id=row["producer_id"], created_at=row["created_at"],
            payload_sha256=row["payload_sha256"], payload_bytes=row["payload_bytes"],
            normalized_artifact=row["normalized_artifact"], protected_artifact=row["private_artifact"],
            summary=row["summary"], stage_id=row["stage_id"], endpoint_id=row["endpoint_id"],
            agent_id=row["agent_id"], task_id=row["task_id"], finding_id=row["finding_id"],
            parent_evidence_id=row["parent_evidence_id"], replay_of=row["replay_of"],
            target_url=row["target_url"], method=row["method"], correlation_key=row["correlation_key"],
            metadata=json.loads(row["metadata_json"]), payload=json.loads(row["payload_json"]),
        )

    def get_original(self, evidence_id: str, *, allow_sensitive: bool = False) -> Any:
        if allow_sensitive is not True:
            raise PermissionError("Protected evidence requires allow_sensitive=True")
        envelope = self.get(evidence_id)
        path = Path(self.workspace.resolve_path(envelope.protected_artifact))
        if not path.is_file():
            raise FileNotFoundError(envelope.protected_artifact)
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("evidence_id") != evidence_id or document.get("scan_id") != self.scan_id:
            raise ValueError("Protected evidence identity mismatch")
        if _sha256(_canonical_bytes(document.get("payload"))) != envelope.payload_sha256:
            raise ValueError("Protected evidence integrity check failed")
        return document.get("payload") or {}

    def verify(self, evidence_id: str) -> dict[str, Any]:
        envelope = self.get(evidence_id)
        try:
            self.get_original(evidence_id, allow_sensitive=True)
            normalized_path = Path(self.workspace.resolve_path(envelope.normalized_artifact))
            if not normalized_path.is_file():
                raise FileNotFoundError(envelope.normalized_artifact)
            normalized_document = json.loads(normalized_path.read_text(encoding="utf-8"))
            expected_document = {
                "schema_version": "1.0",
                "scan_id": envelope.scan_id,
                "evidence_id": envelope.evidence_id,
                "source": envelope.source,
                "evidence_type": envelope.evidence_type,
                "producer_id": envelope.producer_id,
                "created_at": envelope.created_at,
                "stage_id": envelope.stage_id,
                "endpoint_id": envelope.endpoint_id,
                "agent_id": envelope.agent_id,
                "task_id": envelope.task_id,
                "finding_id": envelope.finding_id,
                "parent_evidence_id": envelope.parent_evidence_id,
                "replay_of": envelope.replay_of,
                "target_url": envelope.target_url,
                "method": envelope.method,
                "payload_sha256": envelope.payload_sha256,
                "payload_bytes": envelope.payload_bytes,
                "correlation_key": envelope.correlation_key,
                "summary": envelope.summary,
                "metadata": envelope.metadata,
                "payload": envelope.payload,
            }
            if normalized_document != expected_document:
                raise ValueError("Normalized evidence integrity check failed")
            observed_hash = _sha256(_canonical_bytes(normalized_document))
            return {
                "valid": True,
                "reason": "verified",
                "observed_sha256": observed_hash,
            }
        except Exception as exc:  # noqa: BLE001
            return {"valid": False, "reason": type(exc).__name__, "observed_sha256": ""}

    def confidence_trail(self, basis: dict[str, Any]) -> list[dict[str, Any]]:
        """Resolve ids cited in a confidence basis to stored evidence envelopes."""
        pe = basis.get("primary_evidence", {})
        ids = [pe.get("replay_evidence_id"), *pe.get("repeat_evidence_ids", []),
               *pe.get("finding_evidence_ids", [])]
        out = []
        for eid in dict.fromkeys(i for i in ids if i):
            try:
                envelope = self.get(str(eid))
                out.append({"evidence_id": eid, "envelope": envelope.to_dict(),
                            "verify": self.verify(str(eid))})
            except Exception as exc:  # noqa: BLE001
                out.append({"evidence_id": eid, "error": str(exc)[:200]})
        return out

    def query(self, *, source: str | None = None, evidence_type: str | None = None,
              endpoint_id: str | None = None, finding_id: str | None = None,
              stage_id: str | None = None, limit: int = 500) -> list[EvidenceEnvelope]:
        if type(limit) is not int or not 1 <= limit <= 5000:
            raise ValueError("limit must be between 1 and 5000")
        clauses, values = ["scan_id=?"], [self.scan_id]
        for column, value in (("source", source), ("evidence_type", evidence_type),
                              ("endpoint_id", endpoint_id), ("finding_id", finding_id),
                              ("stage_id", stage_id)):
            if value is not None:
                clauses.append(f"{column}=?")
                values.append(str(value))
        with self._lock:
            rows = self._db.execute(
                f"SELECT evidence_id FROM unified_evidence WHERE {' AND '.join(clauses)} "  # noqa: S608
                "ORDER BY created_at,evidence_id LIMIT ?", (*values, limit)
            ).fetchall()
        return [self.get(row["evidence_id"]) for row in rows]

    def related(self, evidence_id: str) -> list[dict[str, str]]:
        self.get(evidence_id)
        with self._lock:
            rows = self._db.execute("""
                SELECT source_evidence_id, target_evidence_id, relationship_type
                FROM unified_evidence_relationships WHERE scan_id=?
                  AND (source_evidence_id=? OR target_evidence_id=?) ORDER BY created_at
            """, (self.scan_id, evidence_id, evidence_id)).fetchall()
        return [dict(row) for row in rows]

    def correlated(self, evidence_id: str, *, limit: int = 50) -> list[EvidenceEnvelope]:
        current = self.get(evidence_id)
        if not current.correlation_key:
            return []
        with self._lock:
            rows = self._db.execute("""
                SELECT evidence_id FROM unified_evidence
                WHERE scan_id=? AND correlation_key=? AND evidence_id<>?
                ORDER BY created_at LIMIT ?
            """, (self.scan_id, current.correlation_key, evidence_id, limit)).fetchall()
        return [self.get(row["evidence_id"]) for row in rows]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            total = self._db.execute(
                "SELECT COUNT(*) FROM unified_evidence WHERE scan_id=?", (self.scan_id,)
            ).fetchone()[0]
            by_source = self._db.execute("""
                SELECT source, COUNT(*) AS count FROM unified_evidence
                WHERE scan_id=? GROUP BY source ORDER BY source
            """, (self.scan_id,)).fetchall()
            links = self._db.execute(
                "SELECT COUNT(*) FROM unified_evidence_relationships WHERE scan_id=?", (self.scan_id,)
            ).fetchone()[0]
        return {"scan_id": self.scan_id, "evidence_total": int(total),
                "relationships_total": int(links),
                "by_source": {row["source"]: int(row["count"]) for row in by_source},
                "database_path": self.DB_RELATIVE_PATH}

    def close(self) -> None:
        with self._lock:
            try:
                self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                self._db.close()
                self._secure_permissions()

    def __enter__(self) -> UnifiedEvidenceStore:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

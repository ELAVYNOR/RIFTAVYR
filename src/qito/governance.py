"""QITO-owned usage ledger. It measures and attributes usage; it never limits it."""
from __future__ import annotations

import contextvars
import math
import os
import sqlite3
import uuid
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager, closing, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

__all__ = [
    "AIUsageError",
    "record_usage",
    "usage_totals",
    "usage_breakdown",
    "usage_request",
    "async_usage_request",
]


class AIUsageError(RuntimeError):
    """Raised when the usage ledger location cannot be resolved."""


@dataclass(frozen=True, slots=True)
class _UsageContext:
    root: Path
    scan_id: str
    db_path: Path
    request_id: str


_ACTIVE_CONTEXT: contextvars.ContextVar[_UsageContext | None] = contextvars.ContextVar(
    "riftavyr_ai_usage_context", default=None
)
_SCAN_SCOPE: contextvars.ContextVar[tuple[Path, str, Path] | None] = contextvars.ContextVar(
    "riftavyr_ai_usage_scan_scope", default=None
)
_USAGE_CATEGORY: contextvars.ContextVar[str] = contextvars.ContextVar("qito_usage_category", default="")


@contextmanager
def compaction_usage_scope() -> Generator[None, None, None]:
    """Attribute ledger calls within the existing compactor without changing dispatch."""
    token = _USAGE_CATEGORY.set("compaction")
    try:
        yield
    finally:
        _USAGE_CATEGORY.reset(token)


def project_root(root: str | Path | None = None) -> Path:
    if root is not None:
        candidate = Path(root).expanduser().resolve()
        if not candidate.is_dir():
            raise AIUsageError(f"AI usage project root is not a directory: {candidate}")
        return candidate
    override = os.environ.get("RIFTAVYR_PROJECT_ROOT", "").strip()
    candidates = [Path(override).expanduser()] if override else []
    candidates.append(Path.cwd().resolve())
    candidates.extend(Path.cwd().resolve().parents)
    candidates.append(Path(__file__).resolve().parents[2])
    for candidate in candidates:
        resolved = candidate.resolve()
        if (resolved / "config" / "settings.yaml").is_file():
            return resolved
    raise AIUsageError("Could not locate config/settings.yaml for the AI usage ledger")


def configure_scan_budget(workspace: Any, scan_id: str | None = None) -> Path:
    active_scan_id = scan_id or getattr(workspace, "scan_id", None)
    if not isinstance(active_scan_id, str) or not active_scan_id:
        raise AIUsageError("A scan ID is required to configure the AI usage ledger")
    resolver = getattr(workspace, "resolve_path", None)
    if not callable(resolver):
        raise AIUsageError("An active scan workspace is required for the AI usage ledger")
    resolved_path = resolver("ai_budget.sqlite3")
    if not isinstance(resolved_path, (str, Path)):
        raise AIUsageError("Workspace returned an invalid AI usage ledger path")
    path = Path(resolved_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    os.environ["RIFTAVYR_SCAN_ID"] = active_scan_id
    os.environ["RIFTAVYR_AI_BUDGET_DB"] = str(path)
    root = getattr(workspace, "project_root", None)
    if root is not None:
        os.environ["RIFTAVYR_PROJECT_ROOT"] = str(Path(root).resolve())
    return path


def set_scan_budget_context(workspace: Any, scan_id: str) -> contextvars.Token:
    root = project_root(getattr(workspace, "project_root", None))
    resolver = getattr(workspace, "resolve_path", None)
    if callable(resolver):
        resolved_path = resolver("ai_budget.sqlite3")
        if not isinstance(resolved_path, (str, Path)):
            raise AIUsageError("Workspace returned an invalid AI usage ledger path")
        db_path = Path(resolved_path).expanduser().resolve()
    else:
        db_path = root / "output" / "state" / "ai_budget.sqlite3"
    return _SCAN_SCOPE.set((root, scan_id, db_path))


def browser_run() -> Path | None:
    from riftavyr_local import private_path
    scope = _SCAN_SCOPE.get()
    active = _ACTIVE_CONTEXT.get()
    if scope is not None:
        root, scan_id, database = scope
    elif active is not None:
        root, scan_id, database = active.root, active.scan_id, active.db_path
    else:
        return None
    if database.parent.name == scan_id and database.parent.parent.name == "output":
        return database.parent
    return private_path(root, "output", scan_id)


def reset_scan_budget_context(token: contextvars.Token) -> None:
    _SCAN_SCOPE.reset(token)


def _context(
    root: str | Path | None = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> _UsageContext:
    active = _ACTIVE_CONTEXT.get()
    scan_scope = _SCAN_SCOPE.get()
    resolved_root = project_root(
        root if root is not None else (
            active.root if active else scan_scope[0] if scan_scope else None
        )
    )
    resolved_scan_id = (
        scan_id
        or (active.scan_id if active else None)
        or (scan_scope[1] if scan_scope else None)
        or os.environ.get("RIFTAVYR_SCAN_ID", "").strip()
        or "default"
    )
    configured_db: str | Path | None = db_path
    if configured_db is None and active is not None:
        configured_db = active.db_path
    if configured_db is None and scan_scope:
        configured_db = scan_scope[2]
    if not configured_db:
        configured_db = os.environ.get("RIFTAVYR_AI_BUDGET_DB", "").strip()
    resolved_db_path = (
        Path(configured_db).expanduser().resolve()
        if configured_db
        else resolved_root / "output" / "state" / "ai_budget.sqlite3"
    )
    request_id = active.request_id if active else uuid.uuid4().hex
    return _UsageContext(resolved_root, resolved_scan_id, resolved_db_path, request_id)


_USAGE_COLUMNS = (
    ("input_tokens", "INTEGER"),
    ("output_tokens", "INTEGER"),
    ("cost_known", "INTEGER NOT NULL DEFAULT 1"),
    ("provider", "TEXT NOT NULL DEFAULT ''"),
    ("model", "TEXT NOT NULL DEFAULT ''"),
    ("task_type", "TEXT NOT NULL DEFAULT ''"),
    ("status", "TEXT NOT NULL DEFAULT 'ok'"),
    ("response_sha256", "TEXT NOT NULL DEFAULT ''"),
    ("cached_input_tokens", "INTEGER"),
    ("cost_source", "TEXT NOT NULL DEFAULT 'legacy'"),
    ("attempt_number", "INTEGER"),
    ("token_source", "TEXT NOT NULL DEFAULT 'legacy'"),
    ("usage_category", "TEXT NOT NULL DEFAULT ''"),
)


def _count(value: Any, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"AI usage {name} must be a non-negative integer or None")
    return value


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db_path, timeout=30)
    connection.execute("PRAGMA busy_timeout = 30000")
    connection.execute(
        "CREATE TABLE IF NOT EXISTS ai_spend "
        "(scan_id TEXT PRIMARY KEY, spent_usd REAL NOT NULL DEFAULT 0)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS ai_usage_events("
        "scan_id TEXT NOT NULL, request_id TEXT NOT NULL, cost_usd REAL NOT NULL, "
        "PRIMARY KEY (scan_id, request_id))"
    )
    existing = {row[1] for row in connection.execute("PRAGMA table_info(ai_usage_events)")}
    for column, ddl in _USAGE_COLUMNS:
        if column not in existing:
            try:
                connection.execute(f"ALTER TABLE ai_usage_events ADD COLUMN {column} {ddl}")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise
    return connection


def total_spend(
    *,
    root: str | Path | None = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> float:
    context = _context(root, scan_id, db_path)
    with closing(_connect(context.db_path)) as connection, connection:
        row = connection.execute(
            "SELECT spent_usd FROM ai_spend WHERE scan_id = ?", (context.scan_id,)
        ).fetchone()
    return float(row[0]) if row else 0.0


def current_request_is_priced(
    *,
    root: str | Path | None = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
    request_id: str | None = None,
) -> bool:
    """Return whether the selected request already has a usage event.

    An explicit request ID is important for adapters that reconcile usage after
    leaving the context in which the provider request was created.
    """
    context = _context(root, scan_id, db_path)
    event_id = request_id or context.request_id
    with closing(_connect(context.db_path)) as connection, connection:
        row = connection.execute(
            "SELECT 1 FROM ai_usage_events WHERE scan_id = ? AND request_id = ?",
            (context.scan_id, event_id),
        ).fetchone()
    return row is not None


def record_usage(
    cost_usd: Any,
    *,
    input_tokens: int | None = None,
    output_tokens: int | None = None,
    cost_known: bool = True,
    provider: str = "",
    model: str = "",
    task_type: str = "",
    status: str = "ok",
    response_sha256: str = "",
    root: str | Path | None = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
    request_id: str | None = None,
    cached_input_tokens: int | None = None,
    cost_source: str = "legacy",
    attempt_number: int | None = None,
    token_source: str = "legacy",  # noqa: S107
) -> bool:
    if (
        isinstance(cost_usd, bool)
        or not isinstance(cost_usd, (int, float))
        or not math.isfinite(float(cost_usd))
        or float(cost_usd) < 0
    ):
        raise ValueError("AI usage cost must be finite and non-negative")
    if not isinstance(response_sha256, str) or (response_sha256 and
            (len(response_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in response_sha256))):
        raise ValueError("AI usage response_sha256 must be an empty string or lowercase SHA-256 hex digest")
    input_tokens = _count(input_tokens, "input_tokens")
    output_tokens = _count(output_tokens, "output_tokens")
    cached_input_tokens = _count(cached_input_tokens, "cached_input_tokens")
    if cached_input_tokens is not None and input_tokens is not None and cached_input_tokens > input_tokens:
        cached_input_tokens = None
    attempt_number = _count(attempt_number, "attempt_number")
    context = _context(root, scan_id, db_path)
    event_id = request_id or context.request_id
    with closing(_connect(context.db_path)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        inserted = connection.execute(
            "INSERT OR IGNORE INTO ai_usage_events("
            "scan_id, request_id, cost_usd, input_tokens, output_tokens, cost_known, "
            "provider, model, task_type, status, response_sha256, cached_input_tokens, cost_source, "
            "attempt_number, token_source, usage_category) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                context.scan_id,
                event_id,
                float(cost_usd),
                input_tokens,
                output_tokens,
                int(bool(cost_known)),
                provider,
                model,
                task_type,
                status,
                response_sha256,
                cached_input_tokens,
                cost_source if cost_known else "unknown",
                attempt_number,
                token_source,
                _USAGE_CATEGORY.get(),
            ),
        ).rowcount
        if inserted and float(cost_usd) > 0:
            connection.execute(
                "INSERT INTO ai_spend(scan_id, spent_usd) VALUES (?, ?) "
                "ON CONFLICT(scan_id) DO UPDATE SET spent_usd = spent_usd + excluded.spent_usd",
                (context.scan_id, float(cost_usd)),
            )
    return bool(inserted)


def usage_totals(
    *,
    root: str | Path | None = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    context = _context(root, scan_id, db_path)
    with closing(_connect(context.db_path)) as connection, connection:
        row = connection.execute(
            "SELECT COUNT(*), COALESCE(SUM(cost_usd), 0), "
            "COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), "
            "COALESCE(SUM(1 - cost_known), 0) "
            "FROM ai_usage_events WHERE scan_id = ?",
            (context.scan_id,),
        ).fetchone()
    return {
        "calls": int(row[0]),
        "cost_usd": float(row[1]),
        "input_tokens": int(row[2]),
        "output_tokens": int(row[3]),
        "unpriced_calls": int(row[4]),
    }


def usage_breakdown(*, root: str | Path | None = None, scan_id: str | None = None,
                    db_path: str | Path | None = None) -> dict[str, Any]:
    """Report recorded usage, separating reported, estimated, and unknown costs."""
    context = _context(root, scan_id, db_path)
    with closing(_connect(context.db_path)) as connection, connection:
        rows = connection.execute(
            "SELECT input_tokens, output_tokens, cached_input_tokens, cost_usd, cost_known, "
            "cost_source, attempt_number, task_type, token_source, usage_category "
            "FROM ai_usage_events WHERE scan_id = ?", (context.scan_id,),
        ).fetchall()
    result = {
        "calls": len(rows), "recorded_input_tokens": 0, "recorded_output_tokens": 0,
        "reported_input_tokens": 0, "reported_output_tokens": 0,
        "reported_input_calls": 0, "reported_output_calls": 0,
        "reported_cached_input_tokens": 0, "reported_cache_calls": 0,
        "cached_input_tokens": 0, "uncached_input_tokens": 0,
        "unknown_input_calls": 0, "unknown_output_calls": 0, "unknown_cache_calls": 0,
        "reported_cost_usd": 0.0, "estimated_cost_usd": 0.0, "legacy_cost_usd": 0.0,
        "adapter_supplied_cost_usd": 0.0,
        "recorded_cost_usd": 0.0, "unknown_cost_calls": 0,
        "retry_calls": 0, "retry_recorded_cost_usd": 0.0, "retry_unknown_cost_calls": 0,
        "summarization_calls": 0, "summarization_recorded_cost_usd": 0.0,
        "summarization_unknown_cost_calls": 0,
    }
    for tin, tout, cached, cost, known, source, attempt, task, token_source, category in rows:
        result["recorded_input_tokens"] += tin or 0
        result["recorded_output_tokens"] += tout or 0
        if token_source == "provider_reported":  # noqa: S105
            result["reported_input_tokens"] += tin or 0
            result["reported_output_tokens"] += tout or 0
            result["reported_input_calls"] += int(tin is not None)
            result["reported_output_calls"] += int(tout is not None)
            result["reported_cached_input_tokens"] += cached or 0
            result["reported_cache_calls"] += int(cached is not None)
        result["unknown_input_calls"] += int(tin is None)
        result["unknown_output_calls"] += int(tout is None)
        result["cached_input_tokens"] += cached or 0
        if cached is None or tin is None:
            result["unknown_cache_calls"] += 1
        else:
            result["uncached_input_tokens"] += tin - cached
        if known:
            result["recorded_cost_usd"] += cost
            bucket = ("reported_cost_usd" if source == "provider_reported"
                      else "estimated_cost_usd" if source.startswith("estimated_")
                      else "adapter_supplied_cost_usd" if source == "adapter_supplied"
                      else "legacy_cost_usd")
            result[bucket] += cost
        else:
            result["unknown_cost_calls"] += 1
        for matches, prefix in (
            (attempt is not None and attempt > 1, "retry"),
            (category == "compaction" or str(task or "").lower() in {"summarize", "summary", "summarization", "compact",
                              "compaction", "context_compaction"}, "summarization"),
        ):
            if matches:
                result[f"{prefix}_calls"] += 1
                result[f"{prefix}_recorded_cost_usd"] += cost if known else 0.0
                result[f"{prefix}_unknown_cost_calls"] += int(not known)
    return result


@contextmanager
def usage_request(
    *,
    root: str | Path | None = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> Generator[None, None, None]:
    context = replace(_context(root, scan_id, db_path), request_id=uuid.uuid4().hex)
    token = _ACTIVE_CONTEXT.set(context)
    try:
        yield
    finally:
        _ACTIVE_CONTEXT.reset(token)


@asynccontextmanager
async def async_usage_request(
    *,
    root: str | Path | None = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> AsyncGenerator[None, None]:
    with usage_request(root=root, scan_id=scan_id, db_path=db_path):
        yield

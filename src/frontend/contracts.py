"""Display contract shared by the preview server, fixtures and tests."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class Route:
    id: str
    path: str
    label: str
    group: str


ROUTES: tuple[Route, ...] = (
    Route("dashboard", "/", "Dashboard", "Monitor"),
    Route("stages", "/stages", "Stages", "Monitor"),
    Route("security-analyzer", "/security-analyzer", "Security Analyzer", "Components"),
    Route("riftavyr-evolution", "/riftavyr-evolution", "RIFTAVYR Evolution", "Components"),
    Route("qito", "/qito", "Qito", "Components"),
    Route("ai-agent", "/ai-agent", "AI Agent", "Components"),
    Route("browser", "/browser", "Browser", "Components"),
    Route("findings", "/findings", "Findings", "Results"),
    Route("output-files", "/output-files", "Output Files", "Results"),
    Route("live-logs", "/live-logs", "Live Logs", "Results"),
    Route("run-history", "/run-history", "Run History", "Results"),
    Route("settings", "/settings", "Settings", "System"),
)

ROUTE_PATHS = frozenset(route.path for route in ROUTES)

# Dynamic detail routes. Mirrored by DETAIL_ROUTES in static/js/routes.js.
ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
STAGE_DETAIL_PREFIX = "/stages/"
RUN_DETAIL_PREFIX = "/run-history/"
SCHEMA_VERSION = 2
COMPONENT_IDS = ("security-analyzer", "riftavyr-evolution", "qito", "ai-agent", "browser")

# Stage statuses (documented display contract):
#   complete  finished with a recorded successful outcome
#   running   in progress, not finished
#   warning   reported warnings and has not completed
#   partial   terminal result: valid but incomplete; never counted as complete
#   failed    stopped with a recorded error
#   pending   not started, no work recorded
#   skipped   deliberately not run, excluded from progress totals
STAGE_STATUSES = frozenset({"complete", "running", "pending", "warning", "partial", "failed", "skipped"})
TASK_STATUSES = frozenset({"complete", "running", "pending", "failed", "skipped"})
RUN_STATUSES = frozenset({"pending", "running", "complete", "partial", "failed"})
ISSUE_LEVELS = frozenset({"error", "warning"})
# Scope classifications are recorded, display-only values. "unknown" means not evaluated.
SCOPE_CLASSIFICATIONS = frozenset({"in_scope", "out_of_scope", "excluded", "skipped", "unknown"})
COMPONENT_STATUSES = frozenset({"healthy", "degraded", "unavailable", "idle"})
SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
LOG_LEVELS = frozenset({"debug", "info", "warn", "error"})
AVAILABILITIES = frozenset({"available", "partial", "unavailable"})
REPORT_STATUSES = frozenset({"available", "pending", "unavailable"})
SECTION_KINDS = frozenset({"metrics", "items"})
REF_TYPES = frozenset({"stage", "file"})
# Component detail must stay summary-level. These keys must never appear in it.
FORBIDDEN_DETAIL_KEYS = frozenset({
    "prompt", "prompts", "reasoning", "thoughts", "password", "secret", "token", "api_key",
    "credential", "credentials", "cookie", "cookies", "session", "raw", "headers", "body",
})

# Output file metadata. "dir" is a virtual folder label, never a filesystem path.
FILE_STATUSES = frozenset({"available", "missing", "too_large"})
FILE_DIR_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}(/[a-z0-9][a-z0-9_-]{0,31}){0,3}$")
CONFIRMATIONS = frozenset({"confirmed", "unconfirmed", "unknown"})
FILE_ENCODINGS = frozenset({"text", "base64"})
FILE_MIMES = frozenset({
    "application/json", "text/plain", "text/markdown", "text/csv", "text/html",
    "image/png", "image/jpeg", "image/gif", "image/webp", "application/octet-stream",
})

DATA_MODES = frozenset({"demo", "live"})
_COLLECTIONS = ("stages", "components", "findings", "files", "logs", "history")


def normalize_path(path: str) -> str:
    """Strip a trailing slash (except for the root) so '/stages/' maps to '/stages'."""
    if len(path) > 1 and path.endswith("/"):
        return path.rstrip("/") or "/"
    return path


def is_stage_detail_path(path: str) -> bool:
    path = normalize_path(path)
    return path.startswith(STAGE_DETAIL_PREFIX) and bool(ID_PATTERN.match(path[len(STAGE_DETAIL_PREFIX):]))


def is_run_detail_path(path: str) -> bool:
    path = normalize_path(path)
    return path.startswith(RUN_DETAIL_PREFIX) and bool(ID_PATTERN.match(path[len(RUN_DETAIL_PREFIX):]))


def is_app_route(path: str) -> bool:
    return normalize_path(path) in ROUTE_PATHS or is_stage_detail_path(path) or is_run_detail_path(path)


def _require(condition: bool, message: str, errors: list[str]) -> None:
    if not condition:
        errors.append(message)


def _check_rows(rows: Any, name: str, required: Iterable[str], errors: list[str]) -> list[dict]:
    if not isinstance(rows, list):
        errors.append(f"{name} must be a list")
        return []
    valid: list[dict] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"{name}[{index}] must be an object")
            continue
        missing = [key for key in required if key not in row]
        if missing:
            errors.append(f"{name}[{index}] missing {', '.join(missing)}")
            continue
        valid.append(row)
    return valid


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_nonnegative_number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _is_member(value: Any, choices: frozenset[str]) -> bool:
    return isinstance(value, str) and value in choices


def _validate_stage(row: dict, errors: list[str]) -> None:
    sid = row["id"]
    _require(isinstance(sid, str) and bool(ID_PATTERN.match(sid)), f"stage {sid!r} has an invalid id", errors)
    _require(_is_member(row["status"], STAGE_STATUSES), f"stage {sid} has invalid status", errors)
    progress = row.get("progress")
    if progress is not None:
        ok = (
            isinstance(progress, dict)
            and _is_count(progress.get("done"))
            and _is_count(progress.get("total"))
            and progress["done"] <= progress["total"]
        )
        _require(ok, f"stage {sid} progress must be null or {{done, total}} counts", errors)
    duration = row.get("duration_s")
    _require(
        duration is None or _is_nonnegative_number(duration),
        f"stage {sid} duration_s must be null or a non-negative number",
        errors,
    )
    depends = row.get("depends_on", [])
    _require(isinstance(depends, list) and all(isinstance(d, str) for d in depends), f"stage {sid} depends_on must be a list of ids", errors)
    tasks = row.get("tasks", [])
    _require(isinstance(tasks, list), f"stage {sid} tasks must be a list", errors)
    for index, task in enumerate(tasks if isinstance(tasks, list) else []):
        _require(
            isinstance(task, dict)
            and _is_member(task.get("status"), TASK_STATUSES)
            and "id" in task
            and "name" in task,
            f"stage {sid} task {index} is invalid",
            errors,
        )
    issues = row.get("issues", [])
    _require(isinstance(issues, list), f"stage {sid} issues must be a list", errors)
    for index, issue in enumerate(issues if isinstance(issues, list) else []):
        _require(
            isinstance(issue, dict)
            and _is_member(issue.get("level"), ISSUE_LEVELS)
            and isinstance(issue.get("message"), str),
            f"stage {sid} issue {index} is invalid",
            errors,
        )


def _walk_keys(value: Any):
    if isinstance(value, dict):
        for key, child in value.items():
            yield str(key)
            yield from _walk_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_keys(child)


def _valid_ref(ref: Any) -> bool:
    return (
        isinstance(ref, dict)
        and _is_member(ref.get("type"), REF_TYPES)
        and isinstance(ref.get("id"), str)
        and bool(ID_PATTERN.match(ref["id"]))
    )


def _validate_component_detail(row: dict, errors: list[str]) -> None:
    """Optional per-component summary fields used by the component pages."""
    cid = row["id"]
    bad = sorted({key for key in _walk_keys({k: v for k, v in row.items() if k not in ("id", "name")}) if key.lower() in FORBIDDEN_DETAIL_KEYS})
    _require(not bad, f"component {cid} contains forbidden keys: {', '.join(bad)}", errors)
    availability = row.get("availability")
    _require(availability is None or _is_member(availability, AVAILABILITIES), f"component {cid} has invalid availability", errors)
    stale = row.get("stale_after_s")
    _require(stale is None or (_is_nonnegative_number(stale) and stale > 0), f"component {cid} stale_after_s must be a positive number", errors)
    for name in ("facts", "sections", "events", "errors", "reports"):
        _require(isinstance(row.get(name, []), list), f"component {cid} {name} must be a list", errors)
    for fact in row.get("facts", []) if isinstance(row.get("facts", []), list) else []:
        _require(isinstance(fact, dict) and isinstance(fact.get("label"), str) and isinstance(fact.get("value"), str), f"component {cid} has an invalid fact", errors)
    for section in row.get("sections", []) if isinstance(row.get("sections", []), list) else []:
        ok = isinstance(section, dict) and isinstance(section.get("title"), str) and _is_member(section.get("kind"), SECTION_KINDS)
        _require(ok, f"component {cid} has an invalid section", errors)
        if not ok:
            continue
        metrics = section.get("metrics", [])
        items = section.get("items", [])
        _require(isinstance(metrics, list), f"component {cid} section {section['title']} metrics must be a list", errors)
        _require(isinstance(items, list), f"component {cid} section {section['title']} items must be a list", errors)
        for metric in metrics if isinstance(metrics, list) else []:
            value = metric.get("value") if isinstance(metric, dict) else None
            _require(isinstance(metric, dict) and isinstance(metric.get("label"), str) and (value is None or isinstance(value, str) or _is_nonnegative_number(value)), f"component {cid} section {section['title']} has an invalid metric", errors)
        for item in items if isinstance(items, list) else []:
            _require(isinstance(item, dict) and isinstance(item.get("label"), str) and (item.get("ref") is None or _valid_ref(item.get("ref"))), f"component {cid} section {section['title']} has an invalid item", errors)
    for event in row.get("events", []) if isinstance(row.get("events", []), list) else []:
        _require(isinstance(event, dict) and isinstance(event.get("id"), str) and isinstance(event.get("ts"), str) and _is_member(event.get("level"), LOG_LEVELS) and isinstance(event.get("message"), str), f"component {cid} has an invalid event", errors)
    for issue in row.get("errors", []) if isinstance(row.get("errors", []), list) else []:
        _require(isinstance(issue, dict) and _is_member(issue.get("level"), ISSUE_LEVELS) and isinstance(issue.get("message"), str), f"component {cid} has an invalid error summary", errors)
    for report in row.get("reports", []) if isinstance(row.get("reports", []), list) else []:
        ok = isinstance(report, dict) and isinstance(report.get("label"), str) and _is_member(report.get("status"), REPORT_STATUSES)
        _require(ok and (report.get("file") is None or (isinstance(report.get("file"), str) and bool(ID_PATTERN.match(report["file"])))), f"component {cid} has an invalid report", errors)


def _validate_files(rows: list[dict], errors: list[str]) -> None:
    seen: set[str] = set()
    for row in rows:
        fid = row["id"]
        _require(isinstance(fid, str) and bool(ID_PATTERN.match(fid)), f"file {fid!r} has an invalid id", errors)
        if isinstance(fid, str):
            _require(fid not in seen, f"file id {fid!r} is duplicated", errors)
            seen.add(fid)
        _require(isinstance(row["name"], str) and bool(row["name"]) and "/" not in row["name"] and "\\" not in row["name"], f"file {fid} name must be a plain file name", errors)
        _require(row["size_bytes"] is None or _is_count(row["size_bytes"]), f"file {fid} size_bytes must be a count or null", errors)
        directory = row.get("dir")
        _require(directory is None or (isinstance(directory, str) and bool(FILE_DIR_PATTERN.match(directory))), f"file {fid} dir must be a virtual folder label", errors)
        status = row.get("status")
        _require(status is None or _is_member(status, FILE_STATUSES), f"file {fid} has invalid status", errors)


def _validate_history(row: dict, file_ids: set[str], errors: list[str]) -> None:
    rid = row["id"]
    _require(isinstance(rid, str) and bool(ID_PATTERN.match(rid)), f"history {rid!r} has an invalid id", errors)
    _require(_is_member(row["status"], RUN_STATUSES), f"history {rid} has invalid status", errors)
    for item in row.get("components", []) if isinstance(row.get("components", []), list) else []:
        ok = isinstance(item, dict) and item.get("id") in COMPONENT_IDS and _is_member(item.get("status"), COMPONENT_STATUSES)
        _require(ok, f"history {rid} has an invalid component summary", errors)
    reports = row.get("reports", [])
    _require(isinstance(reports, list), f"history {rid} reports must be a list", errors)
    for item in reports if isinstance(reports, list) else []:
        ok = isinstance(item, dict) and isinstance(item.get("label"), str) and isinstance(item.get("file"), str) and item["file"] in file_ids
        _require(ok, f"history {rid} has a report that does not reference a demo file", errors)


def validate_demo_files(state: Any, content: Any) -> list[str]:
    """Validate the separate demo file-content fixture against the state's file metadata."""
    errors: list[str] = []
    if not isinstance(content, dict) or not isinstance(content.get("files"), dict):
        return ["demo files fixture must contain a files object"]
    _require(isinstance(content.get("meta"), dict) and content["meta"].get("mode") == "demo", "demo files meta.mode must be 'demo'", errors)
    meta = {row["id"]: row for row in (state.get("files") or []) if isinstance(row, dict) and isinstance(row.get("id"), str)} if isinstance(state, dict) else {}
    for fid, entry in content["files"].items():
        _require(isinstance(fid, str) and bool(ID_PATTERN.match(fid)), f"content id {fid!r} is invalid", errors)
        _require(fid in meta, f"content {fid!r} has no file metadata", errors)
        ok = isinstance(entry, dict) and _is_member(entry.get("mime"), FILE_MIMES) and _is_member(entry.get("encoding"), FILE_ENCODINGS) and isinstance(entry.get("content"), str)
        _require(ok, f"content {fid!r} is invalid", errors)
    for fid, row in meta.items():
        if row.get("status", "available") == "available":
            _require(fid in content["files"], f"available file {fid} has no demo content", errors)
    return errors


def _validate_scope(scope: Any, errors: list[str]) -> None:
    if scope is None:
        return
    if not isinstance(scope, dict):
        errors.append("scope must be an object")
        return
    for row in _check_rows(scope.get("items"), "scope.items", ("id", "target", "classification"), errors):
        _require(_is_member(row["classification"], SCOPE_CLASSIFICATIONS), f"scope item {row['id']} has invalid classification", errors)


def validate_demo_state(state: Any) -> list[str]:
    """Return a list of contract violations for a snapshot that must be marked demo."""
    return validate_display_state(state, modes=frozenset({"demo"}))


def validate_display_state(state: Any, modes: frozenset[str] = DATA_MODES) -> list[str]:
    """Shared display contract for demo and live-marked read-only snapshots (mirrors contracts.js)."""
    errors: list[str] = []
    if not isinstance(state, dict):
        return ["state must be an object"]

    meta = state.get("meta")
    expected = " or ".join(sorted(modes))
    _require(
        isinstance(meta, dict) and meta.get("mode") in modes,
        f"meta.mode must be {expected!r}" if len(modes) == 1 else f"meta.mode must be {expected}",
        errors,
    )
    _require(isinstance(meta, dict) and meta.get("schema") == SCHEMA_VERSION, f"meta.schema must be {SCHEMA_VERSION}", errors)
    run = state.get("run")
    _require(isinstance(run, dict) and {"id", "status", "started", "scope"} <= set(run), "run is incomplete", errors)
    if isinstance(run, dict) and "status" in run:
        _require(_is_member(run["status"], RUN_STATUSES), "run has invalid status", errors)
    for name in _COLLECTIONS:
        _require(name in state, f"{name} is required", errors)

    stage_rows = _check_rows(state.get("stages"), "stages", ("id", "name", "component", "status"), errors)
    ids = [row["id"] for row in stage_rows if isinstance(row["id"], str)]
    _require(len(ids) == len(set(ids)), "stage ids must be unique", errors)
    for row in stage_rows:
        _validate_stage(row, errors)
    for row in _check_rows(state.get("components"), "components", ("id", "name", "status", "summary", "metrics"), errors):
        _require(row["id"] in COMPONENT_IDS, f"unknown component {row['id']}", errors)
        _require(_is_member(row["status"], COMPONENT_STATUSES), f"component {row['id']} has invalid status", errors)
        _validate_component_detail(row, errors)
    file_rows = _check_rows(state.get("files"), "files", ("id", "name", "type", "component", "size_bytes", "modified"), errors)
    _validate_files(file_rows, errors)
    file_ids = {row["id"] for row in file_rows if isinstance(row.get("id"), str)}
    for row in _check_rows(state.get("findings"), "findings", ("id", "title", "severity", "component", "status", "summary", "discovered"), errors):
        _require(_is_member(row["severity"], SEVERITIES), f"finding {row['id']} has invalid severity", errors)
        confirmation = row.get("confirmation")
        _require(confirmation is None or _is_member(confirmation, CONFIRMATIONS), f"finding {row['id']} has invalid confirmation", errors)
        report = row.get("report")
        _require(report is None or (isinstance(report, str) and report in file_ids), f"finding {row['id']} references an unknown report file", errors)
    for row in _check_rows(state.get("logs"), "logs", ("id", "ts", "level", "source", "message"), errors):
        _require(_is_member(row["level"], LOG_LEVELS), f"log {row['id']} has invalid level", errors)
    for row in _check_rows(state.get("history"), "history", ("id", "started", "duration_s", "status", "stages_done", "stages_total", "findings"), errors):
        _validate_history(row, file_ids, errors)
    _validate_scope(state.get("scope"), errors)
    return errors

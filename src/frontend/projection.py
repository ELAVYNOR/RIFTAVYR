"""Display projection: turns recorded scan state into the frontend's read-only snapshot.

Only summary fields the dashboard shows are copied. Whole state objects, artifact paths,
metrics dictionaries and error traces never leave this module. Text is passed through the
project's existing display sanitizer. Anything the backend does not record stays unavailable.
"""

from __future__ import annotations

import hashlib
import math
import re
from datetime import UTC, datetime
from typing import Any, Mapping, Sequence

from security_analyzer.core.stage_registry import StageStatus, compute_overall_status
from security_analyzer.ui.sanitize import sanitize_display_text

from .contracts import COMPONENT_IDS, ID_PATTERN, SCHEMA_VERSION

COMPONENT_NAMES = {
    "security-analyzer": "Security Analyzer", "riftavyr-evolution": "RIFTAVYR Evolution",
    "qito": "Qito", "ai-agent": "AI Agent", "browser": "Browser",
}
UNAVAILABLE_SUMMARY = "No read-only summary is published for this component in this run."
STAGE_STATUS_MAP = {
    "PENDING": "pending", "RUNNING": "running", "SUCCESS": "complete",
    "PARTIAL": "partial", "FAILED": "failed", "SKIPPED": "skipped",
}
RUN_STATUS_MAP = {"SUCCESS": "complete", "PARTIAL": "partial", "FAILED": "failed"}
SEVERITY_MAP = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info", "INFORMATIONAL": "info"}
LIMITS = {"stages": 5000, "findings": 500, "logs": 10000, "files": 200, "history": 100}


def map_stage_status(value: Any) -> str:
    """PARTIAL stays partial; an unrecognised value is unknown, never pending or complete."""
    return STAGE_STATUS_MAP.get(str(getattr(value, "value", value) or "").strip().upper(), "unknown")


def map_run_status(state: Mapping[str, Any], *, attached: bool, finished: bool) -> str:
    stages = [e for e in (state.get("stages") or {}).values() if isinstance(e, Mapping)]
    statuses = [str(e.get("status") or "").upper() for e in stages]
    if not finished:
        started = any(s not in ("", "PENDING") for s in statuses)
        return "running" if (attached and started) else "pending"
    if state.get("cancelled"):
        return "failed"
    overall = str(state.get("overall_status") or "").upper()
    if overall in RUN_STATUS_MAP:
        return RUN_STATUS_MAP[overall]
    valid = [s for s in statuses if s in StageStatus.__members__]
    if not valid:
        return "partial"
    return RUN_STATUS_MAP[compute_overall_status(valid).value]


def safe_id(value: Any, prefix: str = "run") -> str:
    text = str(value or "")
    if ID_PATTERN.match(text):
        return text
    return f"{prefix}-{hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()[:12]}"


def _text(value: Any, limit: int) -> str:
    return sanitize_display_text(value, limit=limit).strip() if isinstance(value, str) else ""


def _time(value: Any) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return text


def _stage_rows(state: Mapping[str, Any], definitions: Sequence[Mapping[str, Any]]) -> list[dict]:
    recorded = state.get("stages") if isinstance(state.get("stages"), Mapping) else {}
    known = {d["id"] for d in definitions if ID_PATTERN.match(str(d.get("id", "")))}
    rows: list[dict] = []
    for d in definitions:
        sid = str(d.get("id", ""))
        if sid not in known:
            continue
        entry = recorded.get(sid) if isinstance(recorded.get(sid), Mapping) else None
        status = map_stage_status(entry.get("status")) if entry else "unknown"
        row: dict[str, Any] = {
            "id": sid, "name": _text(d.get("title"), 160) or sid, "component": "security-analyzer",
            "status": status, "description": f"Phase: {_text(d.get('phase'), 40)}" if d.get("phase") else "",
            "depends_on": [x for x in d.get("dependencies", ()) if x in known], "issues": [],
        }
        if entry:
            for src, dst in (("started_at", "started"), ("finished_at", "finished")):
                stamp = _time(entry.get(src))
                if stamp:
                    row[dst] = stamp
            duration = entry.get("duration_sec")
            if row.get("finished") and isinstance(duration, (int, float)) and not isinstance(duration, bool) and duration >= 0:
                row["duration_s"] = round(float(duration), 1)
            detail = _text(entry.get("error"), 300) or _text(entry.get("summary"), 300)
            if status == "failed":
                row["issues"].append({"level": "error", "message": detail or "The stage failed."})
            elif status == "partial":
                row["issues"].append({"level": "warning", "message": "Partial result: valid but incomplete. " + detail})
            elif status == "unknown":
                row["issues"].append({"level": "warning", "message": "The recorded status is not recognised."})
        rows.append(row)
    return rows[: LIMITS["stages"]]


def _log_rows(stages: Sequence[Mapping[str, Any]]) -> list[dict]:
    """Log lines derived only from recorded stage timestamps; no other telemetry is read."""
    out: list[dict] = []
    for s in stages:
        if s.get("started"):
            out.append({"id": f"{s['id']}-start", "ts": s["started"], "level": "info", "source": "security-analyzer", "message": f"Stage started: {s['name']}"})
        if s.get("finished"):
            level = {"failed": "error", "partial": "warn", "warning": "warn"}.get(s["status"], "info")
            out.append({"id": f"{s['id']}-end", "ts": s["finished"], "level": level, "source": "security-analyzer", "message": f"Stage {s['status']}: {s['name']}"})
    out.sort(key=lambda r: r["ts"])
    return out[-LIMITS["logs"]:]


SUMMARY_AVAILABILITY = {"available", "partial", "unavailable"}
SUMMARY_STATUS = {"healthy", "degraded", "unavailable", "idle"}
SECRET_LIKE = re.compile(r"(?i)(bearer\s+\S+|(?:api[_-]?key|token|secret|password|cookie)\s*[=:]\s*\S+|sk-[A-Za-z0-9_-]{8,})")


def _clean(value: Any, limit: int) -> str:
    return SECRET_LIKE.sub("[redacted]", _text(value, limit))


def _summary_row(cid: str, raw: Any, run_id: str) -> dict | None:
    """Approved aggregate summary for one non-analyzer component. None = not published for this run."""
    if cid == "security-analyzer" or not isinstance(raw, Mapping):
        return None
    if safe_id(raw.get("run_id"), "run") != run_id or not raw.get("run_id"):
        return None  # a summary from another run never carries over
    availability = str(raw.get("availability") or "").lower()
    if availability not in SUMMARY_AVAILABILITY:
        return None
    status = str(raw.get("status") or "").lower()
    if status not in SUMMARY_STATUS:
        status = "unavailable" if availability == "unavailable" else "degraded" if availability == "partial" else "healthy"
    metrics = []
    for m in (raw.get("metrics") if isinstance(raw.get("metrics"), list) else [])[:16]:
        if not isinstance(m, Mapping):
            continue
        label, value = _clean(m.get("label"), 60), m.get("value")
        if not label:
            continue
        if isinstance(value, bool) or not (value is None or isinstance(value, (int, float, str))):
            continue
        if isinstance(value, float) and not math.isfinite(value):
            continue
        if isinstance(value, (int, float)) and value < 0:
            value = None
        if isinstance(value, str):
            value = _clean(value, 80) or None
        metrics.append({"label": label, "value": value})
    summary = _clean(raw.get("summary"), 300) or UNAVAILABLE_SUMMARY
    row: dict[str, Any] = {"id": cid, "name": COMPONENT_NAMES[cid], "status": status, "availability": availability,
                           "summary": summary, "metrics": metrics}
    updated = _time(raw.get("updated"))
    if updated:
        row["updated"] = updated
    return row


def _components(stages: Sequence[Mapping[str, Any]], summaries: Any = None, run_id: str = "") -> list[dict]:
    counts = {k: sum(1 for s in stages if s["status"] == k) for k in ("failed", "partial", "warning", "complete", "running")}
    if not stages or all(s["status"] == "pending" for s in stages):
        sa_status = "idle"
    elif counts["failed"] or counts["partial"] or counts["warning"]:
        sa_status = "degraded"
    else:
        sa_status = "healthy"
    base = {"metrics": [], "facts": [], "sections": [], "events": [], "errors": [], "reports": []}
    recorded = [t for st in stages for t in (st.get("started"), st.get("finished")) if t]
    if recorded:  # the last recorded stage time, never the time of this request
        base["updated"] = max(recorded)
    rows = []
    for cid in COMPONENT_IDS:
        if cid == "security-analyzer":
            rows.append({**base, "id": cid, "name": COMPONENT_NAMES[cid], "status": sa_status, "availability": "available",
                         "summary": "Derived from recorded stage results.",
                         "metrics": [{"label": "Stages reported", "value": len(stages)}, {"label": "Complete", "value": counts["complete"]},
                                     {"label": "Partial", "value": counts["partial"]}, {"label": "Failed", "value": counts["failed"]}]})
        else:
            published = _summary_row(cid, summaries.get(cid) if isinstance(summaries, Mapping) else None, run_id)
            if published:
                rows.append({**{k: v for k, v in base.items() if k != "updated"}, **published})
            else:
                rows.append({**base, "id": cid, "name": COMPONENT_NAMES[cid], "status": "unavailable", "availability": "unavailable", "summary": UNAVAILABLE_SUMMARY})
    return rows


def _report_state(report: Mapping[str, Any] | None) -> dict:
    """Distinguishes no published report, a report with zero findings, and invalid entries."""
    items = report.get("findings") if isinstance(report, Mapping) else None
    if not isinstance(items, list):
        return {"status": "not_published", "findings": None, "invalid": 0}
    valid = len(_findings(report))
    invalid = sum(1 for i in items if not (isinstance(i, Mapping) and SEVERITY_MAP.get(str(i.get("severity") or "").upper()) and _text(i.get("title"), 200)))
    return {"status": "published", "findings": valid, "invalid": invalid}


def _findings(report: Mapping[str, Any] | None) -> list[dict]:
    items = report.get("findings") if isinstance(report, Mapping) else None
    out: list[dict] = []
    for index, item in enumerate(items if isinstance(items, list) else []):
        if not isinstance(item, Mapping):
            continue
        severity = SEVERITY_MAP.get(str(item.get("severity") or "").upper())
        title = _text(item.get("title"), 200)
        if not severity or not title:
            continue
        out.append({"id": "f-" + hashlib.sha256(f"{index}:{title}".encode()).hexdigest()[:10], "title": title, "severity": severity,
                    "component": "security-analyzer", "status": "reported", "confirmation": "unknown",
                    "summary": _text(item.get("description") or item.get("summary"), 300)})
        if len(out) >= LIMITS["findings"]:
            break
    return out


def _history(current: Mapping[str, Any], past: Sequence[Mapping[str, Any]]) -> list[dict]:
    rows = []
    for item in past:
        sid = str(item.get("scan_id") or "")
        status = RUN_STATUS_MAP.get(str(item.get("overall_status") or "").upper())
        if not ID_PATTERN.match(sid) or sid == current["id"] or status is None:
            continue
        row = {"id": sid, "status": status, "components": [], "reports": [], "note": _text(f"Target: {item.get('target', '')}", 200)}
        started = _time(item.get("started_at"))
        if started:
            row["started"] = started
        if isinstance(item.get("stage_count"), int) and item["stage_count"] >= 0:
            row["stages_total"] = item["stage_count"]
        rows.append(row)
    return ([dict(current)] + rows)[: LIMITS["history"]]


def build_snapshot(raw: Mapping[str, Any], *, generated: str) -> dict:
    """raw: state, definitions, finished, attached, scan_id, report, files, past_runs. Returns a live-marked snapshot."""
    state = raw["state"] if isinstance(raw.get("state"), Mapping) else {}
    run_id = safe_id(raw.get("scan_id") or state.get("scan_id"))
    stages = _stage_rows(state, raw.get("definitions") or [])
    status = map_run_status(state, attached=bool(raw.get("attached", True)), finished=bool(raw.get("finished")))
    started = _time(state.get("started_at") or state.get("created_at"))
    run: dict[str, Any] = {"id": run_id, "status": status, "scope": _text(f"Target: {state.get('target', '')}", 200) if state.get("target") else "Target not recorded"}
    if started:
        run["started"] = started
    files = list(raw.get("files") or [])[: LIMITS["files"]]
    current_row = {"id": run_id, "status": status, "stages_done": sum(1 for s in stages if s["status"] == "complete"), "stages_total": len(stages)}
    if started:
        current_row["started"] = started
    current_row["components"] = []
    current_row["reports"] = []
    return {
        "meta": ({"mode": "live", "label": "Recorded run (read-only, not live)", "recorded": True, "schema": SCHEMA_VERSION, "generated": generated}
                 if raw.get("recorded") else {"mode": "live", "label": "Live (read-only)", "schema": SCHEMA_VERSION, "generated": generated}),
        "run": run, "stages": stages, "components": _components(stages, state.get("component_summaries"), run_id),
        "findings": _findings(raw.get("report")), "files": files, "logs": _log_rows(stages),
        "report_state": _report_state(raw.get("report")),
        "log_source": {"kind": "stage-derived", "complete": False, "label": "Stage lifecycle notices only. This is not the full terminal log."},
        "history": _history(current_row, raw.get("past_runs") or []),
    }


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

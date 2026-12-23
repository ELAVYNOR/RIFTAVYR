"""Read-only display records for exactly one stage in one output directory."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from pathlib import Path

from .contracts import ID_PATTERN
from .projection import _text

_PRIVATE = re.compile(r"(?i)cookie|secret|passw|token|api.?key|authorization|credential|session|storage.state|profile|\.env|private.key")
_MAX = 8 * 1024 * 1024


def display(value):
    if not isinstance(value, str):
        return ""
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", value[:4096])
    text = re.sub(r"(?i)https?://\S+|(?<!\w)(?:[A-Za-z]:)?[/\\]\S+", "[location]", text)
    text = _text(text, 800)
    if _PRIVATE.search(text) or re.search(r"(?i)\b(curl|wget|command|headers?|payload)\b", text):
        return "[redacted]"
    return " ".join(text.split())


def _plain(path):
    try:
        return not path.is_symlink() and path.is_dir() and path.resolve() == path.absolute()
    except (OSError, RuntimeError):
        return False


def _read(path, *, tail=False):
    try:
        if not _plain(path.parent) or path.is_symlink() or not path.is_file():
            return b""
        with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                               | getattr(os, "O_NONBLOCK", 0)), "rb") as stream:
            info = os.fstat(stream.fileno())
            if info.st_nlink != 1 or info.st_mode & 0o170000 != 0o100000:
                return b""
            if info.st_size > _MAX:
                if not tail:
                    return b""
                stream.seek(-_MAX, 2)
                stream.readline(_MAX)
            return stream.read(_MAX)
    except (OSError, ValueError):
        return b""


def _object(raw):
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (ValueError, RecursionError):
        return {}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _names(items):
    if not isinstance(items, list):
        return []
    names = []
    for item in items:
        name = item.get("path") if isinstance(item, dict) else item
        if not isinstance(name, str) or _PRIVATE.search(name):
            continue
        leaf = name.replace("\\", "/").split("/")[-1]
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,119}", leaf):
            names.append(display(leaf))
    return list(dict.fromkeys(names))


def _metrics(*sources):
    result = {}
    for source in sources:
        for key, value in _dict(source).items():
            if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_ -]{0,60}", key) and not _PRIVATE.search(key):  # noqa: SIM102
                if type(value) in (int, float) and abs(value) <= 1e18 and math.isfinite(value):
                    result[key.replace("_", " ")] = value
    return result


def _events(path, sid, scan):
    for name in ("execution.jsonl", "stage-display.jsonl"):
        for line in _read(path / "logs" / name, tail=True).splitlines():
            if len(line) > 65536:
                continue
            event = _object(line)
            if event.get("stage_id") != sid or event.get("scan_id", scan) != scan:
                continue
            message = " ".join(filter(None, (display(event.get(k)) for k in
                                             ("event", "status", "summary", "error", "message"))))
            if message:
                yield {"time": display(event.get("timestamp")), "message": message,
                       "source": "Terminal" if name.startswith("stage-") else "Event"}


def _records(path, sid, scan):
    stages = path / "stages"
    if not _plain(stages):
        return
    for folder in sorted(stages.iterdir()):
        if not _plain(folder):
            continue
        for file in sorted(folder.glob("*.json")):
            row = _object(_read(file))
            if row.get("stage_id") == sid and row.get("scan_id") == scan:
                yield file.name, row


def _tool(name, row):
    result = _dict(row.get("result"))
    files = [v for k, v in result.items() if k.endswith("_artifact") and not _PRIVATE.search(k)]
    files += row["outputs"] if isinstance(row.get("outputs"), list) else []
    return {"name": display(name), "status": display(row.get("status")) or "Unknown",
            "summary": display(result.get("summary") or row.get("summary") or
                               row.get("reason") or row.get("result")),
            "metrics": _metrics(row.get("metrics"), result, {"seconds": row.get("duration_sec")}),
            "files": _names(files), "inputs": _names(row.get("input_artifacts")),
            "errors": len(row["errors"]) if isinstance(row.get("errors"), list) else 0}


def detail(path, sid, scan, state, offset):
    final, tools, stale = {}, [], False
    for file, row in _records(path, sid, scan):
        if file == "final_output.json":
            if (row.get("status") and state.get("status") and row["status"] != state["status"]) or (
                    state.get("started_at") and row.get("started_at") and
                    str(row["started_at"]) < str(state["started_at"])):
                stale = True
            else:
                final = row
        elif isinstance(row.get("tool"), str):
            tools.append(_tool(row["tool"], row))
    for name, record in _dict(final.get("tools")).items():
        if not any(tool["name"] == name for tool in tools):
            tools.append(_tool(name, _dict(record)))
    normalized = _dict(final.get("normalized_output"))
    inputs = _names(final.get("input_artifacts"))
    outputs = _names(normalized.get("artifacts")) + _names(state.get("artifacts"))
    for tool in tools:
        inputs.extend(tool["inputs"])
        outputs.extend(tool["files"])
    outputs = list(dict.fromkeys(outputs))
    status = display(state.get("status")) or "Unknown"
    summary = list(dict.fromkeys(filter(None, (display(item.get("summary"))
                                                for item in (normalized, final, state)))))
    headline = {"success": "The stage completed.", "partial": "The stage finished with partial results.",
                "running": "The stage is still running.", "failed": "The stage failed.",
                "pending": "The stage has not started.", "skipped": "The stage was skipped."}.get(
                    status.lower(), f"Stage status is {status.lower()}.")
    records = "tool record" if len(tools) == 1 else "tool records"
    files = "output name" if len(outputs) == 1 else "distinct output names"
    headline += f" The run recorded {len(tools)} {records} and {len(outputs)} {files}."
    logs = sorted(_events(path, sid, scan), key=lambda e: e["time"], reverse=True)
    return {"status": status, "tools": tools, "inputs": list(dict.fromkeys(inputs)),
            "outputs": outputs, "summary": [headline, *summary], "error": display(state.get("error")),
            "metrics": _metrics(normalized.get("metrics"), state.get("metrics")),
            "stale": stale, "logs": logs[offset:offset+100], "logCount": len(logs),
            "logTail": any(p.is_file() and not p.is_symlink() and p.stat().st_size > _MAX
                           for p in (path/"logs"/"execution.jsonl", path/"logs"/"stage-display.jsonl")
                           if _plain(p.parent))}


def catalog(current, stage="", run="", offset=0):
    current = Path(current).absolute()
    result = {"runs": [], "stages": [], "detail": None}
    if stage and not ID_PATTERN.fullmatch(stage):
        return result
    if run and not re.fullmatch("[0-9a-f]{24}", run):
        return result
    paths = [current]
    if current.parent.name == "output" and _plain(current.parent):
        paths = sorted(current.parent.iterdir(), key=lambda p: (p != current, p.name))
    for path in paths:
        if not _plain(path) or path.name.startswith("."):
            continue
        state = _object(_read(path / "scan_state.json"))
        scan = state.get("scan_id")
        if not isinstance(scan, str) or not scan or (path != current and scan != path.name):
            continue
        rows = _dict(state.get("stages"))
        if not stage:
            result["stages"].extend(s for s in rows if ID_PATTERN.fullmatch(s))
            continue
        if not isinstance(rows.get(stage), dict):
            continue
        key = hashlib.sha256((path.name + "\0" + scan).encode()).hexdigest()[:24]
        if run and key != run:
            continue
        result["runs"].append({"id": key, "label": display(path.name), "current": path == current,
                               "status": display(rows[stage].get("status")) or "Unknown"})
        if key == run:
            result["detail"] = detail(path, stage, scan, rows[stage], max(0, offset))
    result["stages"] = list(dict.fromkeys(result["stages"]))
    return result

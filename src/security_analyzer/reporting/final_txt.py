"""Human-readable per-stage TXT reports (an output-only layer).

Layout, created separately for every scan::

    output/<scan_id>/final_outputtxt/stage_NN/stage_NN.txt

``NN`` is the stage's ``logical_order`` from the stage registry, so every stage
owns exactly one file even when several stages share a numbered stage directory.

Isolation contract (enforced by ``WorkspaceManager.read_json`` and by tests):
nothing in the pipeline ever reads these files. They are not a stage input, are
not listed in any stage artifact contract, and are never consumed by RIFTAVYR
Evolution or the Security Analyzer. Failures here can never change a stage
outcome: callers wrap every call and only log a diagnostic.
"""
from __future__ import annotations

import contextlib
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from security_analyzer.core.exceptions import WorkspaceBoundaryError
from security_analyzer.core.workspace import FINAL_TXT_DIRNAME
from security_analyzer.utils.redaction import scrub_text

_RULE = "=" * 78
_SUB = "-" * 78
_LINE_LIMIT = 300

# Top-level artifact keys rendered under the dedicated report sections.
FINDING_KEYS = ("findings", "canonical_findings", "confirmed_findings",
                "potential_findings", "vulnerabilities")
ASSET_KEYS = ("hosts", "subdomains", "ips", "endpoints", "urls", "paths", "routes",
              "probes", "services", "operations", "bundles", "chains", "records")
# Keys that carry bulk payloads or bookkeeping rather than results.
_SKIP_KEYS = frozenset({
    "schema_version", "scan_id", "stage_id", "provenance", "raw", "raw_output",
    "body", "response_body", "html", "content", "artifact_hashes",
    "generated_at", "updated_at", "artifact_kind", "last_writer", "contributors",
    "convergence",
})
# Top-level artifact keys whose entries are warnings or errors worth surfacing.
NOTE_KEYS = ("notes", "warnings", "errors", "info_notes")
_SENSITIVE_PARTS = ("password", "passwd", "secret", "token", "authorization",
                    "cookie", "api_key", "apikey", "credential", "private_key")
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
_PREFERRED_FIELDS = ("severity", "title", "name", "category", "type", "hostname", "host",
                     "ip", "port", "service", "url", "endpoint", "path", "method", "status",
                     "status_code", "tool", "record_type", "value", "description", "reason",
                     "verdict", "id")
# Identifier/timestamp bookkeeping that clutters one-line summaries.
_NOISE_FIELDS = frozenset({
    "asset_id", "endpoint_id", "first_seen", "last_seen", "canonical_url", "discovered",
    "excluded", "first_round", "identity", "root_domain", "in_scope", "authenticated",
})


def _is_sensitive(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in _SENSITIVE_PARTS)


def _clean(value: Any, limit: int = _LINE_LIMIT) -> str:
    """One scrubbed, whitespace-collapsed, length-limited line."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str, sort_keys=True)
    text = " ".join(scrub_text(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _item_line(item: Any) -> str:
    if _is_scalar(item):
        return _clean(str(item))
    if isinstance(item, dict):
        parts: list[str] = []
        seen: set[str] = set()
        for key in (*_PREFERRED_FIELDS, *item):
            if key in seen or key in _SKIP_KEYS or key not in item:
                continue
            if key in _NOISE_FIELDS and len(parts) >= 2:
                continue
            seen.add(key)
            value = item[key]
            if not _is_scalar(value) or value in ("", None):
                continue
            parts.append(f"{key}={'[REDACTED]' if _is_sensitive(key) else _clean(str(value), 160)}")
            if len(parts) >= 8:
                break
        nested = [k for k, v in item.items() if not _is_scalar(v) and k not in _SKIP_KEYS]
        if nested and len(parts) < 8:
            parts.append(f"(+{len(nested)} nested: {', '.join(sorted(nested)[:4])})")
        return _clean(" | ".join(parts)) if parts else _clean(item)
    return _clean(item)


def _severity_key(item: Any) -> tuple[int, str]:
    if isinstance(item, dict):
        sev = str(item.get("severity") or "").lower()
        return (_SEVERITY_RANK.get(sev, 5), str(item.get("title") or item.get("name") or ""))
    return (6, str(item))


def _render_list(name: str, rows: list[Any], indent: str = "") -> list[str]:
    lines = [f"{indent}{name} ({len(rows)})"]
    lines.extend(f"{indent}  - {_item_line(row)}" for row in rows)
    return lines


def _render_mapping(name: str, mapping: dict[str, Any], indent: str = "") -> list[str]:
    lines = [f"{indent}{name}"]
    for key in sorted(mapping):
        value = mapping[key]
        if key in _SKIP_KEYS:
            continue
        if _is_sensitive(key):
            lines.append(f"{indent}  {key}: [REDACTED]")
        elif _is_scalar(value):
            if value not in ("", None):
                lines.append(f"{indent}  {key}: {_clean(str(value))}")
        elif isinstance(value, list):
            if value and all(_is_scalar(v) for v in value) and len(value) <= 12:
                lines.append(f"{indent}  {key}: {_clean(', '.join(str(v) for v in value))}")
            else:
                lines.extend(_render_list(key, value, indent + "  "))
        elif isinstance(value, dict):
            lines.append(f"{indent}  {key}: {_item_line(value)}")
    return lines


def _seconds(started: str, finished: str) -> str:
    try:
        delta = datetime.fromisoformat(finished) - datetime.fromisoformat(started)
        return f"{max(delta.total_seconds(), 0.0):.1f}s"
    except (TypeError, ValueError):
        return "unknown"


class FinalTxtReporter:
    """Write and discard one TXT report per stage inside the active scan only."""

    def __init__(self, workspace: Any) -> None:
        self.workspace = workspace

    # ------------------------------------------------------------------ paths
    @staticmethod
    def stage_label(definition: Any) -> str:
        order = int(getattr(definition, "logical_order", 0) or 0)
        if order < 1:
            raise WorkspaceBoundaryError(f"stage {definition.stage_id!r} has no logical order")
        return f"stage_{order:02d}"

    def relative_path(self, definition: Any) -> str:
        label = self.stage_label(definition)
        return f"{FINAL_TXT_DIRNAME}/{label}/{label}.txt"

    def _scan_dir(self) -> Path:
        scan_dir = getattr(self.workspace, "scan_dir", None)
        if scan_dir is None or getattr(self.workspace, "scan_id", None) is None:
            raise WorkspaceBoundaryError("WorkspaceManager has no active scan for final TXT output")
        return Path(scan_dir)

    def _safe_target(self, definition: Any, *, create: bool) -> Path:
        scan_dir = self._scan_dir()
        root = scan_dir / FINAL_TXT_DIRNAME
        stage_dir = root / self.stage_label(definition)
        for candidate in (root, stage_dir):
            if candidate.is_symlink():
                raise WorkspaceBoundaryError("final TXT directories cannot be symlinks")
        if create:
            stage_dir.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(root, 0o700)
                os.chmod(stage_dir, 0o700)
        resolved = stage_dir.resolve()
        try:
            resolved.relative_to(scan_dir.resolve())
        except ValueError as exc:
            raise WorkspaceBoundaryError("final TXT directory escapes the scan workspace") from exc
        target = stage_dir / f"{self.stage_label(definition)}.txt"
        if target.is_symlink():
            raise WorkspaceBoundaryError("final TXT file cannot be a symlink")
        return target

    # ------------------------------------------------------------- operations
    def discard(self, definition: Any) -> None:
        """Remove a stale report when the stage starts running again."""
        target = self._safe_target(definition, create=False)
        target.unlink(missing_ok=True)

    def write(
        self, definition: Any, *, status: str, summary: str, error: str,
        metrics: dict[str, Any], artifacts: list[str], artifact_hashes: dict[str, str],
        started_at: str, finished_at: str,
    ) -> str:
        """Render and atomically write the report; returns its scan-relative path."""
        target = self._safe_target(definition, create=True)
        text = self.render(
            definition, status=status, summary=summary, error=error, metrics=metrics,
            artifacts=artifacts, artifact_hashes=artifact_hashes,
            started_at=started_at, finished_at=finished_at,
        )
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return self.relative_path(definition)

    # -------------------------------------------------------------- rendering
    def _load_artifact(self, relative: str) -> dict[str, Any] | None:
        if not isinstance(relative, str):
            return None
        try:
            is_final_txt_path = getattr(self.workspace, "is_final_txt_path", None)
            if callable(is_final_txt_path) and is_final_txt_path(relative):
                return None
            path = self.workspace.resolve_path(relative)
            if path.is_symlink() or not path.is_file():
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError, WorkspaceBoundaryError):
            return None
        return data if isinstance(data, dict) else None

    def _tool_rows(self, definition: Any) -> list[dict[str, Any]]:
        """Per-tool envelopes the stage wrote next to its final_output.json."""
        try:
            directory = self.workspace.stage_output_dir(definition.stage_id)
        except (WorkspaceBoundaryError, OSError):
            return []
        rows: list[dict[str, Any]] = []
        for path in sorted(directory.glob("*.json")):
            if path.name in {"final_output.json", "summary.json"} or path.is_symlink():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeError):
                continue
            if isinstance(data, dict) and data.get("stage_id") == definition.stage_id and data.get("tool"):
                rows.append(data)
        return rows

    def render(
        self, definition: Any, *, status: str, summary: str, error: str,
        metrics: dict[str, Any], artifacts: list[str], artifact_hashes: dict[str, str],
        started_at: str, finished_at: str,
    ) -> str:
        label = self.stage_label(definition)
        number = label.split("_", 1)[1]
        lines = [
            _RULE, "RIFTAVYR - STAGE FINAL OUTPUT (human-readable report)", _RULE,
            f"Scan ID      : {self.workspace.scan_id}",
            f"Stage        : {number} - {definition.stage_id}",
            f"Stage name   : {definition.title}",
            f"Status       : {status}",
            f"Started      : {started_at or 'unknown'}",
            f"Finished     : {finished_at or 'unknown'}",
            f"Duration     : {_seconds(started_at, finished_at)}",
            f"Report file  : {self.relative_path(definition)}",
            "Note         : Generated for human inspection only. The pipeline never reads this file.",
            "",
        ]

        if status != "SUCCESS":
            reasons = [r for r in (summary, error) if r]
            lines += [f"!! This stage is {status}, not fully successful. Results below are whatever was preserved.", ""]
            if reasons:
                lines += ["Reason(s):", *(f"  - {_clean(r)}" for r in reasons), ""]

        lines += ["STAGE SUMMARY", _SUB, _clean(summary) if summary else "(no summary recorded)", ""]

        warnings: list[str] = []
        if error:
            warnings.append(f"error: {_clean(error)}")

        findings: list[Any] = []
        asset_blocks: list[list[str]] = []
        other_blocks: list[list[str]] = []
        missing: list[str] = []
        for relative in artifacts:
            payload = self._load_artifact(relative)
            if payload is None:
                missing.append(relative)
                continue
            for key in sorted(payload):
                value = payload[key]
                if key in _SKIP_KEYS:
                    continue
                if key in NOTE_KEYS and isinstance(value, list):
                    warnings.extend(f"{key[:-1] if key.endswith('s') else key}: {_item_line(v)}" for v in value)
                elif key in FINDING_KEYS and isinstance(value, list):
                    findings.extend(value)
                elif key in ASSET_KEYS and isinstance(value, list):
                    asset_blocks.append(_render_list(f"{key}  [{relative}]", value))
                elif key == "tools" and isinstance(value, dict):
                    for tool_name, row in sorted(value.items()):
                        if isinstance(row, dict) and row.get("reason"):
                            warnings.append(f"{tool_name}: {_clean(row['reason'])}")
                    other_blocks.append(_render_mapping(f"{key}  [{relative}]", value))
                elif _is_scalar(value):
                    if value not in ("", None):
                        other_blocks.append([f"{key}: {_clean(str(value))}  [{relative}]"])
                elif isinstance(value, list):
                    other_blocks.append(_render_list(f"{key}  [{relative}]", value))
                elif isinstance(value, dict):
                    other_blocks.append(_render_mapping(f"{key}  [{relative}]", value))
        for relative in missing:
            warnings.append(f"declared artifact missing or unreadable: {relative}")

        tool_rows = self._tool_rows(definition)
        lines += ["TOOL RESULTS", _SUB]
        if tool_rows:
            for row in tool_rows:
                result = row.get("result") if isinstance(row.get("result"), dict) else {}
                errors = [e for e in (row.get("errors") or []) if e]
                lines.append(
                    f"  {row.get('tool')}: status={row.get('status')} exit={row.get('exit_code')} "
                    f"duration={row.get('duration_sec')}s records={result.get('record_count', 'n/a')} "
                    f"version={_clean(str(row.get('tool_version') or 'n/a'), 40)}"
                )
                for err in errors:
                    warnings.append(f"{row.get('tool')}: {_clean(err)}")
        else:
            lines.append("  (no per-tool result files for this stage)")
        lines.append("")

        lines += [f"FINDINGS ({len(findings)})", _SUB]
        if findings:
            lines += [f"  - {_item_line(item)}" for item in sorted(findings, key=_severity_key)]
        else:
            lines.append("  (none reported by this stage)")
        lines.append("")

        lines += ["DISCOVERED ASSETS / ENDPOINTS / RECORDS", _SUB]
        if asset_blocks:
            for block in asset_blocks:
                lines += block
                lines.append("")
        else:
            lines += ["  (none reported by this stage)", ""]

        if other_blocks:
            lines += ["OTHER STAGE DATA", _SUB]
            for block in other_blocks:
                lines += block
            lines.append("")

        lines += ["WARNINGS / ERRORS", _SUB]
        lines += [f"  - {w}" for w in dict.fromkeys(warnings)] or ["  (none)"]
        lines.append("")

        metric_rows = {k: v for k, v in (metrics or {}).items() if k != "canonical_commit"}
        lines += ["METRICS", _SUB]
        lines += [f"  {k}: {_clean(str(v))}" for k, v in sorted(metric_rows.items())] or ["  (none)"]
        lines.append("")

        lines += ["ARTIFACTS (machine-readable sources of the data above)", _SUB]
        for relative in artifacts:
            digest = (artifact_hashes or {}).get(relative, "")
            lines.append(f"  {relative}" + (f"  sha256={digest}" if digest else ""))
        if not artifacts:
            lines.append("  (none)")
        lines += ["", _RULE, f"End of {label}", _RULE, ""]
        return "\n".join(lines)


__all__ = ["FinalTxtReporter", "FINAL_TXT_DIRNAME"]

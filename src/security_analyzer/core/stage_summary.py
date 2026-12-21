"""Generate readable per-stage summaries from persisted stage and artifact outputs."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return {}
    return value if isinstance(value, dict) else {}


def write_stage_summaries(scan_dir: str | Path) -> list[str]:
    root = Path(scan_dir).resolve()
    stages_root = root / "stages"
    written: list[str] = []
    if stages_root.is_symlink() or not stages_root.is_dir():
        return written
    for final_output in sorted(stages_root.glob("*/final_output.json")):
        stage_dir = final_output.parent
        if stage_dir.is_symlink() or final_output.is_symlink():
            continue
        try:
            stage_dir.resolve().relative_to(root)
        except ValueError:
            continue
        output = _load(final_output)
        normalized = output.get("normalized_output")
        normalized = normalized if isinstance(normalized, dict) else {}
        metrics_raw = normalized.get("metrics")
        metrics = ({key: value for key, value in metrics_raw.items() if key != "canonical_commit"}
                   if isinstance(metrics_raw, dict) else {})
        summary = str(normalized.get("summary") or "")
        error = str(normalized.get("error") or "none")
        lines = [
            f"# {output.get('stage_name') or output.get('stage_id') or stage_dir.name} ({output.get('stage_id') or 'unknown'})",
            f"- **Status:** {output.get('status') or 'UNKNOWN'}",
            f"- **Summary:** {summary}",
            f"- **Error:** {error}",
            "",
            "## Metrics",
        ]
        lines.extend(f"- {key}: {value}" for key, value in metrics.items())
        lines.extend(["", "## Output files"])
        digest: dict[str, Any] = {
            "stage": output.get("stage_id"), "status": output.get("status"),
            "summary": summary, "metrics": metrics, "artifacts": {},
        }
        artifacts = normalized.get("artifacts")
        artifact_reasons: list[str] = []
        for relative in artifacts if isinstance(artifacts, list) else []:
            if not isinstance(relative, str):
                continue
            artifact_path = (root / relative).resolve()
            try:
                artifact_path.relative_to(root)
            except ValueError:
                continue
            artifact = _load(artifact_path)
            if isinstance(artifact, dict):
                tool_map = artifact.get("tools", {})
                if isinstance(tool_map, dict):
                    artifact_reasons.extend(
                        str(row["reason"]) for row in tool_map.values()
                        if isinstance(row, dict) and row.get("reason")
                    )
            quality = artifact.get("quality", {}) if isinstance(artifact, dict) else {}
            quality = quality if isinstance(quality, dict) else {}
            findings = (artifact.get("findings") or artifact.get("canonical_findings") or []) if isinstance(artifact, dict) else []
            finding_count = len(findings) if isinstance(findings, (list, dict)) else 0
            notes = (artifact.get("notes") or artifact.get("info_notes") or []) if isinstance(artifact, dict) else []
            notes = notes if isinstance(notes, list) else []
            lines.append(f"- `{relative}` | grade {quality.get('grade')} ({quality.get('score')}) | findings {finding_count}")
            for note in notes[:10]:
                lines.append(f"  - note: {note}")
            digest["artifacts"][relative] = {
                "grade": quality.get("grade"), "score": quality.get("score"),
                "findings": finding_count, "notes": notes[:10],
            }
        tool_rows = output.get("tools", {})
        tool_rows = tool_rows if isinstance(tool_rows, dict) else {}
        reasons = [str(row["reason"]) for row in tool_rows.values()
                   if isinstance(row, dict) and row.get("reason")]
        reasons.extend(artifact_reasons)
        if output.get("status") in {"PARTIAL", "FAILED", "SKIPPED"} or reasons or error != "none":
            why = [summary] if summary else []
            if error != "none":
                why.append(error)
            why.extend(reasons)
            lines.extend(["", "## Why not fully successful", *(f"- {reason}" for reason in why)])
            digest["why_not_success"] = why
        summary_md = stage_dir / "summary.md"
        summary_json = stage_dir / "summary.json"
        if summary_md.is_symlink() or summary_json.is_symlink():
            continue
        summary_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
        summary_json.write_text(json.dumps(digest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written.append(str(stage_dir))
    return written

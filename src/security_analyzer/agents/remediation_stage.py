"""Safe, evidence-gated remediation preparation and explicitly approved application.

Agent-proposed replacements are untrusted input. This module only stages exact,
anchored replacements in per-finding copies. It never executes the patched app;
without a configured isolated verification runner, status remains fix_unverified.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from security_analyzer.core.stage_registry import StageResult, StageStatus

MAX_FINDINGS = 100
MAX_FILES_PER_FINDING = 5
MAX_PATCH_BYTES = 256 * 1024
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
_BLOCKED_PARTS = {
    ".git", ".github", ".circleci", ".buildkite", ".secrets",
    "secrets", "node_modules", ".venv", "venv", "__pycache__",
}
_BLOCKED_NAMES = {
    ".env", ".env.local", ".env.production", ".npmrc", ".pypirc",
    "id_rsa", "id_ed25519", "credentials", "secrets.json",
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock",
    "pipfile.lock", "uv.lock", "cargo.lock", "gemfile.lock",
    ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "jenkinsfile",
}
_BLOCKED_SUFFIXES = {".lock", ".pem", ".key", ".p12", ".pfx"}
_SECRET_RE = re.compile(
    r"(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bBearer\s+[A-Za-z0-9._~+/-]{16,})"
)


class RemediationError(ValueError):
    """A proposed patch failed a safety or applicability gate."""


def classify_fix_replay(replay_outcome: Any) -> str:
    """Classify only a completed deterministic replay of the patched sandbox target."""
    if (not isinstance(replay_outcome, dict)
            or replay_outcome.get("replayed") is not True
            or replay_outcome.get("reproducible") is not True
            or replay_outcome.get("evidence_integrity") is not True):
        return "fix_unverified"
    verdict = str(replay_outcome.get("verdict") or "").upper()
    if verdict == "FALSE_POSITIVE":
        return "fix_verified"
    if verdict == "CONFIRMED":
        return "fix_failed"
    return "fix_unverified"


def _safe_relative_path(raw: Any) -> PurePosixPath:
    if not isinstance(raw, str) or not raw or len(raw) > 512:
        raise RemediationError("invalid source path")
    normalized = raw.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or not path.parts or any(p in {"", ".", ".."} for p in path.parts):
        raise RemediationError("absolute or traversing source path refused")
    if any(part.lower() in _BLOCKED_PARTS for part in path.parts):
        raise RemediationError("protected directory path refused")
    name = path.name.lower()
    if name in _BLOCKED_NAMES or path.suffix.lower() in _BLOCKED_SUFFIXES:
        raise RemediationError("secret, credential, key or lock file refused")
    if name.startswith(".env"):
        raise RemediationError("environment files are protected")
    return path


def _resolve_source_root(source_path: str | Path) -> Path:
    source = Path(source_path).expanduser()
    probe = source.absolute()
    while probe != probe.parent:
        if probe.is_symlink():
            raise RemediationError("--source path cannot contain symlinks")
        probe = probe.parent
    root = source.resolve(strict=True)
    if not root.is_dir():
        raise RemediationError("--source must be a directory")
    return root


def _read_source_file(root: Path, relative: PurePosixPath) -> tuple[Path, str]:
    candidate = root.joinpath(*relative.parts)
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise RemediationError("symlink source path refused")
    resolved = candidate.resolve(strict=True)
    if root not in resolved.parents or not resolved.is_file():
        raise RemediationError("source path escapes the source root or is not a file")
    if resolved.stat().st_size > MAX_SOURCE_FILE_BYTES:
        raise RemediationError("source file exceeds remediation size limit")
    try:
        text = resolved.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        raise RemediationError("source file is not readable UTF-8 text") from exc
    if _SECRET_RE.search(text):
        raise RemediationError("source file appears to contain secret material")
    return resolved, text


def _validate_location(location: Any) -> tuple[PurePosixPath, str, str]:
    if not isinstance(location, dict):
        raise RemediationError("code location must be an object")
    relative = _safe_relative_path(location.get("file_path") or location.get("path") or "")
    before = location.get("fix_before")
    after = location.get("fix_after")
    if not isinstance(before, str) or not before or not isinstance(after, str):
        raise RemediationError("fix_before and fix_after are required")
    if len(before.encode("utf-8")) > MAX_PATCH_BYTES or len(after.encode("utf-8")) > MAX_PATCH_BYTES:
        raise RemediationError("replacement exceeds patch size limit")
    if _SECRET_RE.search(before) or _SECRET_RE.search(after):
        raise RemediationError("patch contains secret-like material")
    if before == after:
        raise RemediationError("replacement makes no change")
    return relative, before, after


def _prepare_one(root: Path, scratch_root: Path, finding: dict[str, Any]) -> dict[str, Any]:
    fid = str(finding.get("finding_id") or "")
    locations = finding.get("metadata", {}).get("code_locations", [])
    if not isinstance(locations, list) or not locations:
        return {"finding_id": fid, "fix_status": "fix_unverified",
                "reason": "no actionable code_locations with anchored fix_before/fix_after",
                "patch_path": None, "fix_explanation": "No applicable patch was supplied."}
    if len(locations) > MAX_FILES_PER_FINDING:
        raise RemediationError("too many code locations for one finding")

    finding_dir = scratch_root / re.sub(r"[^A-Za-z0-9_.-]", "_", fid)[:80]
    finding_dir.mkdir(parents=True, exist_ok=False)
    diffs: list[str] = []
    changed: list[str] = []
    replacements: list[dict[str, str]] = []
    total_bytes = 0

    for location in locations:
        relative, before, after = _validate_location(location)
        original_path, original = _read_source_file(root, relative)
        occurrences = original.count(before)
        if occurrences != 1:
            raise RemediationError(
                f"{relative.as_posix()}: fix_before must match exactly once (found {occurrences})"
            )
        start_line = location.get("start_line")
        if start_line is not None:
            if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
                raise RemediationError("invalid start_line")
            actual_line = original[:original.index(before)].count("\n") + 1
            if actual_line != start_line:
                raise RemediationError(
                    f"{relative.as_posix()}: start_line mismatch (expected {start_line}, found {actual_line})"
                )
        updated = original.replace(before, after, 1)
        if _SECRET_RE.search(updated):
            raise RemediationError("patched file contains secret-like material")
        target_copy = finding_dir.joinpath(*relative.parts)
        target_copy.parent.mkdir(parents=True, exist_ok=True)
        target_copy.write_text(updated, encoding="utf-8")
        os.chmod(target_copy, 0o600)
        diff = "".join(difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{relative.as_posix()}",
            tofile=f"b/{relative.as_posix()}",
        ))
        diffs.append(diff)
        total_bytes += len(diff.encode("utf-8"))
        changed.append(relative.as_posix())
        replacements.append({"path": relative.as_posix(), "before": before, "after": after})
    if total_bytes > MAX_PATCH_BYTES:
        raise RemediationError("combined patch exceeds size limit")

    patch_dir = scratch_root.parent / "patches"
    patch_dir.mkdir(parents=True, exist_ok=True)
    patch_path = patch_dir / f"{finding_dir.name}.patch"
    patch_path.write_text("".join(diffs), encoding="utf-8")
    os.chmod(patch_path, 0o600)
    explanation = str(finding.get("remediation") or finding.get("description") or
                      "Agent-proposed code replacement; runtime verification has not been performed.")[:4000]
    return {
        "finding_id": fid,
        "fix_status": "fix_unverified",
        "patch_path": f"remediation/patches/{patch_path.name}",
        "fix_explanation": explanation,
        "changed_files": changed,
        "replacements": replacements,
        "reason": "patch staged in isolated copy; patched application replay is not configured",
    }


def _advisory_remediation(workspace, artifact: dict[str, Any], progress=None) -> dict[str, Any]:
    """Provide per-finding remediation guidance when no source tree is supplied."""
    try:
        verified = workspace.read_json("verification/verified_findings.json")
    except (OSError, ValueError):
        verified = {}
    findings = verified.get("findings", []) if isinstance(verified, dict) else []
    confirmed = [finding for finding in findings if isinstance(finding, dict)
                 and str(finding.get("verdict", "")).upper() == "CONFIRMED"]
    picked = confirmed[:MAX_FINDINGS]
    entries = []
    for index, finding in enumerate(picked):
        finding_id = str(finding.get("finding_id") or "")[:128]
        if callable(progress):
            progress(index, len(picked), finding_id)
        title = str(finding.get("title") or finding.get("type") or finding.get("category") or "finding")[:200]
        where = str(finding.get("endpoint") or finding.get("url") or finding.get("path") or "")[:300]
        advice = str(finding.get("remediation") or finding.get("recommendation") or "").strip()[:2000]
        if not advice:
            cwe = str(finding.get("cwe") or "")
            advice = (f"Fix {title}" + (f" at {where}" if where else "")
                      + (f" ({cwe})" if cwe else "")
                      + ": validate and encode input, enforce server-side authorization, "
                        "and retest after the change.")
        entries.append({
            "finding_id": finding_id, "fix_status": "advisory", "patch_path": None,
            "title": title, "severity": str(finding.get("severity") or ""), "endpoint": where,
            "recommendation": advice,
            "fix_explanation": "No --source tree supplied; guidance only, no patch generated.",
        })
    artifact["findings"] = entries
    artifact["summary"].update({"eligible": len(confirmed), "advisory": len(entries),
                                "truncated": max(0, len(confirmed) - len(picked))})
    artifact["status"] = "SUCCESS"
    artifact["reason"] = "Advisory mode: no source tree supplied, so fixes are guidance only."
    from security_analyzer.core.stage_quality import attach_quality, build_remediation_quality
    attach_quality(artifact, build_remediation_quality)
    workspace.write_json_atomic("remediation/remediation.json", artifact)
    return artifact


def prepare_remediation(workspace, source_path: str | Path | None, progress=None) -> dict[str, Any]:
    """Create per-finding scratch copies and unified patches for confirmed findings only."""
    artifact = {
        "schema_version": "1.0", "scan_id": workspace.scan_id,
        "stage_id": "remediation", "source_available": False,
        "summary": {"eligible": 0, "staged": 0, "rejected": 0, "fix_verified": 0},
        "findings": [],
    }
    if source_path is None:
        return _advisory_remediation(workspace, artifact, progress)

    root = _resolve_source_root(source_path)
    verified = workspace.read_json("verification/verified_findings.json")
    findings = verified.get("findings", []) if isinstance(verified, dict) else []
    if not isinstance(findings, list):
        raise RemediationError("verified findings artifact is malformed")
    all_confirmed = [f for f in findings if isinstance(f, dict)
                     and str(f.get("verdict", "")).upper() == "CONFIRMED"]
    confirmed = all_confirmed[:MAX_FINDINGS]
    artifact["source_available"] = True
    artifact["summary"]["eligible"] = len(all_confirmed)
    artifact["summary"]["truncated"] = max(0, len(all_confirmed) - len(confirmed))
    scratch_root = workspace.resolve_path("remediation/work")
    if scratch_root.exists():
        shutil.rmtree(scratch_root)
    scratch_root.mkdir(parents=True, mode=0o700)
    from security_analyzer.governance.audit_logger import GovernanceAuditLogger
    audit = GovernanceAuditLogger(workspace)
    outcomes = []
    for index, finding in enumerate(confirmed):
        finding_id = str(finding.get("finding_id") or "")[:128]
        if callable(progress):
            progress(index, len(confirmed), finding_id)
        # Audit first; if the append-only record cannot be written, do not stage.
        audit.record(
            event="remediation_patch_attempt", actor_id="riftavyr-remediation",
            actor_type="system", scan_id=workspace.scan_id,
            tool_name="remediation_stage", status="started",
            reason=f"Patch preparation started for {finding_id}",
        )
        try:
            result = _prepare_one(root, scratch_root, finding)
            audit.record(
                event="remediation_patch_result", actor_id="riftavyr-remediation",
                actor_type="system", scan_id=workspace.scan_id,
                tool_name="remediation_stage",
                status="staged" if result.get("patch_path") else "withheld",
                reason=f"Patch preparation completed for {finding_id}",
            )
            artifact["summary"]["staged"] += int(bool(result.get("patch_path")))
            outcomes.append(result)
        except (RemediationError, OSError, ValueError) as exc:
            audit.record(
                event="remediation_patch_result", actor_id="riftavyr-remediation",
                actor_type="system", scan_id=workspace.scan_id,
                tool_name="remediation_stage", status="rejected",
                reason=f"Patch preparation rejected for {finding_id}: {type(exc).__name__}",
            )
            artifact["summary"]["rejected"] += 1
            outcomes.append({
                "finding_id": finding_id,
                "fix_status": "fix_unverified", "patch_path": None,
                "fix_explanation": "Patch withheld by a remediation safety gate.",
                "reason": f"{type(exc).__name__}: {str(exc)[:500]}",
            })
    artifact["findings"] = outcomes
    artifact["status"] = (
        "PARTIAL" if artifact["summary"]["rejected"] or artifact["summary"]["truncated"]
        else "SUCCESS"
    )
    artifact["reason"] = (
        "No runtime verifier was configured; staged patches are fix_unverified, never fix_verified."
    )
    from security_analyzer.core.stage_quality import attach_quality, build_remediation_quality  # stage-quality hook
    attach_quality(artifact, build_remediation_quality)  # stage-quality hook
    workspace.write_json_atomic("remediation/remediation.json", artifact)
    return artifact


def run_remediation_stage(ctx, stage_def) -> StageResult:
    """Pipeline stage after evidence verification."""
    source_cfg = ctx.config.get("source") if isinstance(ctx.config, dict) else None
    source_path = source_cfg.get("path") if isinstance(source_cfg, dict) else None
    remediation_cfg = ctx.config.get("remediation") if isinstance(ctx.config, dict) else None
    if not (remediation_cfg or {}).get("enabled", True):
        ctx.workspace.write_json_atomic("remediation/remediation.json", {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "status": "SKIPPED",
            "reason": "--no-fix was requested or remediation is disabled in settings", "findings": [],
            "summary": {"eligible": 0, "staged": 0, "rejected": 0, "fix_verified": 0},
        })
        return StageResult(stage_id=stage_def.stage_id, status=StageStatus.SKIPPED,
                           summary="Remediation disabled by --no-fix or settings; use --fix to enable safe staging.",
                           artifacts=["remediation/remediation.json"])
    from security_analyzer.ui.ai_live import report_progress as _rp
    _rp(ctx, 5, "preparing safe patch staging")
    artifact = prepare_remediation(
        ctx.workspace, source_path,
        progress=lambda i, n, fid: _rp(
            ctx, 10 + 85 * i / max(1, n), f"finding {i + 1}/{n} · {fid[:40]}"),
    )
    status = StageStatus.SKIPPED if artifact["status"] == "SKIPPED" else (
        StageStatus.PARTIAL if artifact["status"] == "PARTIAL" else StageStatus.SUCCESS
    )
    return StageResult(
        stage_id=stage_def.stage_id, status=status,
        summary=(f"Staged {artifact['summary']['staged']} patch(es); "
                 f"{artifact['summary'].get('advisory', 0)} advisory; "
                 f"{artifact['summary']['rejected']} rejected; none marked verified."),
        artifacts=["remediation/remediation.json"],
        metrics={"eligible": artifact["summary"]["eligible"],
                 "staged": artifact["summary"]["staged"],
                 "rejected": artifact["summary"]["rejected"],
                 "fix_verified": 0},
    )


def apply_approved_replacement(workspace, source_path: str | Path, finding_id: str,
                               *, approval_actor: str, approval_reason: str) -> dict[str, Any]:
    """Apply one previously staged replacement only after explicit human approval.

    This command-level approval is audited and one-shot. The original tree is changed
    atomically per file, with a protected backup. It is not a substitute for replay.
    """
    if not approval_actor.strip() or not approval_reason.strip():
        raise RemediationError("a human approval actor and reason are required")
    artifact = workspace.read_json("remediation/remediation.json")
    row = next((x for x in artifact.get("findings", [])
                if isinstance(x, dict) and x.get("finding_id") == finding_id), None)
    if row is None or row.get("fix_status") not in {"fix_unverified", "fix_verified"}:
        raise RemediationError("finding has no staged patch")
    if row.get("applied_at"):
        raise RemediationError("patch has already been applied")
    root = _resolve_source_root(source_path)
    replacements = row.get("replacements")
    if not isinstance(replacements, list) or not replacements:
        raise RemediationError("staged patch has no applicable replacements")
    backup_root = workspace.resolve_path(f"remediation/backups/{finding_id}")
    backup_root.mkdir(parents=True, exist_ok=True)
    # Validate every replacement before touching any original file.
    prepared: list[tuple[Path, str, str, PurePosixPath]] = []
    for item in replacements:
        relative = _safe_relative_path(item.get("path"))
        target, current = _read_source_file(root, relative)
        before, after = item.get("before"), item.get("after")
        if not isinstance(before, str) or not isinstance(after, str) or current.count(before) != 1:
            raise RemediationError(f"{relative.as_posix()}: source changed since patch preparation")
        updated = current.replace(before, after, 1)
        if _SECRET_RE.search(updated):
            raise RemediationError("patched source contains secret-like material")
        prepared.append((target, current, updated, relative))

    from security_analyzer.governance.audit_logger import GovernanceAuditLogger
    audit = GovernanceAuditLogger(workspace)
    # Fail closed if the audit trail cannot record the operator's approval.
    audit.record(
        event="remediation_patch_apply_requested", actor_id=approval_actor[:128],
        actor_type="human", scan_id=workspace.scan_id,
        tool_name="riftavyr_apply", status="approved",
        reason=approval_reason[:500],
    )

    temp_files: list[tuple[Path, Path]] = []
    backups: list[tuple[Path, Path]] = []
    applied: list[str] = []
    try:
        for target, current, updated, relative in prepared:
            backup = backup_root.joinpath(*relative.parts)
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, backup)
            backups.append((target, backup))
            fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.riftavyr-", dir=target.parent)
            temp_path = Path(temp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(updated)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, stat.S_IMODE(target.stat().st_mode))
            temp_files.append((temp_path, target))
        for temp_path, target in temp_files:
            os.replace(temp_path, target)
            applied.append(target.relative_to(root).as_posix())
    except OSError:
        # Best-effort rollback from the protected backups if a multi-file replace fails.
        for target, backup in reversed(backups):
            if backup.is_file():
                fd, rollback_name = tempfile.mkstemp(prefix=f".{target.name}.rollback-", dir=target.parent)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(backup.read_bytes())
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(rollback_name, target)
        audit.record(
            event="remediation_patch_apply_failed", actor_id=approval_actor[:128],
            actor_type="human", scan_id=workspace.scan_id,
            tool_name="riftavyr_apply", status="rolled_back",
            reason="filesystem error while applying patch",
        )
        raise
    finally:
        for temp_path, _target in temp_files:
            temp_path.unlink(missing_ok=True)
    audit.record(
        event="remediation_patch_applied", actor_id=approval_actor[:128],
        actor_type="human", scan_id=workspace.scan_id,
        tool_name="riftavyr_apply", status="applied",
        reason=approval_reason[:500],
    )
    row["applied_files"] = applied
    row["applied_at"] = datetime.now(UTC).isoformat()
    row["applied_by"] = approval_actor[:128]
    row["fix_status"] = "fix_unverified"
    row["reason"] = "Applied after explicit human approval; patched runtime has not been replay-verified."
    artifact["findings"] = [
        row if isinstance(x, dict) and x.get("finding_id") == finding_id else x
        for x in artifact.get("findings", [])
    ]
    from security_analyzer.core.stage_quality import attach_quality, build_remediation_quality  # stage-quality hook
    attach_quality(artifact, build_remediation_quality)  # stage-quality hook
    workspace.write_json_atomic("remediation/remediation.json", artifact)
    return {"finding_id": finding_id, "applied_files": applied,
            "fix_status": "fix_unverified", "backup_dir": str(backup_root)}

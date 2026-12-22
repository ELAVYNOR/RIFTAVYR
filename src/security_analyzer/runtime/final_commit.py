"""Canonical stage artifact commit, digest verification, and post-commit cleanup."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Sequence

DISPOSABLE_PREFIXES = (("tmp",), ("agent_runtime", "tmp"))


class FinalCommitError(RuntimeError):
    """Raised when a stage artifact cannot be safely committed."""


def _canonical_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _digest(payload: Any) -> str:
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def _validate_stage_id(stage_id: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", str(stage_id or "")):
        raise FinalCommitError(f"invalid stage_id for commit receipt: {stage_id!r}")
    return str(stage_id)


def _safe_artifact_path(workspace: Any, relative: str) -> Path:
    parts = _relative_parts(relative)
    scan_dir = Path(workspace.scan_dir)
    candidate = scan_dir.joinpath(*parts)
    current = scan_dir
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise FinalCommitError(f"refusing to commit symlinked artifact path: {relative}")
    try:
        candidate.parent.resolve(strict=False).relative_to(scan_dir.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise FinalCommitError(f"artifact path escapes scan workspace: {relative}") from exc
    return candidate


def _relative_parts(relative: str) -> tuple[str, ...]:
    path = PurePosixPath(str(relative).replace("\\", "/"))
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise FinalCommitError(f"invalid workspace-relative path: {relative!r}")
    return tuple(path.parts)


def _safe_disposable_path(workspace: Any, relative: str) -> Path:
    parts = _relative_parts(relative)
    if not any(len(parts) > len(prefix) and parts[:len(prefix)] == prefix
               for prefix in DISPOSABLE_PREFIXES):
        raise FinalCommitError(f"refusing to delete non-disposable path: {relative}")
    scan_dir = Path(workspace.scan_dir)
    candidate = scan_dir.joinpath(*parts)

    # Reject symlinks in every component. Do not resolve the final path before unlinking.
    current = scan_dir
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise FinalCommitError(f"refusing to clean symlinked disposable path: {relative}")
    try:
        candidate.parent.resolve(strict=False).relative_to(scan_dir.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise FinalCommitError(f"disposable path escapes the scan workspace: {relative}") from exc
    return candidate


def _cleanup_disposable(workspace: Any, relative: str) -> None:
    candidate = _safe_disposable_path(workspace, relative)
    if not candidate.exists():
        return
    if candidate.is_file():
        candidate.unlink()
        return
    if not candidate.is_dir():
        raise FinalCommitError(f"unsupported disposable filesystem object: {relative}")

    # Refuse a tree containing symlinks instead of following or silently deleting them.
    for base, dirs, files in os.walk(candidate, topdown=True, followlinks=False):
        base_path = Path(base)
        for name in [*dirs, *files]:
            item = base_path / name
            if item.is_symlink():
                raise FinalCommitError(f"refusing to clean tree containing symlink: {relative}")
    shutil.rmtree(candidate)


def _stamp_payload(
    payload: dict[str, Any],
    *,
    stage_id: str,
    scan_id: str,
    target_fingerprint: str,
    execution_status: str,
    input_fingerprint: str,
) -> dict[str, Any]:
    stamped = json.loads(json.dumps(payload, allow_nan=False))
    existing = stamped.get("provenance")
    if existing is not None and not isinstance(existing, dict):
        raise FinalCommitError("artifact provenance must be a JSON object")
    provenance = dict(existing) if isinstance(existing, dict) else {}
    # Preserve the producer provenance contract consumed by downstream artifact validation.
    if str(stamped.get("stage_id") or stage_id) == stage_id:
        provenance.update({
            "scan_id": scan_id,
            "stage_id": stage_id,
            "producer_status": execution_status,
            "input_fingerprint": input_fingerprint,
        })
    provenance["riftavyr_commit"] = {
        "stage_id": stage_id,
        "scan_id": scan_id,
        "execution_status": execution_status,
        "target_fingerprint": target_fingerprint,
        "input_fingerprint": input_fingerprint,
        "committed_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    stamped["provenance"] = provenance
    return stamped


def _file_sha256(workspace: Any, relative_path: str) -> str:
    if hasattr(workspace, "file_sha256"):
        return workspace.file_sha256(relative_path)
    digest = hashlib.sha256()
    with Path(workspace.resolve_path(relative_path)).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_verified_json(workspace: Any, relative_path: str, payload: dict[str, Any]) -> tuple[str, str]:
    expected_payload_digest = _digest(payload)
    workspace.write_json_atomic(relative_path, payload)
    read_back = workspace.read_json(relative_path)
    if _digest(read_back) != expected_payload_digest:
        raise FinalCommitError(f"read-back payload digest mismatch: {relative_path}")
    file_digest = _file_sha256(workspace, relative_path)
    return expected_payload_digest, file_digest


def _receipt_path(stage_id: str, relative_path: str) -> str:
    artifact_key = hashlib.sha256(relative_path.encode("utf-8")).hexdigest()[:20]
    return f"meta/commits/{stage_id}/{artifact_key}.json"


def _write_receipt(workspace: Any, relative_path: str, receipt: dict[str, Any]) -> dict[str, Any]:
    _safe_artifact_path(workspace, relative_path)
    body = dict(receipt)
    body["receipt_sha256"] = _digest(body)
    workspace.write_json_atomic(relative_path, body)
    persisted = workspace.read_json(relative_path)
    supplied = persisted.pop("receipt_sha256", None)
    if supplied != _digest(persisted):
        raise FinalCommitError(f"commit receipt verification failed: {relative_path}")
    persisted["receipt_sha256"] = supplied
    return persisted


def commit_stage_artifacts(
    workspace: Any,
    artifacts: Sequence[Any],
    *,
    stage_id: str,
    execution_status: str,
    target_fingerprint: str = "",
    scope_fingerprint: str = "",
    input_fingerprint: str = "",
    attempt_id: str = "",
    temp_paths: Iterable[str] = (),
) -> dict[str, Any]:
    if not target_fingerprint:
        target_fingerprint = scope_fingerprint
    """Commit all declared stage artifacts, verify each, write a stage receipt, then clean.

    `artifacts` contains the existing StageDefinition ArtifactSpec objects. Schema
    requirements are taken directly from those specs; no parallel schema registry is used.
    """
    stage_id = _validate_stage_id(stage_id)
    scan_id = str(workspace.scan_id or "")
    if not scan_id or not stage_id:
        raise FinalCommitError("stage_id and active scan_id are required")
    if execution_status not in {"SUCCESS", "PARTIAL"}:
        raise FinalCommitError("only SUCCESS or PARTIAL stages may commit canonical artifacts")
    if not artifacts:
        raise FinalCommitError("refusing to commit a stage with no declared artifacts")

    explicit_cleanup_paths = list(dict.fromkeys(str(item) for item in temp_paths))
    if hasattr(workspace, "disposable_paths"):
        try:
            registered_cleanup_paths = list(workspace.disposable_paths(stage_id))
        except Exception as exc:
            raise FinalCommitError(f"could not read registered disposable paths: {type(exc).__name__}") from exc
        unowned = sorted(set(explicit_cleanup_paths) - set(registered_cleanup_paths))
        if unowned:
            raise FinalCommitError(
                f"stage {stage_id!r} does not own disposable paths: {unowned}"
            )
        cleanup_paths = list(dict.fromkeys([*registered_cleanup_paths, *explicit_cleanup_paths]))
    else:
        # Compatibility for older workspace adapters without a disposable-path manifest.
        cleanup_paths = explicit_cleanup_paths
    # Validate every cleanup target before writing anything.
    for item in cleanup_paths:
        _safe_disposable_path(workspace, item)

    artifact_receipts: list[dict[str, Any]] = []
    artifact_hashes: dict[str, str] = {}
    for spec in artifacts:
        relative_path = str(spec.relative_path)
        _safe_artifact_path(workspace, relative_path)
        payload = workspace.read_json(relative_path)
        required = tuple(getattr(spec, "required_keys", ()) or ())
        missing = [key for key in required if key not in payload]
        if missing:
            raise FinalCommitError(f"{relative_path} is missing required keys: {', '.join(missing)}")
        if not payload.get("schema_version"):
            raise FinalCommitError(f"{relative_path} has no schema_version")
        if payload.get("scan_id") != scan_id:
            raise FinalCommitError(f"{relative_path} belongs to another scan")
        allowed_stage_ids = set(getattr(spec, "allowed_stage_ids", ()) or ())
        payload_stage_id = payload.get("stage_id")
        if "stage_id" in required and payload_stage_id != stage_id and payload_stage_id not in allowed_stage_ids:
            raise FinalCommitError(f"{relative_path} has an unexpected stage_id")
        if payload_stage_id is not None and payload_stage_id != stage_id and payload_stage_id not in allowed_stage_ids:
            raise FinalCommitError(f"{relative_path} producer stage is not allowed")

        stamped = _stamp_payload(
            payload, stage_id=stage_id, scan_id=scan_id,
            target_fingerprint=target_fingerprint,
            execution_status=execution_status,
            input_fingerprint=input_fingerprint,
        )
        payload_digest, file_digest = _write_verified_json(workspace, relative_path, stamped)
        artifact_receipt = {
            "artifact": relative_path,
            "payload_sha256": payload_digest,
            "file_sha256": file_digest,
            "producer_stage_id": payload_stage_id or stage_id,
            "execution_status": execution_status,
        }
        artifact_receipt_path = _receipt_path(stage_id, relative_path)
        verified_artifact_receipt = _write_receipt(
            workspace, artifact_receipt_path,
            {"schema_version": 1, "scan_id": scan_id, "stage_id": stage_id, **artifact_receipt},
        )
        artifact_receipt["receipt"] = artifact_receipt_path
        artifact_receipt["receipt_sha256"] = verified_artifact_receipt["receipt_sha256"]
        artifact_receipts.append(artifact_receipt)
        artifact_hashes[relative_path] = file_digest

    stage_receipt_path = f"meta/commits/{stage_id}.json"
    stage_receipt = _write_receipt(
        workspace, stage_receipt_path,
        {
            "schema_version": 2,
            "status": "COMMITTED",
            "scan_id": scan_id,
            "stage_id": stage_id,
            "execution_status": execution_status,
            "input_fingerprint": input_fingerprint,
            "attempt_id": attempt_id,
            "target_fingerprint": target_fingerprint,
            "artifacts": artifact_receipts,
            "artifact_hashes": artifact_hashes,
            "cleanup_status": "pending" if cleanup_paths else "not_required",
            "committed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        },
    )

    cleanup_errors: list[dict[str, str]] = []
    for item in cleanup_paths:
        try:
            _cleanup_disposable(workspace, item)
        except Exception as exc:  # canonical artifact is already committed and verified  # noqa: BLE001
            cleanup_errors.append({"path": item, "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
    cleanup_status = "failed" if cleanup_errors else ("cleaned" if cleanup_paths else "not_required")
    stage_receipt = _write_receipt(
        workspace, stage_receipt_path,
        {
            **{key: value for key, value in stage_receipt.items() if key != "receipt_sha256"},
            "cleanup_status": cleanup_status,
            "cleanup_errors": cleanup_errors,
        },
    )
    if hasattr(workspace, "clear_disposable_paths") and not cleanup_errors:
        try:
            workspace.clear_disposable_paths(stage_id)
        except Exception as exc:  # noqa: BLE001
            cleanup_errors.append({
                "path": "meta/disposable_paths.json",
                "error": f"manifest_clear_failed: {type(exc).__name__}: {str(exc)[:160]}",
            })
            cleanup_status = "failed"
            stage_receipt = _write_receipt(
                workspace, stage_receipt_path,
                {
                    **{key: value for key, value in stage_receipt.items() if key != "receipt_sha256"},
                    "cleanup_status": cleanup_status,
                    "cleanup_errors": cleanup_errors,
                },
            )

    return {
        **stage_receipt,
        "receipt_path": stage_receipt_path,
        "artifact_hashes": artifact_hashes,
        "cleanup_errors": cleanup_errors,
    }



def verify_stage_commit(
    workspace: Any,
    stage_id: str,
    *,
    expected_input_fingerprint: str | None = None,
    expected_attempt_id: str | None = None,
) -> dict[str, Any] | None:
    """Return a verified stage receipt, or None when the commit is absent/incomplete."""
    try:
        stage_id = _validate_stage_id(stage_id)
        receipt_path = f"meta/commits/{stage_id}.json"
        _safe_artifact_path(workspace, receipt_path)
        receipt = workspace.read_json(receipt_path)
    except (OSError, ValueError, KeyError):
        return None
    if (
        receipt.get("status") != "COMMITTED"
        or receipt.get("stage_id") != stage_id
        or receipt.get("scan_id") != str(workspace.scan_id)
        or not isinstance(receipt.get("artifacts"), list)
    ):
        return None
    if expected_input_fingerprint is not None and receipt.get("input_fingerprint") != expected_input_fingerprint:
        return None
    if expected_attempt_id is not None and receipt.get("attempt_id") != expected_attempt_id:
        return None
    supplied_receipt_digest = receipt.get("receipt_sha256")
    unsigned_receipt = dict(receipt)
    unsigned_receipt.pop("receipt_sha256", None)
    if supplied_receipt_digest != _digest(unsigned_receipt):
        return None
    if not receipt["artifacts"]:
        return None
    artifact_paths = [
        item.get("artifact") for item in receipt["artifacts"] if isinstance(item, dict)
    ]
    if len(artifact_paths) != len(receipt["artifacts"]) or len(set(artifact_paths)) != len(artifact_paths):
        return None
    recorded_hashes = receipt.get("artifact_hashes")
    if not isinstance(recorded_hashes, dict) or set(recorded_hashes) != set(artifact_paths):
        return None
    for item in receipt["artifacts"]:
        if not isinstance(item, dict):
            return None
        relative_path = item.get("artifact")
        if not isinstance(relative_path, str):
            return None
        try:
            _safe_artifact_path(workspace, relative_path)
            if item.get("receipt") != _receipt_path(stage_id, relative_path):
                return None
            payload = workspace.read_json(relative_path)
            if payload.get("scan_id") != str(workspace.scan_id):
                return None
            if str(payload.get("stage_id") or "") != str(item.get("producer_stage_id") or ""):
                return None
            if _file_sha256(workspace, relative_path) != item.get("file_sha256"):
                return None
            if recorded_hashes.get(relative_path) != item.get("file_sha256"):
                return None
            if _digest(payload) != item.get("payload_sha256"):
                return None
            artifact_receipt_path = str(item.get("receipt") or "")
            _safe_artifact_path(workspace, artifact_receipt_path)
            artifact_receipt = workspace.read_json(artifact_receipt_path)
            artifact_digest = artifact_receipt.get("receipt_sha256")
            unsigned = dict(artifact_receipt)
            unsigned.pop("receipt_sha256", None)
            if artifact_digest != _digest(unsigned):
                return None
            if artifact_digest != item.get("receipt_sha256"):
                return None
            if (
                artifact_receipt.get("artifact") != relative_path
                or artifact_receipt.get("stage_id") != stage_id
                or artifact_receipt.get("scan_id") != str(workspace.scan_id)
            ):
                return None
        except (OSError, ValueError, KeyError, FinalCommitError):
            return None
    return receipt


def commit_final(
    workspace: Any,
    relative_path: str,
    payload: dict[str, Any],
    *,
    stage_id: str,
    target_fingerprint: str = "",
    scope_fingerprint: str = "",
    temp_paths: Iterable[str] = (),
) -> dict[str, Any]:
    """Backward-compatible single-artifact wrapper around the stage commit mechanism."""
    if not target_fingerprint:
        target_fingerprint = scope_fingerprint
    stage_id = _validate_stage_id(stage_id)
    if not isinstance(payload, dict) or not payload.get("schema_version"):
        raise FinalCommitError("final result needs a schema_version")
    if payload.get("stage_id") != stage_id or payload.get("scan_id") != str(workspace.scan_id):
        raise FinalCommitError("final result stage_id/scan_id do not match this scan")

    class _Spec:
        required_keys = ("schema_version", "scan_id", "stage_id")
        allowed_stage_ids: tuple[str, ...] = ()

        def __init__(self, path: str) -> None:
            self.relative_path = path

    cleanup_paths = list(temp_paths)
    if hasattr(workspace, "disposable_paths"):
        cleanup_paths = list(dict.fromkeys([*workspace.disposable_paths(stage_id), *cleanup_paths]))
    for item in cleanup_paths:
        _safe_disposable_path(workspace, str(item))
    if hasattr(workspace, "register_disposable_path"):
        for item in temp_paths:
            workspace.register_disposable_path(stage_id, str(item))
    workspace.write_json_atomic(relative_path, payload)
    receipt = commit_stage_artifacts(
        workspace, [_Spec(relative_path)], stage_id=stage_id,
        execution_status="SUCCESS", target_fingerprint=target_fingerprint,
        temp_paths=temp_paths,
    )
    artifact = receipt["artifacts"][0]
    return {
        **receipt,
        "artifact": relative_path,
        "sha256": artifact["payload_sha256"],
    }


def validate_artifacts_before_commit(workspace: Any, expected_hashes: dict[str, str]) -> None:
    """Refuse to commit/report when any recorded artifact is missing or modified."""
    problems = workspace.verify_artifact_hashes(expected_hashes)
    if problems:
        raise FinalCommitError(f"artifact validation failed: {problems[:5]}")


def write_final_commit_manifest(workspace: Any, scan_state: dict[str, Any], *,
                                config_fp: str = "", scope_fp: str = "") -> dict[str, Any]:
    """Digest manifest of the validated artifacts of completed stages."""
    expected: dict[str, str] = {}
    stages: dict[str, str] = {}
    for stage_id, entry in (scan_state.get("stages") or {}).items():
        if isinstance(entry, dict) and entry.get("status") in ("SUCCESS", "PARTIAL"):
            stages[stage_id] = entry["status"]
            expected.update({k: v for k, v in (entry.get("artifact_hashes") or {}).items() if v})
    problems = workspace.verify_artifact_hashes(expected)
    manifest = {
        "schema_version": "1.0", "scan_id": str(workspace.scan_id),
        "valid": not problems, "problems": problems, "stages": stages,
        "artifact_hashes": expected, "config_fingerprint": config_fp,
        "scope_fingerprint": scope_fp, "overall_status": scan_state.get("overall_status", ""),
    }
    manifest["manifest_sha256"] = _digest({k: v for k, v in manifest.items()})
    workspace.write_json_atomic("runtime/final_commit_manifest.json", manifest)
    return manifest


__all__ = ["FinalCommitError", "commit_final", "commit_stage_artifacts", "verify_stage_commit",
           "validate_artifacts_before_commit", "write_final_commit_manifest"]

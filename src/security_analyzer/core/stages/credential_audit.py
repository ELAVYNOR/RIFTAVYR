from __future__ import annotations

from security_analyzer.agent_runtime.contracts import AgentRole  # type: ignore[attr-defined]
from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.runtime.stage_tool_client import StageToolClient


def summarize_credential_run(exit_code: int | None, hashes_submitted: int) -> dict[str, object]:
    """Return counts and status only; recovered credential values are never represented."""
    return {
        "hashes_submitted": max(0, int(hashes_submitted)),
        "tool_exit_code": exit_code,
        "recovered_plaintext": "withheld",
    }


def _tool_status(result) -> str:
    if result.ok:
        return "SUCCESS"
    if "approval_required:" in (result.reason or ""):
        return "WAITING_APPROVAL"
    if result.category == "not_installed":
        return "SKIPPED"
    return "FAILED"


def run_credential_security_audit(ctx, stage_def) -> StageResult:
    """Audit explicitly supplied offline hashes through exact human-approved invocations."""
    hash_file = ctx.config.get("approved_hash_inventory_path") or ctx.config.get("hash_inventory_path")
    if not hash_file:
        # Offline hash auditing is input-dependent. Absence of an operator-approved
        # inventory means this optional capability is not applicable to this scan;
        # it must be disclosed as skipped, never represented as a successful audit.
        payload = {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "status": StageStatus.SKIPPED.value,
            "reason_code": "HASH_INVENTORY_ABSENT",
            "reason": "No approved hash inventory supplied; offline credential audit not applicable to this scan",
            "tools": {},
            "summary": summarize_credential_run(None, 0),
            "credential_material": "withheld",
            "approval_summary": {"pending": 0, "succeeded": 0, "failed": 0, "skipped": 0},
        }
        from security_analyzer.core.stage_quality import attach_quality, build_credential_quality
        attach_quality(payload, build_credential_quality)
        ctx.workspace.write_json_atomic("analysis/credential_security_audit.json", payload)
        return StageResult(
            stage_def.stage_id, StageStatus.SKIPPED,
            "No approved hash inventory supplied; offline credential audit not applicable to this scan",
            artifacts=["analysis/credential_security_audit.json"],
            metrics={"input_state": "hash_inventory_absent", "hashes_submitted": 0},
        )

    try:
        from security_analyzer.runtime.tool_schemas import _approved_input_file

        validated_hash_file = _approved_input_file(
            str(hash_file), "approved hash inventory", max_bytes=None,
        )
        with validated_hash_file.open("r", encoding="utf-8", errors="ignore") as stream:
            hashes_submitted = sum(1 for line in stream if line.strip())
    except (OSError, ValueError) as exc:
        return StageResult(
            stage_def.stage_id, StageStatus.FAILED,
            "Approved hash inventory could not be validated",
            error=f"{type(exc).__name__}: {str(exc)[:200]}",
        )

    client = StageToolClient.from_context(ctx, stage_def.stage_id, role=AgentRole.VERIFICATION)
    tool_rows: dict[str, dict[str, object]] = {}
    exit_codes: list[int] = []

    john_options: dict[str, object] = {"hash_file": str(validated_hash_file)}
    john_format = ctx.config.get("john_hash_format")
    if john_format:
        john_options["format"] = john_format
    john_result = client.run(
        "john", ctx.target, john_options,
        strategy_id="credential_security_audit/john/offline_hash_audit/initial",
        require_human_approval=True,
    )
    john_status = _tool_status(john_result)
    tool_rows["john"] = {
        "status": john_status,
        "exit_code": john_result.exit_code,
        "invocation_id": john_result.invocation_id,
        "reason": john_result.reason[:200] if john_result.reason else "",
    }
    if john_result.exit_code is not None:
        exit_codes.append(john_result.exit_code)

    # Hashcat must never silently assume MD5 (mode 0). A hash mode is format-specific
    # and must be supplied by the operator before the second offline audit is attempted.
    hashcat_mode = ctx.config.get("hashcat_hash_mode")
    if hashcat_mode is None:
        tool_rows["hashcat"] = {
            "status": "SKIPPED",
            "reason_code": "HASH_MODE_NOT_CONFIGURED",
            "reason": "Set hashcat_hash_mode to the verified format number before enabling Hashcat",
        }
    else:
        configured_wordlist = ctx.config.get("credential_audit_wordlist_path")
        if not isinstance(configured_wordlist, str) or not configured_wordlist.strip():
            tool_rows["hashcat"] = {
                "status": "SKIPPED",
                "reason_code": "CREDENTIAL_WORDLIST_NOT_CONFIGURED",
                "reason": "Set credential_audit_wordlist_path; directory-discovery wordlists are not reused",
            }
        else:
            from pathlib import Path
            wordlist_path = Path(configured_wordlist).expanduser()
            if not wordlist_path.is_absolute():
                wordlist_path = Path(ctx.workspace.project_root) / wordlist_path
            hashcat_options: dict[str, object] = {
                "hash_file": str(validated_hash_file),
                "hash_mode": hashcat_mode,
                # Bind the exact credential dictionary into the approval fingerprint.
                "wordlist": str(wordlist_path.resolve(strict=False)),
            }
            hashcat_result = client.run(
                "hashcat", ctx.target, hashcat_options,
                strategy_id="credential_security_audit/hashcat/offline_hash_audit/initial",
                require_human_approval=True,
            )
            hashcat_status = _tool_status(hashcat_result)
            tool_rows["hashcat"] = {
                "status": hashcat_status,
                "exit_code": hashcat_result.exit_code,
                "invocation_id": hashcat_result.invocation_id,
                "reason": hashcat_result.reason[:200] if hashcat_result.reason else "",
            }
            if hashcat_result.exit_code is not None:
                exit_codes.append(hashcat_result.exit_code)

    statuses = [str(row["status"]) for row in tool_rows.values()]
    succeeded = sum(status == "SUCCESS" for status in statuses)
    pending = sum(status == "WAITING_APPROVAL" for status in statuses)
    failed = sum(status == "FAILED" for status in statuses)
    skipped = sum(status == "SKIPPED" for status in statuses)

    if pending or failed or skipped:
        status = StageStatus.PARTIAL if succeeded or pending or skipped else StageStatus.FAILED
    else:
        status = StageStatus.SUCCESS

    payload = {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id, "status": status.value,
        "tools": tool_rows,
        "summary": summarize_credential_run(exit_codes[0] if exit_codes else None, hashes_submitted),
        "credential_material": "withheld",
        "approval_summary": {
            "pending": pending, "succeeded": succeeded, "failed": failed, "skipped": skipped,
        },
    }
    from security_analyzer.core.stage_quality import attach_quality, build_credential_quality
    attach_quality(payload, build_credential_quality)
    ctx.workspace.write_json_atomic("analysis/credential_security_audit.json", payload)
    return StageResult(
        stage_def.stage_id, status,
        f"Offline credential audit: {succeeded} succeeded, {pending} awaiting approval, {failed} failed, {skipped} skipped",
        artifacts=["analysis/credential_security_audit.json"],
        metrics={
            "tool_invocations": sum(1 for row in tool_rows.values() if row.get("invocation_id")),
            "tools_succeeded": succeeded,
            "tools_pending_approval": pending,
            "tools_failed": failed,
            "tools_skipped": skipped,
            "hashes_submitted": hashes_submitted,
        },
    )

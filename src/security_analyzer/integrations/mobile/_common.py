from __future__ import annotations

import asyncio
import os
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from security_analyzer.runtime.binary_resolver import resolve_binary
from security_analyzer.runtime.tool_envelope import build_tool_envelope
from security_analyzer.runtime.tool_executor import ScannerToolExecutor, redact_output
from security_analyzer.runtime.tool_monitor import ScannerToolMonitor


def validate_apk_path(apk_path: str, *, max_bytes: int = 1024 * 1024 * 1024) -> Path:
    path = Path(apk_path).expanduser().absolute()
    probe = path
    while probe != probe.parent:
        if probe.is_symlink():
            raise ValueError("APK path cannot traverse symlinks")
        probe = probe.parent
    resolved = path.resolve(strict=True)
    if not resolved.is_file() or resolved.suffix.lower() != ".apk":
        raise ValueError("APK input must be a regular .apk file")
    if resolved.stat().st_size > max_bytes:
        raise ValueError("APK exceeds the 1 GiB input limit")
    return resolved


def output_stem(apk_path: Path) -> str:
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", apk_path.stem).strip("_")[:64]
    return stem or "supplied_apk"


def run_cli_tool(
    tool: str, argv_prefix: list[str], apk_path: str, *, workspace,
    timeout_sec: int, executor: ScannerToolExecutor | None = None,
) -> dict[str, Any]:
    started = datetime.now(UTC).isoformat()
    try:
        supplied_apk = validate_apk_path(apk_path)
    except (OSError, ValueError) as exc:
        return build_tool_envelope(
            scan_id=str(workspace.scan_id), stage_id="source_intake_analysis", tool=tool,
            status="FAILED", started_at=started, finished_at=datetime.now(UTC).isoformat(),
            result={}, errors=[str(exc)], reason_code="INVALID_APK_INPUT",
        )
    binary, reason = resolve_binary(tool)
    if binary is None:
        return build_tool_envelope(
            scan_id=str(workspace.scan_id), stage_id="source_intake_analysis", tool=tool,
            status="SKIPPED", started_at=started, finished_at=datetime.now(UTC).isoformat(),
            result={}, errors=[reason], reason_code="TOOL_NOT_INSTALLED",
        )
    runner = executor or ScannerToolExecutor(
        monitor=ScannerToolMonitor(max_concurrency=1), max_timeout_sec=86400
    )
    invocation_id = uuid.uuid4().hex
    try:
        result = asyncio.run(runner.run(
            invocation_id=invocation_id,
            tool_name=tool,
            argv=[binary, *argv_prefix, str(supplied_apk)],
            cwd=Path(workspace.scan_dir),
            timeout_sec=max(1, min(int(timeout_sec), runner.max_timeout_sec)),
            concurrency=1,
            proxy_url=None,
        ))
    except (RuntimeError, OSError, TimeoutError, ValueError) as exc:
        return build_tool_envelope(
            scan_id=str(workspace.scan_id), stage_id="source_intake_analysis", tool=tool,
            status="FAILED", started_at=started, finished_at=datetime.now(UTC).isoformat(),
            result={}, errors=[redact_output(f"{type(exc).__name__}: {exc}")[:2000]],
            reason_code="EXECUTION_FAILED", invocation_id=invocation_id,
        )
    status = "SUCCESS" if result.returncode == 0 else "FAILED"
    return build_tool_envelope(
        scan_id=str(workspace.scan_id), stage_id="source_intake_analysis", tool=tool,
        status=status, started_at=started, finished_at=datetime.now(UTC).isoformat(),
        result={"exit_code": result.returncode, "stdout": result.stdout[:8000]},
        errors=[] if result.returncode == 0 else [redact_output(result.stderr or "")[:2000]],
        raw_evidence_refs=[], exit_code=result.returncode, invocation_id=invocation_id,
        metrics={"duration_sec": result.duration_sec,
                 "stdout_truncated": result.stdout_truncated,
                 "stderr_truncated": result.stderr_truncated},
    )


def create_output_dir(workspace, tool: str, apk_path: str) -> tuple[Path, str]:
    apk = validate_apk_path(apk_path)
    safe_stem = output_stem(apk)
    relative = f"stages/source_intake_analysis/{tool}_{safe_stem}"
    output = workspace.resolve_path(relative)
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(output, 0o700)
    return output, relative

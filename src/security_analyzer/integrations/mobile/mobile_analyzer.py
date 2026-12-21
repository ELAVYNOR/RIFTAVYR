from __future__ import annotations

from typing import Any

from security_analyzer.integrations.mobile.apktool_adapter import run_apktool
from security_analyzer.integrations.mobile.jadx_adapter import run_jadx
from security_analyzer.runtime.artifact_bus import ArtifactBus
from security_analyzer.runtime.tool_envelope import build_tool_envelope
from datetime import UTC, datetime


def run_mobile_analysis(apk_path: str | None, *, workspace, executor=None) -> dict[str, dict[str, Any]]:
    """Analyze an explicitly supplied APK; report both optional tools as skipped otherwise."""
    if not apk_path:
        now = datetime.now(UTC).isoformat()
        results = {
            tool: build_tool_envelope(
                scan_id=str(workspace.scan_id), stage_id="source_intake_analysis", tool=tool,
                status="SKIPPED", started_at=now, finished_at=now, result={},
                reason_code="NO_APK_SUPPLIED",
            )
            for tool in ("jadx", "apktool")
        }
    else:
        results = {
            "jadx": run_jadx(apk_path, workspace=workspace, executor=executor),
            "apktool": run_apktool(apk_path, workspace=workspace, executor=executor),
        }
    bus = ArtifactBus(workspace)
    for tool_name, envelope in results.items():
        bus.publish_stage_tool(
            "source_intake_analysis", tool_name, envelope,
            invocation_id=envelope.get("invocation_id"),
        )
    return results

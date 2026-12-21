from __future__ import annotations

from typing import Any

from security_analyzer.integrations.mobile._common import create_output_dir, run_cli_tool


def run_jadx(apk_path: str, *, workspace, executor=None, timeout_sec: int = 300) -> dict[str, Any]:
    """Decompile one supplied APK into a private scan-workspace directory."""
    try:
        output, relative = create_output_dir(workspace, "jadx", apk_path)
    except (OSError, ValueError) as exc:
        result = run_cli_tool("jadx", [], apk_path, workspace=workspace, timeout_sec=timeout_sec,
                              executor=executor)
        result["status"] = "FAILED"
        result["reason_code"] = "INVALID_APK_INPUT"
        result["errors"] = [str(exc)[:2000]]
        return result
    result = run_cli_tool("jadx", ["-d", str(output)], apk_path, workspace=workspace,
                          timeout_sec=timeout_sec, executor=executor)
    result["result"]["output_dir"] = relative
    if result.get("status") == "FAILED" and any(output.iterdir()):
        result["status"] = "PARTIAL"
    return result

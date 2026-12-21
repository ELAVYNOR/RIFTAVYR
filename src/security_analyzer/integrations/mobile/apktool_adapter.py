from __future__ import annotations

from typing import Any

from security_analyzer.integrations.mobile._common import create_output_dir, run_cli_tool


def run_apktool(apk_path: str, *, workspace, executor=None, timeout_sec: int = 180) -> dict[str, Any]:
    """Decode resources and manifest for one supplied APK; no build/repack step."""
    try:
        output, relative = create_output_dir(workspace, "apktool", apk_path)
    except (OSError, ValueError) as exc:
        result = run_cli_tool("apktool", [], apk_path, workspace=workspace, timeout_sec=timeout_sec,
                              executor=executor)
        result["status"] = "FAILED"
        result["reason_code"] = "INVALID_APK_INPUT"
        result["errors"] = [str(exc)[:2000]]
        return result
    result = run_cli_tool("apktool", ["d", "-f", "-o", str(output)], apk_path,
                          workspace=workspace, timeout_sec=timeout_sec, executor=executor)
    result["result"]["output_dir"] = relative
    result["result"]["manifest_present"] = (output / "AndroidManifest.xml").is_file()
    return result

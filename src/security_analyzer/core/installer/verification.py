"""Run native readiness checks with the Python environment just provisioned."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any


class VerificationError(RuntimeError):
    pass


class NativeVerification:
    def verify(self, profile: str, project_root: Path | None, *,
               interpreter: Path | None = None) -> dict[str, Any]:
        if project_root is None:
            raise VerificationError("RIFTAVYR project root was not found.")
        settings_path = project_root / "config" / "settings.yaml"
        if not settings_path.is_file():
            raise VerificationError(f"RIFTAVYR settings file is missing: {settings_path}")
        probe = (
            "import json, sys; from pathlib import Path; "
            "from security_analyzer.main import run_doctor; "
            "print(json.dumps(run_doctor(profile=sys.argv[1], "
            "settings_path=Path(sys.argv[2]), native_only=True), default=str))"
        )
        try:
            result = subprocess.run(
                [str(interpreter or Path(sys.executable)), "-I", "-c", probe,
                 profile, str(settings_path)],
                cwd=project_root, capture_output=True, text=True,
                check=False, timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise VerificationError(f"Doctor could not run: {exc}") from exc
        if result.returncode != 0:
            raise VerificationError(f"Doctor failed (exit {result.returncode}): "
                                    f"{(result.stderr or result.stdout)[-4000:]}")
        try:
            report = json.loads(result.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise VerificationError("Doctor did not return a valid readiness report.") from exc
        if not isinstance(report, dict) or "ready" not in report:
            raise VerificationError("Doctor readiness report is incomplete.")
        return report

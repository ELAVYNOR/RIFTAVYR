"""Human-readable installer progress and final status reporting."""
from __future__ import annotations

from .models import InstallResult, InstallStatus


class InstallReporter:
    def __init__(self, *, quiet: bool = False) -> None:
        self.quiet = quiet

    def section(self, title: str) -> None:
        if not self.quiet:
            print(f"\n== {title} ==")

    def result(self, item: InstallResult) -> None:
        if self.quiet:
            return
        label = {
            InstallStatus.SUCCESS: "SUCCESS",
            InstallStatus.SKIPPED: "SKIPPED",
            InstallStatus.FAILED: "FAILED",
            InstallStatus.BLOCKED: "BLOCKED",
        }[item.status]
        suffix = f" ({item.path})" if item.path else ""
        print(f"[{label}] {item.name}: {item.message}{suffix}")

    def summary(self, results: list[InstallResult]) -> int:
        failed = sum(item.status in {InstallStatus.FAILED, InstallStatus.BLOCKED} for item in results)
        skipped = sum(item.status == InstallStatus.SKIPPED for item in results)
        succeeded = sum(item.status == InstallStatus.SUCCESS for item in results)
        if not self.quiet:
            print("\n" + "=" * 58)
            print("RIFTAVYR NATIVE INSTALLATION SUMMARY")
            print(f"Successful: {succeeded} | Skipped: {skipped} | Failed/blocked: {failed}")
            dry_run = len(results) == 1 and results[0].name == "plan"
            packages_only = any(item.name == "native-readiness" for item in results)
            if dry_run:
                status = "DRY RUN — NO CHANGES"
            elif failed:
                status = "PARTIAL"
            elif packages_only:
                status = "PYTHON PACKAGES ONLY — NATIVE READINESS NOT VERIFIED"
            else:
                status = "SUCCESS"
            print("INSTALLATION STATUS: " + status)
            print("=" * 58)
        return 1 if failed else 0

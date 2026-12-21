"""Complete native installer: runtime, scanner integrations, assets and Doctor verification."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .assets import AssetInstallError, AssetProvisioner
from .browser import BrowserInstallError, BrowserProvisioner
from .environment import activate_current_process_path, ensure_path_configuration, riftavyr_data_dir
from .go_tools import GoToolInstaller
from .install_lock import installation_lock
from .models import InstallPlan, InstallResult, InstallStatus
from .package_manager import AptPackageManager, PackageManagerError
from .platform import detect_platform
from .python_tools import PythonRuntimeInstaller, find_project_root
from .registry import PROFILES, PYTHON_EXTRAS, apt_packages_for, dependencies_for
from .reporting import InstallReporter
from .reporting_runtime import ReportingProvisioner
from .specialist_tools import SpecialistToolProvisioner
from .verification import NativeVerification


class NativeInstaller:
    """Run the complete native provisioning lifecycle without invoking Docker."""

    def __init__(self, *, reporter: InstallReporter | None = None) -> None:
        self.reporter = reporter or InstallReporter()
        self.apt = AptPackageManager()
        self.python = PythonRuntimeInstaller()
        self.go = GoToolInstaller()
        self.browser = BrowserProvisioner()
        self.assets = AssetProvisioner()
        self.specialists = SpecialistToolProvisioner()
        self.verifier = NativeVerification()
        self.pdf = ReportingProvisioner()

    def build_plan(self, profile: str) -> InstallPlan:
        if profile not in PROFILES:
            raise ValueError(f"Unknown profile {profile!r}; choose from {', '.join(PROFILES)}")
        info = detect_platform()
        root = find_project_root()
        dependencies = dependencies_for(profile)
        return InstallPlan(
            profile=profile,
            platform=f"{info.distribution} {info.version_id}".strip(),
            architecture=info.architecture,
            project_root=root,
            system=info.system, package_manager=info.package_manager,
            apt_packages=apt_packages_for(profile) if info.package_manager == "apt" else [],
            python_extras=list(PYTHON_EXTRAS[profile]),
            go_dependencies=[item for item in dependencies if item.kind == "go"],
            release_dependencies=[item for item in dependencies if item.kind == "release"],
        )

    def install(
        self,
        profile: str = "core-only",
        *,
        assume_yes: bool = False,
        dry_run: bool = False,
        packages_only: bool = False,
    ) -> tuple[int, InstallPlan]:
        if dry_run:
            return self._install_locked(profile, assume_yes=assume_yes, dry_run=True, packages_only=packages_only)
        with installation_lock(riftavyr_data_dir() / "install.lock"):
            return self._install_locked(profile, assume_yes=assume_yes, dry_run=False, packages_only=packages_only)

    def _record(self, plan: InstallPlan, result: InstallResult) -> None:
        plan.results.append(result)
        self.reporter.result(result)

    def _install_locked(
        self,
        profile: str,
        *,
        assume_yes: bool,
        dry_run: bool,
        packages_only: bool = False,
    ) -> tuple[int, InstallPlan]:
        plan = self.build_plan(profile)
        if plan.project_root is None:
            plan.results.append(InstallResult(
                "project-root", InstallStatus.FAILED,
                "Run native installation from inside the RIFTAVYR source checkout; "
                "project settings and scanner assets are required for complete provisioning.",
            ))
            self.reporter.result(plan.results[-1])
            return self.reporter.summary(plan.results), plan

        self.reporter.section("PLATFORM")
        print(f"Detected: {plan.platform} / {plan.architecture}")
        print(f"Profile: {plan.profile} | Mode: " + ("Python packages only" if packages_only else "native"))
        print(f"Project root: {plan.project_root}")

        self.reporter.section("INSTALL PLAN")
        if packages_only:
            print("Python extras: " + (", ".join(plan.python_extras) or "(base runtime only)"))
            print("OS packages, Browser downloads, assets and Doctor: not selected")
        else:
            print("Package manager: " + plan.package_manager)
            print("APT packages: " + (", ".join(plan.apt_packages) or "(not applicable)"))
            print("Python extras: " + (", ".join(plan.python_extras) or "(base runtime only)"))
            print("Go tools: " + (", ".join(item.name for item in plan.go_dependencies) or "(none)"))
            if profile == "full-scanner":
                from .specialist_tools import APT_SCANNER_TOOLS, GO_SCANNER_TOOLS
                print("Specialist integrations: " + ", ".join([*APT_SCANNER_TOOLS.keys(), *(item.name for item in GO_SCANNER_TOOLS)]))
            if "reporting" in plan.python_extras:
                print("PDF: verify local rendering; install missing Pango via existing Homebrew or MSYS2 where supported")
            print("Browser: " + ("Chromium" if profile in {"browser-enabled", "python-runtime", "full-scanner"} else "not selected"))
            print("Assets: wordlist" + (" + Nuclei templates" if profile == "full-scanner" else ""))

        if dry_run:
            self._record(plan, InstallResult(
                "plan", InstallStatus.SKIPPED,
                "Dry run only; no packages, binaries, browsers or assets were changed.",
                details={
                    "packages_only": packages_only,
                    "apt_packages": [] if packages_only else plan.apt_packages,
                    "system": plan.system,
                    "package_manager": plan.package_manager,
                    "python_extras": plan.python_extras,
                    "go_tools": [] if packages_only else [item.name for item in plan.go_dependencies],
                    "specialist_tools": not packages_only and profile == "full-scanner",
                    "browser": not packages_only and profile in {"browser-enabled", "python-runtime", "full-scanner"},
                    "wordlist": not packages_only,
                    "nuclei_templates": not packages_only and profile == "full-scanner",
                },
            ))
            return self.reporter.summary(plan.results), plan

        if not assume_yes:
            answer = input("Proceed with selected installation? [y/N] ").strip().lower()
            if answer not in {"y", "yes"}:
                self._record(plan, InstallResult(
                    "installation", InstallStatus.BLOCKED, "User declined installation."
                ))
                return 2, plan

        # Phase 1: OS packages required by RIFTAVYR's declared Python runtime and tools.
        self.reporter.section("SYSTEM DEPENDENCIES")
        if packages_only:
            pass  # The shared Python installation phase still runs below.
        elif plan.package_manager != "apt":
            if profile == "full-scanner":
                self._record(plan, InstallResult(
                    "system-dependencies", InstallStatus.BLOCKED,
                    "Full-scanner automatic system package provisioning is currently supported "
                    "on APT-based hosts only. Host dependencies must not be treated as installed.",
                ))
            else:
                self._record(plan, InstallResult(
                    "system-dependencies", InstallStatus.SKIPPED,
                    "Portable profile does not install platform-specific scanner packages. "
                    "Python, Browser and local prerequisite checks still run.",
                ))
        else:
            try:
                apt_result = self.apt.install(plan.apt_packages, assume_yes=assume_yes)
                self._record(plan, InstallResult(
                    "apt-packages",
                    InstallStatus.SUCCESS if apt_result.changed else InstallStatus.SKIPPED,
                    "Required system packages installed." if apt_result.changed else "Required system packages already installed.",
                    details={"output": apt_result.stdout[-2000:]},
                ))
            except PackageManagerError as exc:
                self._record(plan, InstallResult("apt-packages", InstallStatus.FAILED, str(exc)))
                return self.reporter.summary(plan.results), plan

        # Phase 2: install all Python extras declared by the source pyproject.
        self.reporter.section("PYTHON RUNTIME")
        try:
            python_result = self.python.install(profile, project_root=plan.project_root)
            interpreter = python_result.interpreter
            self._record(plan, InstallResult(
                "python-runtime", InstallStatus.SUCCESS,
                "Declared runtime extras installed in the selected Python environment.",
                str(interpreter),
                details={"managed_venv": python_result.used_managed_venv, "extras": plan.python_extras},
            ))
        except Exception as exc:
            self._record(plan, InstallResult(
                "python-runtime", InstallStatus.FAILED, f"{type(exc).__name__}: {exc}"
            ))
            return self.reporter.summary(plan.results), plan

        if packages_only:
            self._record(plan, InstallResult(
                "native-readiness", InstallStatus.SKIPPED,
                "Python packages installed; external runtime provisioning and Doctor were not run.",
            ))
            return self.reporter.summary(plan.results), plan

        if "reporting" in plan.python_extras:
            self.reporter.section("PDF REPORTING RUNTIME")
            self._record(plan, self.pdf.install(interpreter, system=plan.system,
                                                architecture=plan.architecture))

        try:
            from .project_environment import initialize_project_environment
            initialize_project_environment(plan.project_root)
            self._record(plan, InstallResult("project-environment", InstallStatus.SUCCESS,
                                              "Local runtime directories and environment are present."))
        except OSError as exc:
            self._record(plan, InstallResult("project-environment", InstallStatus.FAILED, str(exc)))

        # Phase 3: pinned core Go dependencies.
        if plan.go_dependencies and plan.package_manager == "apt":
            self.reporter.section("CORE GO SCANNER TOOLS")
            for spec in plan.go_dependencies:
                result = self.go.install(spec)
                if spec.optional and result.status == InstallStatus.FAILED:
                    result.status = InstallStatus.SKIPPED
                    result.message = f"Optional integration unavailable: {result.message}"
                self._record(plan, result)

        # Make RIFTAVYR-managed binaries visible to subsequent subprocesses in this process.
        activate_current_process_path()

        # Phase 4: specialist tools registered in the scanner catalog.
        if profile == "full-scanner" and plan.package_manager == "apt":
            self.reporter.section("SPECIALIST SCANNER INTEGRATIONS")
            for result in self.specialists.install():
                self._record(plan, result)
            activate_current_process_path()

        if profile == "full-scanner" and plan.package_manager != "apt":
            self._record(plan, InstallResult(
                "external-integrations", InstallStatus.BLOCKED,
                "Full-scanner system integrations require a supported native provisioning environment. "
                "No installation success is claimed for unavailable platform integrations.",
            ))

        # Phase 5: browser runtime and OS browser libraries.
        if profile in {"browser-enabled", "python-runtime", "full-scanner"}:
            self.reporter.section("BROWSER RUNTIME")
            try:
                self._record(plan, self.browser.install(interpreter, assume_yes=assume_yes,
                                                       apt_dependencies=(plan.package_manager == "apt")))
            except (BrowserInstallError, OSError) as exc:
                self._record(plan, InstallResult("chromium", InstallStatus.FAILED, str(exc)))

        # Phase 6: assets required by RIFTAVYR's preflight contract.
        self.reporter.section("SCANNER ASSETS")
        try:
            for result in self.assets.install(
                plan.project_root,
                include_nuclei=(profile == "full-scanner"),
            ):
                self._record(plan, result)
        except (AssetInstallError, ImportError, OSError) as exc:
            self._record(plan, InstallResult("scanner-assets", InstallStatus.FAILED,
                                             f"{type(exc).__name__}: {exc}"))

        # Phase 7: persistent executable path setup.
        self.reporter.section("ENVIRONMENT")
        try:
            configured = ensure_path_configuration()
            self._record(plan, InstallResult(
                "riftavyr-tool-path", InstallStatus.SUCCESS,
                "RIFTAVYR binary PATH configuration is present.",
                str(configured["directory"]),
                details={"updated_profiles": configured["updated_profiles"]},
            ))
        except Exception as exc:
            self._record(plan, InstallResult(
                "riftavyr-tool-path", InstallStatus.FAILED,
                f"{type(exc).__name__}: {exc}",
            ))

        # Phase 8: invoke the project's existing Doctor; do not invent a second
        # readiness definition. Doctor is authoritative for profile readiness.
        self.reporter.section("FINAL DOCTOR VERIFICATION")
        try:
            doctor = self.verifier.verify(profile, plan.project_root, interpreter=interpreter)
            missing_required = doctor.get("missing_required", [])
            missing_assets = doctor.get("missing_preflight_assets", [])
            missing_optional = doctor.get("missing_optional", [])
            ready = (bool(doctor.get("ready")) and not missing_required and not missing_assets
                     and not (profile == "full-scanner" and missing_optional))
            status = InstallStatus.SUCCESS if ready else InstallStatus.FAILED
            message = (
                "Existing RIFTAVYR Doctor confirms the selected profile is ready."
                if ready else
                "Doctor reports incomplete readiness; inspect the details below."
            )
            self._record(plan, InstallResult(
                "doctor-verification", status, message,
                details={
                    "ready": doctor.get("ready"),
                    "missing_required": missing_required,
                    "missing_optional": doctor.get("missing_optional", []),
                    "missing_preflight_assets": missing_assets,
                    "preflight_assets": doctor.get("preflight_assets", {}),
                    "host_blockers": doctor.get("host_blockers", []),
                },
            ))
            if not ready:
                print("\nDoctor details:")
                print("  Missing required: " + (", ".join(missing_required) or "none"))
                print("  Missing assets: " + (", ".join(missing_assets) or "none"))
                print("  Missing optional integrations: " + (
                    ", ".join(doctor.get("missing_optional", [])) or "none"
                ))
        except Exception as exc:
            self._record(plan, InstallResult(
                "doctor-verification", InstallStatus.FAILED,
                f"{type(exc).__name__}: {exc}",
            ))

        return self.reporter.summary(plan.results), plan

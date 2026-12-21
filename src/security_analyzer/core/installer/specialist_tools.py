"""Provision registered specialist scanner integrations for the full-scanner profile.

Core scanner dependencies remain owned by registry.py. This module handles optional
integrations that have explicit Debian package or pinned Go installation sources.
"""
from __future__ import annotations

import shutil
from pathlib import Path

from .go_tools import GoToolInstaller
from .models import DependencySpec, InstallResult, InstallStatus
from .package_manager import AptPackageManager, PackageManagerError
from .environment import riftavyr_bin_dir


# Package name -> executable candidates. Packages are installed only when APT has a
# real candidate; unsupported package names are reported rather than guessed.
APT_SCANNER_TOOLS: dict[str, tuple[str, ...]] = {
    "nmap": ("nmap",),
    "dnsrecon": ("dnsrecon",),
    "nikto": ("nikto",),
    "hydra": ("hydra",),
    "tshark": ("tshark",),
    "john": ("john",),
    "hashcat": ("hashcat",),
    "jadx": ("jadx",),
    "apktool": ("apktool",),
    "whatweb": ("whatweb",),
    "sqlmap": ("sqlmap",),
    "feroxbuster": ("feroxbuster",),
    "testssl.sh": ("testssl.sh", "testssl"),
    "amass": ("amass",),
    "tcptraceroute": ("tcptraceroute",),
    "wpscan": ("wpscan",),
    "dirsearch": ("dirsearch",),
    "arjun": ("arjun",),
    "theharvester": ("theHarvester", "theharvester"),
    "bbot": ("bbot",),
    "zaproxy": ("zap-baseline.py", "zap-full-scan.py"),
    "trivy": ("trivy",),
    "gitleaks": ("gitleaks",),
}

GO_SCANNER_TOOLS: tuple[DependencySpec, ...] = (
    DependencySpec(
        name="gau", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Fetch known URLs from public archives",
        go_module="github.com/lc/gau/v2/cmd/gau@v2.2.4",
        version="v2.2.4", executable="gau", version_args=("--version",),
        verify_identity=("gau",), optional=True,
    ),
    DependencySpec(
        name="waybackurls", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Fetch Wayback Machine URLs",
        go_module="github.com/tomnomnom/waybackurls@v0.2.1",
        version="v0.2.1", executable="waybackurls", version_args=("-h",),
        verify_identity=("waybackurls",), optional=True,
    ),
    DependencySpec(
        name="naabu", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Bounded port discovery",
        go_module="github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.4",
        version="v2.3.4", executable="naabu", version_args=("-version",),
        verify_identity=("naabu", "projectdiscovery"), optional=True,
    ),
)


class SpecialistToolProvisioner:
    def __init__(self) -> None:
        self.apt = AptPackageManager()
        self.go = GoToolInstaller()

    def install(self) -> list[InstallResult]:
        results: list[InstallResult] = []
        installable: list[tuple[str, tuple[str, ...]]] = []

        for package, binaries in APT_SCANNER_TOOLS.items():
            if any(shutil.which(binary) for binary in binaries):
                results.append(InstallResult(
                    package, InstallStatus.SKIPPED,
                    "An executable candidate is already present.",
                    next(shutil.which(binary) for binary in binaries if shutil.which(binary)),
                ))
                continue
            if self.apt.package_available(package):
                installable.append((package, binaries))
            else:
                results.append(InstallResult(
                    package, InstallStatus.SKIPPED,
                    f"No APT candidate for package {package!r}; this integration remains optional on this distribution.",
                ))

        if installable:
            try:
                self.apt.install([package for package, _ in installable], assume_yes=True)
            except PackageManagerError as exc:
                for package, _ in installable:
                    results.append(InstallResult(
                        package, InstallStatus.SKIPPED,
                        f"Optional integration package could not be installed: {exc}",
                    ))
            else:
                for package, binaries in installable:
                    binary = next((shutil.which(item) for item in binaries if shutil.which(item)), None)
                    if package == "zaproxy":
                        for script_name in ("zap-baseline.py", "zap-full-scan.py"):
                            packaged_script = Path("/usr/share/zaproxy") / script_name
                            if packaged_script.is_file() and packaged_script.stat().st_mode & 0o111:
                                link = riftavyr_bin_dir() / script_name
                                if not link.exists() and not link.is_symlink():
                                    link.symlink_to(packaged_script)
                        binary = next((shutil.which(item) for item in binaries if shutil.which(item)), None)
                    if binary:
                        results.append(InstallResult(
                            package, InstallStatus.SUCCESS,
                            "APT package installed and executable discovered.", binary,
                        ))
                    else:
                        results.append(InstallResult(
                            package, InstallStatus.SKIPPED,
                            "Package is installed, but its registered executable is not on PATH; "
                            "this optional integration is not counted as full-scanner readiness.",
                        ))

        for spec in GO_SCANNER_TOOLS:
            result = self.go.install(spec)
            if result.status == InstallStatus.FAILED:
                result.status = InstallStatus.SKIPPED
                result.message = f"Optional Go integration unavailable: {result.message}"
            results.append(result)
        return results

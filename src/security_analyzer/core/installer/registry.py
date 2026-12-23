"""Single Step-1 installation registry for supported full-scanner dependencies.

Only dependencies with a known, explicit installation mechanism are included here.
Optional scanner integrations that need separate packaging or assets are handled in Step 2.
"""
from __future__ import annotations

from .models import DependencySpec

PROFILES = ("core-only", "browser-enabled", "python-runtime", "full-scanner")

BASE_APT_PACKAGES = (
    "ca-certificates",
    "curl",
    "git",
    "unzip",
    "dnsutils",       # provides dig
    "python3-venv",
    "python3-dev",
    "build-essential",
    "libffi-dev",
    "libssl-dev",
    # Runtime libraries used by the declared WeasyPrint reporting extra.
    "libpango-1.0-0",
    "libpangoft2-1.0-0",
    "libcairo2",
    "libgdk-pixbuf-2.0-0",
    "shared-mime-info",
)

FULL_SCANNER_APT_PACKAGES = BASE_APT_PACKAGES + ("golang-go",)

RUNTIME_EXTRAS = ("agent", "agents", "browser", "integrations", "reporting", "ui")

PYTHON_EXTRAS = {
    "core-only": (),
    "browser-enabled": ("browser",),
    # All declared runtime extras; intentionally excludes development-only tooling.
    "python-runtime": RUNTIME_EXTRAS,
    "full-scanner": RUNTIME_EXTRAS,
}

DEPENDENCIES: tuple[DependencySpec, ...] = (
    DependencySpec(
        name="subfinder", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Passive subdomain enumeration",
        go_module="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7",
        version="v2.6.7", executable="subfinder", version_args=("-version",),
        verify_identity=("subfinder", "projectdiscovery"),
    ),
    DependencySpec(
        name="nuclei", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Template-based vulnerability assessment engine",
        go_module="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7",
        version="v3.3.7", executable="nuclei", version_args=("-version",),
        verify_identity=("nuclei", "projectdiscovery"),
    ),
    DependencySpec(
        name="ffuf", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Content and directory discovery",
        go_module="github.com/ffuf/ffuf/v2@v2.1.0",
        version="v2.1.0", executable="ffuf", version_args=("-V",),
        verify_identity=("ffuf",),
    ),
    DependencySpec(
        name="katana", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Web crawler used by browser and endpoint discovery stages",
        go_module="github.com/projectdiscovery/katana/cmd/katana@v1.1.0",
        version="v1.1.0", executable="katana", version_args=("-version",),
        verify_identity=("katana", "projectdiscovery"),
    ),
    DependencySpec(
        name="assetfinder", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="Passive asset discovery integration",
        go_module="github.com/tomnomnom/assetfinder@v0.1.1",
        version="v0.1.1", executable="assetfinder", version_args=("-h",),
        verify_identity=("assetfinder",), optional=True,
    ),
    DependencySpec(
        name="httpx", kind="go", required_profiles=frozenset({"full-scanner"}),
        description="HTTP service probing integration",
        go_module="github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9",
        version="v1.6.9", executable="httpx", version_args=("-version",),
        verify_identity=("httpx", "projectdiscovery"),
    ),
)


def dependencies_for(profile: str) -> tuple[DependencySpec, ...]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile {profile!r}; choose from {', '.join(PROFILES)}")
    return tuple(item for item in DEPENDENCIES if profile in item.required_profiles)


def apt_packages_for(profile: str) -> list[str]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile {profile!r}; choose from {', '.join(PROFILES)}")
    packages: tuple[str, ...] = BASE_APT_PACKAGES
    if profile == "full-scanner":
        packages = FULL_SCANNER_APT_PACKAGES
    return list(dict.fromkeys(packages))

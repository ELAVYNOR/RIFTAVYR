from __future__ import annotations
import logging

import importlib.metadata
import importlib.util
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ToolStatus:
    name: str
    kind: str
    required: bool
    available: bool
    path_or_module: str
    version: str


class DependencyManager:
    """
    Profile-aware dependency doctor.

    Core CLI tools remain separate from optional integrations.
    Optional tools are reported without making existing profiles
    fail merely because an optional scanner is not installed.

    Version output is normalized before identity validation so
    terminal formatting, ANSI escape sequences, and ASCII banners
    do not cause false-negative dependency checks.
    """

    CLI_COMMANDS: dict[str, list[str]] = {
        "subfinder": ["-version"],
        "nuclei": ["-version"],
        "ffuf": ["-V"],
        "dig": ["-v"],
        # crtsh's scanner integration invokes curl directly.
        "curl": ["--version"],
    }

    OPTIONAL_CLI_COMMANDS: dict[str, list[str]] = {
        # Optional integrations are reported without making core profiles fail.
        "katana": ["-version"],
        "testssl.sh": ["--version"],
        "amass": ["-version"],
        "bbot": ["--version"],
        # Findomain documents --help as its portable CLI identity check.
        "findomain": ["--help"],
        "feroxbuster": ["--version"],
        "trivy": ["--version"],
        "gitleaks": ["version"],
        "dirsearch": ["--version"],
        "sqlmap": ["--version"],
        "naabu": ["-version"],
        # Arjun's CLI does not implement a stable --version flag; use its help banner.
        "arjun": ["--help"],
        "nmap": ["--version"],
        "httpx-toolkit": ["-version"],
        "whatweb": ["--version"],
        "gau": ["--version"],
        # These tools do not expose a stable version flag across releases.
        "assetfinder": ["-h"],
        "waybackurls": ["-h"],
        # Optional Step 2 integrations.
        "theHarvester": ["-h"],
        "dnsrecon": ["-h"],
        "tcptraceroute": ["--version"],
        "nikto": ["-Version"],
        "wpscan": ["--version"],
        "hydra": ["-h"],
        "zap-baseline.py": ["--version"],
        "zap-full-scan.py": ["--version"],
        "tshark": ["--version"],
        "john": ["--list=build-info"],
        "hashcat": ["--version"],
        "jadx": ["--version"],
        "apktool": ["--version"],
        "msfconsole": ["--version"],
    }

    PRESENCE_ONLY_CLI_COMMANDS = {
        "assetfinder", "waybackurls", "findomain", "arjun", "hydra",
        "dnsrecon", "john", "theHarvester", "whatweb",
    }

    # Each tuple contains accepted identity markers.
    # At least one marker must occur in the normalized output.
    IDENTITY_MARKERS: dict[str, tuple[str, ...]] = {
        "subfinder": ("subfinder", "projectdiscovery"),
        "nuclei": ("nuclei", "projectdiscovery"),
        "ffuf": ("ffuf",),
        "dig": ("dig",),
        "curl": ("curl", "libcurl"),
        "katana": ("katana", "projectdiscovery.io"),
        "httpx-toolkit": ("httpx", "projectdiscovery"),
        "testssl.sh": ("testssl.sh", "testssl"),
        "amass": ("amass",),
        "bbot": ("bbot",),
        "findomain": ("findomain",),
        "feroxbuster": ("feroxbuster",),
        "trivy": ("trivy",),
        "gitleaks": ("gitleaks",),
        "dirsearch": ("dirsearch",),
        "sqlmap": ("sqlmap",),
        "naabu": ("naabu",),
        "arjun": ("arjun",),
        "nmap": ("nmap",),
        "httpx-toolkit": ("httpx", "projectdiscovery"),
        "whatweb": ("whatweb",),
        "gau": ("gau",),
        "assetfinder": ("assetfinder",),
        "waybackurls": ("waybackurls",),
        "theHarvester": ("theharvester",),
        "dnsrecon": ("dnsrecon",),
        "tcptraceroute": ("tcptraceroute",),
        "nikto": ("nikto",),
        "wpscan": ("wpscan",),
        "hydra": ("hydra",),
        "zap-baseline.py": ("zap",),
        "zap-full-scan.py": ("zap",),
        "tshark": ("tshark",),
        "john": ("john", "jumbo", "john the ripper"),
        "hashcat": ("hashcat",),
        "jadx": ("jadx",),
        "apktool": ("apktool",),
        "msfconsole": ("metasploit", "framework version"),
    }

    # These tools print only a bare version (for example "Version: 0.76.2" or "8.30.1"),
    # so their own name never appears in the output. For them a dotted version number
    # in the output of the exact-named binary counts as proof of identity.
    # sqlmap's pip-installed CLI emits a bare value such as "1.10.11#pip".
    BARE_VERSION_TOOLS = frozenset({
        "amass", "trivy", "gitleaks", "naabu", "sqlmap",
        "hashcat", "jadx", "apktool",
    })

    # Import-name -> distribution-name map for all runtime extras declared in pyproject.toml.
    # Development-only packages are intentionally excluded from full-scanner.
    MODULES: dict[str, str] = {
        "yaml": "PyYAML",
        "requests": "requests",
        "urllib3": "urllib3",
        "playwright": "playwright",
        "agents": "openai-agents",
        "openai": "openai",
        "litellm": "litellm",
        "google.auth": "google-auth",
        "boto3": "boto3",
        "pydantic": "pydantic",
        "pydantic_settings": "pydantic-settings",
        "rich": "rich",
        "docker": "docker",
        "cvss": "cvss",
        "markdown_it": "markdown-it-py",
        "reportlab": "reportlab",
        "pypdf": "pypdf",
        "cryptography": "cryptography",
        "jinja2": "Jinja2",
        "pygments": "Pygments",
        "yarl": "yarl",
        "httpx": "httpx",
        "mcp": "mcp",
        "weasyprint": "weasyprint",
        "textual": "textual",
        "dns": "dnspython",
        "dotenv": "python-dotenv",
        "keyring": "keyring",
    }

    BINARY_ALIASES: dict[str, tuple[str, ...]] = {
        # The runtime gateway accepts either binary name; Kali commonly packages
        # ProjectDiscovery HTTPX as httpx-toolkit.
        "httpx-toolkit": ("httpx-toolkit", "httpx"),
    }

    PROFILES = {
        "core-only": {
            "modules": {
                "yaml",
                "requests",
                "urllib3",
            },
            "cli": set(),
        },
        "browser-enabled": {
            "modules": {
                "yaml",
                "requests",
                "urllib3",
                "playwright",
            },
            "cli": set(),
        },
        "full-scanner": {
            "modules": {
                "yaml", "requests", "urllib3", "playwright",
                "agents", "openai", "litellm", "google.auth", "boto3",
                "pydantic", "pydantic_settings", "rich", "docker", "cvss",
                "markdown_it", "reportlab", "pypdf", "cryptography",
                "jinja2", "pygments", "yarl", "httpx", "mcp",
                "weasyprint", "textual",
            },
            "cli": {
                "subfinder", "nuclei", "ffuf", "dig", "curl",
                "katana", "httpx-toolkit",
            },
        },
    }
    # All Python runtime dependency groups, without declaring external scanners installed.
    PROFILES["python-runtime"] = {
        "modules": set(PROFILES["full-scanner"]["modules"]) | {"dns", "dotenv", "keyring"},
        "cli": set(),
    }


    # Remove terminal color and formatting escape sequences.
    ANSI_ESCAPE_RE = re.compile(
        r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])"
    )

    @classmethod
    def _normalize_output(cls, output: str) -> str:
        """Remove ANSI escapes and terminal control characters."""
        output = cls.ANSI_ESCAPE_RE.sub("", output)

        # Remove remaining non-printable control characters,
        # preserving normal whitespace.
        output = "".join(
            char
            for char in output
            if char in "\n\r\t" or char.isprintable()
        )

        return output.strip()

    @staticmethod
    def _extract_version_line(output: str) -> str:
        """
        Extract the most useful version line.

        Prefer lines explicitly containing version information.
        This avoids returning ASCII banners or decorative headers.
        """
        lines = [
            line.strip()
            for line in output.splitlines()
            if line.strip()
        ]

        if not lines:
            return "version_unknown"

        for line in lines:
            normalized = line.strip()

            # Ignore decorative banner separators.
            if not re.search(r"[A-Za-z0-9]", normalized):
                continue

            if re.search(r"\bversion\b", normalized, re.IGNORECASE):
                return normalized[:200]

        for line in lines:
            if re.search(r"[A-Za-z0-9]", line):
                return line[:200]

        return "version_unknown"

    def check_cli_tool(
        self,
        name: str,
        required: bool,
        version_args: list[str] | None = None,
        *,
        timeout_sec: int = 10,
        presence_only: bool = False,
    ) -> ToolStatus:
        candidates = self.BINARY_ALIASES.get(name, (name,))
        binary = next((shutil.which(candidate) for candidate in candidates if shutil.which(candidate)), None)

        if not binary:
            return ToolStatus(
                name=name,
                kind="cli",
                required=required,
                available=False,
                path_or_module="",
                version="not_installed",
            )

        version = "version_check_failed"
        verified = False

        try:
            proc = subprocess.run(
                [
                    binary,
                    *(version_args or ["--version"]),
                ],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
                errors="replace",
            )

            raw_output = "\n".join(
                part
                for part in (
                    proc.stdout,
                    proc.stderr,
                )
                if part
            )

            output = self._normalize_output(raw_output)

            identity_matches = any(
                marker.casefold() in output.casefold()
                for marker in self.IDENTITY_MARKERS.get(name, ())
            )
            if (
                not identity_matches
                and name in self.BARE_VERSION_TOOLS
                and re.search(r"\bv?\d+\.\d+\.\d+\b", output)
            ):
                identity_matches = True
            acceptable_exit = proc.returncode == 0 or presence_only
            if acceptable_exit and output and identity_matches:
                version = (
                    "version_unavailable"
                    if presence_only
                    else self._extract_version_line(output)
                )
                verified = True
            elif output and self.IDENTITY_MARKERS.get(name) and not identity_matches:
                version = f"identity_mismatch: {self._extract_version_line(output)}"
            else:
                version = (
                    f"version_check_failed_exit_{proc.returncode}"
                )

        except subprocess.TimeoutExpired:
            version = "version_check_timeout"

        except OSError as exc:
            version = (
                f"version_check_error:{type(exc).__name__}"
            )

        return ToolStatus(
            name=name,
            kind="cli",
            required=required,
            available=verified,
            path_or_module=binary,
            version=version,
        )

    def check_python_module(
        self,
        module_name: str,
        required: bool,
    ) -> ToolStatus:
        try:
            spec = importlib.util.find_spec(module_name)

        except (ImportError, ValueError, ModuleNotFoundError):
            spec = None

        if spec is None:
            return ToolStatus(
                name=module_name,
                kind="python",
                required=required,
                available=False,
                path_or_module="",
                version="not_installed",
            )

        package = self.MODULES.get(
            module_name,
            module_name,
        )

        try:
            version = importlib.metadata.version(package)

        except importlib.metadata.PackageNotFoundError:
            version = "available (version unknown)"

        return ToolStatus(
            name=module_name,
            kind="python",
            required=required,
            available=True,
            path_or_module=spec.origin or "built-in",
            version=version,
        )

    def check_browser_runtime(
        self,
        required: bool,
    ) -> ToolStatus:
        """Verify that Playwright can launch its installed Chromium binary."""
        try:
            from playwright.sync_api import sync_playwright

        except Exception:
            return ToolStatus(
                name="chromium",
                kind="browser",
                required=required,
                available=False,
                path_or_module="",
                version="playwright_not_installed",
            )

        browser = None
        executable = ""
        version = "launch_failed"

        try:
            with sync_playwright() as playwright:
                executable = str(
                    playwright.chromium.executable_path
                )

                if (
                    not executable
                    or not Path(executable).is_file()
                ):
                    return ToolStatus(
                        name="chromium",
                        kind="browser",
                        required=required,
                        available=False,
                        path_or_module=executable,
                        version="browser_binary_not_installed",
                    )

                browser = playwright.chromium.launch(
                    headless=True
                )

                version = str(
                    browser.version or "version_unknown"
                )

                browser.close()
                browser = None

            return ToolStatus(
                name="chromium",
                kind="browser",
                required=required,
                available=True,
                path_or_module=executable,
                version=version,
            )

        except Exception as exc:
            return ToolStatus(
                name="chromium",
                kind="browser",
                required=required,
                available=False,
                path_or_module=executable,
                version=f"launch_failed:{type(exc).__name__}",
            )

        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)

    def inspect_all(
        self,
        profile: str = "core-only",
    ) -> dict[str, Any]:
        if profile not in self.PROFILES:
            raise ValueError(
                f"Unknown dependency profile {profile!r}; "
                f"choose from {sorted(self.PROFILES)}"
            )

        required_modules = self.PROFILES[profile]["modules"]
        required_cli = self.PROFILES[profile]["cli"]

        results: list[ToolStatus] = []

        # The portable profile checks Python and Browser only. Do not execute
        # version probes for platform-specific scanner binaries.
        cli_commands = {} if profile == "python-runtime" else self.CLI_COMMANDS
        optional_cli_commands = {} if profile == "python-runtime" else self.OPTIONAL_CLI_COMMANDS
        for name, args in cli_commands.items():
            results.append(
                self.check_cli_tool(
                    name=name,
                    required=name in required_cli,
                    version_args=args,
                )
            )

        # Optional CLI integrations.
        # testssl.sh is the canonical executable name.
        for name, args in optional_cli_commands.items():
            results.append(
                self.check_cli_tool(
                    name=name,
                    required=name in required_cli,
                    version_args=args,
                    timeout_sec=3,
                    presence_only=name in self.PRESENCE_ONLY_CLI_COMMANDS,
                )
            )

        # Python module dependencies.
        for name in self.MODULES:
            # Retain previous full-scanner and core profile behavior; the three
            # newly declared modules are required by the portable profile.
            if profile != "python-runtime" and name in {"dns", "dotenv", "keyring"}:
                continue
            result = self.check_python_module(module_name=name, required=name in required_modules)
            if profile == "python-runtime" and result.required and result.available:
                try:
                    if name == "weasyprint":
                        importlib.import_module(
                            "security_analyzer.core.installer.reporting_runtime"
                        ).render_probe()
                    else:
                        importlib.import_module(name)
                except (ImportError, OSError, RuntimeError, ValueError) as exc:
                    result = ToolStatus(name=name, kind="python", required=True, available=False,
                                        path_or_module=result.path_or_module,
                                        version=f"import_failed:{type(exc).__name__}")
            results.append(result)

        # Browser runtime.
        if profile in {"browser-enabled", "python-runtime", "full-scanner"}:
            results.append(
                self.check_browser_runtime(required=True)
            )

        missing_required = [
            result.name
            for result in results
            if result.required and not result.available
        ]

        missing_optional = [
            result.name
            for result in results
            if not result.required and not result.available
        ]

        return {
            "profile": profile,
            "ready": not missing_required,
            "missing_required": missing_required,
            "missing_optional": missing_optional,
            "settings_valid": True,
            "tools": [
                asdict(result)
                for result in results
            ],
        }

"""Security Analyzer step 37: specialist tool provisioning with mocked package managers.

New tests written against the current implementation (no legacy source).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
for _entry in (str(_SRC), str(_SRC / "riftavyr_evolution" / "python")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from security_analyzer.core import env_loader  # noqa: E402

_SCRUB_PREFIXES = ("RIFTAVYR_", "ACTION_APPROVAL_", "DEDUPE_LLM_", "SECURITY_ANALYZER_")
_SCRUB_SUFFIXES = ("_API_KEY", "_API_BASE")


@pytest.fixture(autouse=True)
def _hermetic_environment() -> Iterator[None]:
    """Scrub RIFTAVYR/provider variables and block fallback .env discovery for every test."""
    saved = dict(os.environ)
    original_fallback_env_files = env_loader._fallback_env_files
    env_loader._fallback_env_files = lambda: []
    for key in list(os.environ):
        if key.startswith(_SCRUB_PREFIXES) or key.endswith(_SCRUB_SUFFIXES):
            del os.environ[key]
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)
        env_loader._fallback_env_files = original_fallback_env_files

from pathlib import Path  # noqa: E402

from security_analyzer.core.installer import specialist_tools as st  # noqa: E402
from security_analyzer.core.installer.models import InstallResult, InstallStatus  # noqa: E402
from security_analyzer.core.installer.package_manager import PackageManagerError  # noqa: E402


class FakeApt:
    def __init__(self, available=(), fail=False):
        self.available, self.fail, self.installed = set(available), fail, []

    def package_available(self, pkg):
        return pkg in self.available

    def install(self, pkgs, assume_yes=False):
        assert assume_yes is True
        if self.fail:
            raise PackageManagerError("apt exploded")
        self.installed.extend(pkgs)


class FakeGo:
    def __init__(self, status):
        self.status, self.calls = status, []

    def install(self, spec):
        self.calls.append(spec.name)
        return InstallResult(spec.name, self.status, "go result")


def provisioner(monkeypatch, apt, go, which=None):
    p = st.SpecialistToolProvisioner()
    p.apt, p.go = apt, go
    monkeypatch.setattr(st.shutil, "which", which or (lambda name: None))
    return p


def by_name(results):
    return {r.name: r for r in results}


class TestCatalogs:
    def test_every_apt_package_has_an_executable_candidate(self):
        assert all(bins and all(isinstance(b, str) and b for b in bins) for bins in st.APT_SCANNER_TOOLS.values())

    def test_go_tools_are_pinned_optional_and_full_scanner_only(self):
        for spec in st.GO_SCANNER_TOOLS:
            assert "@v" in spec.go_module and spec.version in spec.go_module
            assert spec.optional is True and spec.required_profiles == frozenset({"full-scanner"})
            assert spec.verify_identity


class TestProvisioner:
    def test_present_binary_is_skipped_without_apt(self, monkeypatch):
        apt = FakeApt()
        p = provisioner(monkeypatch, apt, FakeGo(InstallStatus.SUCCESS),
                        which=lambda n: "/usr/bin/nmap" if n == "nmap" else None)
        res = by_name(p.install())
        assert res["nmap"].status == InstallStatus.SKIPPED and "already present" in res["nmap"].message
        assert "nmap" not in apt.installed

    def test_package_without_candidate_is_reported_not_guessed(self, monkeypatch):
        apt = FakeApt(available=())
        res = by_name(provisioner(monkeypatch, apt, FakeGo(InstallStatus.SUCCESS)).install())
        assert "No APT candidate" in res["sqlmap"].message and apt.installed == []

    def test_apt_failure_degrades_to_skipped(self, monkeypatch):
        apt = FakeApt(available={"sqlmap"}, fail=True)
        res = by_name(provisioner(monkeypatch, apt, FakeGo(InstallStatus.SUCCESS)).install())
        assert res["sqlmap"].status == InstallStatus.SKIPPED and "apt exploded" in res["sqlmap"].message

    def test_installed_package_needs_executable_on_path(self, monkeypatch):
        apt = FakeApt(available={"sqlmap", "nikto"})
        state = {"installed": False}
        orig_install = apt.install

        def install(pkgs, assume_yes=False):
            orig_install(pkgs, assume_yes=assume_yes)
            state["installed"] = True
        apt.install = install
        which = lambda n: "/usr/bin/sqlmap" if (n == "sqlmap" and state["installed"]) else None  # noqa: E731
        res = by_name(provisioner(monkeypatch, apt, FakeGo(InstallStatus.SUCCESS), which=which).install())
        assert "sqlmap" in apt.installed and "nikto" in apt.installed
        assert res["sqlmap"].status == InstallStatus.SUCCESS
        assert res["nikto"].status == InstallStatus.SKIPPED and "not on PATH" in res["nikto"].message

    def test_failed_go_install_is_downgraded_to_skipped(self, monkeypatch):
        go = FakeGo(InstallStatus.FAILED)
        res = provisioner(monkeypatch, FakeApt(), go).install()
        go_results = [r for r in res if r.name in go.calls]
        assert len(go_results) == len(st.GO_SCANNER_TOOLS) == len(go.calls)
        assert all(r.status == InstallStatus.SKIPPED and "Optional Go integration unavailable" in r.message
                   for r in go_results)

    def test_successful_go_install_is_kept(self, monkeypatch):
        res = provisioner(monkeypatch, FakeApt(), FakeGo(InstallStatus.SUCCESS)).install()
        assert [r.status for r in res if r.name in {"gau", "naabu", "waybackurls"}] == [InstallStatus.SUCCESS] * 3

    def test_no_result_is_ever_failed_for_optional_tools(self, monkeypatch):
        res = provisioner(monkeypatch, FakeApt(available={"nmap"}, fail=True), FakeGo(InstallStatus.FAILED)).install()
        assert all(r.status != InstallStatus.FAILED for r in res)

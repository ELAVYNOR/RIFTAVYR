from __future__ import annotations

import importlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src/security_analyzer/core/installer"
NAME = "_native_install_test_package"
spec = importlib.util.spec_from_file_location(
    NAME, PACKAGE / "__init__.py", submodule_search_locations=[str(PACKAGE)]
)
assert spec is not None and spec.loader is not None
package = importlib.util.module_from_spec(spec)
sys.modules[NAME] = package
spec.loader.exec_module(package)


def module(name: str):
    return importlib.import_module(f"{NAME}.{name}")


class NativeInstallTests(unittest.TestCase):
    def test_platform_darwin(self):
        p = module("platform")
        with patch.object(p.py_platform, "system", return_value="Darwin"), \
             patch.object(p.py_platform, "machine", return_value="arm64"), \
             patch.object(p.py_platform, "mac_ver", return_value=("14.0", (), "")), \
             patch.object(p.shutil, "which", return_value="/opt/homebrew/bin/brew"):
            info = p.detect_platform()
        self.assertEqual((info.system, info.architecture, info.package_manager),
                         ("darwin", "arm64", "brew"))

    def test_platform_windows(self):
        p = module("platform")
        with patch.object(p.py_platform, "system", return_value="Windows"), \
             patch.object(p.py_platform, "machine", return_value="AMD64"), \
             patch.object(p.py_platform, "release", return_value="11"), \
             patch.object(p.shutil, "which", return_value=None):
            info = p.detect_platform()
        self.assertEqual((info.system, info.architecture, info.package_manager),
                         ("windows", "amd64", "manual"))

    def test_platform_debian(self):
        p = module("platform")
        with patch.object(p.py_platform, "system", return_value="Linux"), \
             patch.object(p.py_platform, "machine", return_value="x86_64"), \
             patch.object(p, "_read_os_release", return_value={"ID": "debian"}), \
             patch.object(p.shutil, "which", return_value="/usr/bin/apt-get"):
            info = p.detect_platform()
        self.assertEqual(info.package_manager, "apt")

    def test_plan_does_not_list_apt_on_windows(self):
        p = module("platform")
        o = module("orchestrator")
        info = p.PlatformInfo("windows", "windows", "11", "amd64", "manual", "")
        with patch.object(o, "detect_platform", return_value=info), \
             patch.object(o, "find_project_root", return_value=ROOT):
            plan = o.NativeInstaller().build_plan("full-scanner")
        self.assertEqual(plan.apt_packages, [])
        self.assertEqual(plan.package_manager, "manual")
        self.assertIn("browser", plan.python_extras)

    def test_pip_runtime_uses_current_venv_and_checks_dependencies(self):
        p = module("python_tools")
        with patch.object(p.sys, "prefix", "/active-venv"), \
             patch.object(p.sys, "base_prefix", "/base"), \
             patch.object(p, "_run") as runner:
            result = p.PythonRuntimeInstaller().install("full-scanner", project_root=ROOT)
        self.assertFalse(result.used_managed_venv)
        self.assertEqual(runner.call_args_list[0].args[0][-2:], ["pip", "--version"])
        self.assertIn("--upgrade", runner.call_args_list[1].args[0])
        self.assertIn("browser", runner.call_args_list[1].args[0][-1])
        self.assertEqual(runner.call_args_list[2].args[0][-2:], ["pip", "check"])

    def test_windows_browser_does_not_call_linux_install_deps(self):
        b = module("browser")
        with tempfile.TemporaryDirectory() as d:
            interpreter = Path(d) / "python.exe"
            interpreter.touch()
            with patch.object(b.platform, "system", return_value="Windows"), \
                 patch.object(b.BrowserProvisioner, "_launch_probe", side_effect=[(False, ""), (True, "")]), \
                 patch.object(b.BrowserProvisioner, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                result = b.BrowserProvisioner().install(interpreter)
            self.assertEqual(result.status.value, "success")
            self.assertEqual(run.call_args.args[0][-2:], ["install", "chromium"])
            self.assertEqual(run.call_count, 1)

    def test_non_apt_linux_browser_skips_apt_dependency_command(self):
        b = module("browser")
        with tempfile.TemporaryDirectory() as d:
            interpreter = Path(d) / "python"
            interpreter.touch()
            with patch.object(b.platform, "system", return_value="Linux"), \
                 patch.object(b.BrowserProvisioner, "_launch_probe", side_effect=[(False, ""), (True, "")]), \
                 patch.object(b.BrowserProvisioner, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                result = b.BrowserProvisioner().install(interpreter, apt_dependencies=False)
            self.assertEqual(result.status.value, "success")
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][-2:], ["install", "chromium"])

    def test_entry_points_share_platform_default(self):
        cli = module("cli_install")
        p = module("platform")
        import argparse
        parser = argparse.ArgumentParser()
        cli.add_native_arguments(parser)
        self.assertIsNone(parser.parse_args([]).profile)
        for manager, expected in (("apt", "full-scanner"), ("brew", "python-runtime"), ("manual", "python-runtime")):
            info = p.PlatformInfo("linux", "test", "", "amd64", manager, "")
            with patch.object(cli, "detect_platform", return_value=info):
                self.assertEqual(cli.default_profile(), expected)

    def test_project_env_is_not_overwritten(self):
        initialize = module("project_environment").initialize_project_environment
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".env.example").write_text("EXAMPLE=\n", encoding="utf-8")
            initialize(root)
            self.assertEqual((root / ".env").read_text(), "EXAMPLE=\n")
            (root / ".env").write_text("USER_SETTING=1\n", encoding="utf-8")
            initialize(root)
            self.assertEqual((root / ".env").read_text(), "USER_SETTING=1\n")
            self.assertFalse((root / "secrets").exists())

    @unittest.skipIf(os.name == "nt", "POSIX shell startup files")
    def test_path_configuration_is_valid_and_idempotent(self):
        env = module("environment")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home with spaces and $literal"
            home.mkdir()
            profile = home / ".profile"
            profile.write_text("export KEEP_ME=1", encoding="utf-8")
            with patch.object(env.Path, "home", return_value=home):
                first = env.ensure_path_configuration()
                written = profile.read_text(encoding="utf-8")
                second = env.ensure_path_configuration()
                self.assertEqual(second["updated_profiles"], [])
                self.assertEqual(profile.read_text(encoding="utf-8"), written)
                self.assertEqual(first["updated_profiles"], [str(profile)])
                result = subprocess.run(
                    ["sh", "-c", '. "$1"; printf "%s\\n%s" "$KEEP_ME" "$PATH"', "sh", str(profile)],
                    capture_output=True, text=True, check=True,
                )
                keep, path = result.stdout.splitlines()
                self.assertEqual(keep, "1")
                self.assertEqual(path.split(os.pathsep)[0], str(env.riftavyr_data_dir() / "bin"))

    @unittest.skipIf(os.name == "nt", "POSIX shell startup files")
    def test_repairs_previous_escaped_newline_block(self):
        env = module("environment")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            profile = home / ".profile"
            with patch.object(env.Path, "home", return_value=home):
                target = env.riftavyr_data_dir() / "bin"
                legacy = r"\n\n" + env._MARKER + r"\n" + f'export PATH="{target}:$PATH"' + r"\n"
                profile.write_text("export KEEP_ME=1" + legacy, encoding="utf-8")
                env.ensure_path_configuration()
                repaired = profile.read_text(encoding="utf-8")
                self.assertNotIn(r"\n", repaired)
                self.assertTrue(repaired.startswith("export KEEP_ME=1\n"))
                self.assertEqual(repaired.count(env._MARKER), 1)
                self.assertEqual(env.ensure_path_configuration()["updated_profiles"], [])

    def test_path_status_does_not_create_directories(self):
        env = module("environment")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            with patch.object(env, "riftavyr_data_dir", return_value=home / "missing"):
                self.assertFalse(env.path_status()["present_in_current_path"])
                self.assertFalse((home / "missing").exists())

    def test_install_lock_uses_shared_low_level_lock(self):
        lock = module("install_lock")
        shared = module("native_lock")
        self.assertIs(lock.lock_fd, shared.lock_fd)
        self.assertIs(lock.unlock_fd, shared.unlock_fd)

    def test_install_lock_serializes_access(self):
        lock = module("install_lock").installation_lock
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "install.lock"
            with lock(path), self.assertRaises(RuntimeError), lock(path):
                self.fail("second lock unexpectedly succeeded")
            with lock(path):
                self.assertTrue(path.exists())

    def test_non_apt_full_install_does_not_claim_success(self):
        o = module("orchestrator")
        model = module("models")
        platform = module("platform")
        py = module("python_tools")
        reporter = module("reporting")
        info = platform.PlatformInfo("windows", "windows", "11", "amd64", "manual", "")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            installer = o.NativeInstaller(reporter=reporter.InstallReporter(quiet=True))
            interpreter = root / "python.exe"
            python_result = py.PythonInstallResult(interpreter, root, (), False)
            with patch.object(o, "detect_platform", return_value=info), \
                 patch.object(o, "find_project_root", return_value=root), \
                 patch.object(installer.python, "install", return_value=python_result), \
                 patch.object(installer.pdf, "install", return_value=model.InstallResult("pdf-renderer", model.InstallStatus.SUCCESS, "test")), \
                 patch.object(installer.apt, "install") as apt, \
                 patch.object(installer.go, "install") as go, \
                 patch.object(installer.browser, "install", return_value=model.InstallResult("chromium", model.InstallStatus.SUCCESS, "test")), \
                 patch.object(installer.assets, "install", return_value=[]), \
                 patch.object(o, "activate_current_process_path"), \
                 patch.object(o, "ensure_path_configuration", return_value={"directory": root, "updated_profiles": []}), \
                 patch.object(installer.verifier, "verify", return_value={"ready": True}):
                status, plan = installer._install_locked("full-scanner", assume_yes=True, dry_run=False)
            self.assertNotEqual(status, 0)
            self.assertIn("external-integrations", [item.name for item in plan.failed])
            apt.assert_not_called()
            go.assert_not_called()

    def test_doctor_uses_selected_interpreter_and_native_mode(self):
        v = module("verification")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "config").mkdir()
            (root / "config" / "settings.yaml").touch()
            interpreter = root / "python.exe"
            result = subprocess.CompletedProcess([], 0, '{"ready": true}\n', "")
            with patch.object(v.subprocess, "run", return_value=result) as run:
                report = v.NativeVerification().verify("core-only", root, interpreter=interpreter)
            self.assertTrue(report["ready"])
            argv = run.call_args.args[0]
            self.assertEqual(argv[0], str(interpreter))
            self.assertIn("native_only=True", argv[3])

    def test_portable_profile_uses_all_runtime_extras_without_go_or_apt_on_windows(self):
        o = module("orchestrator")
        platform = module("platform")
        reg = module("registry")
        info = platform.PlatformInfo("windows", "windows", "11", "amd64", "manual", "")
        with patch.object(o, "detect_platform", return_value=info), \
             patch.object(o, "find_project_root", return_value=ROOT):
            plan = o.NativeInstaller().build_plan("python-runtime")
        self.assertEqual(set(plan.python_extras), set(reg.RUNTIME_EXTRAS))
        self.assertEqual(plan.apt_packages, [])
        self.assertEqual(plan.go_dependencies, [])

    def test_linux_full_scanner_still_uses_apt_and_go(self):
        o = module("orchestrator")
        platform = module("platform")
        reg = module("registry")
        info = platform.PlatformInfo("linux", "debian", "12", "amd64", "apt", "/usr/bin/apt-get")
        with patch.object(o, "detect_platform", return_value=info), \
             patch.object(o, "find_project_root", return_value=ROOT):
            plan = o.NativeInstaller().build_plan("full-scanner")
        self.assertEqual(plan.apt_packages, reg.apt_packages_for("full-scanner"))
        self.assertEqual(plan.go_dependencies, list(reg.dependencies_for("full-scanner")))

    def test_runtime_extras_match_single_project_manifest(self):
        reg = module("registry")
        metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        extras = set(metadata["project"]["optional-dependencies"]) - {"dev"}
        self.assertEqual(set(reg.RUNTIME_EXTRAS), extras)
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/runtime_requirements.py"), "--check"],
            cwd=ROOT, check=True,
        )

    def test_packages_only_does_not_run_host_phases(self):
        o = module("orchestrator")
        platform = module("platform")
        py = module("python_tools")
        reporter = module("reporting")
        info = platform.PlatformInfo("linux", "debian", "12", "amd64", "apt", "/usr/bin/apt-get")
        installer = o.NativeInstaller(reporter=reporter.InstallReporter(quiet=True))
        result = py.PythonInstallResult(Path(sys.executable), Path(sys.prefix), (), False)
        with patch.object(o, "detect_platform", return_value=info), \
             patch.object(o, "find_project_root", return_value=ROOT), \
             patch.object(installer.python, "install", return_value=result) as pip, \
             patch.object(installer.apt, "install") as apt, \
             patch.object(installer.go, "install") as go, \
             patch.object(installer.pdf, "install") as pdf, \
             patch.object(installer.browser, "install") as browser, \
             patch.object(installer.assets, "install") as assets, \
             patch.object(installer.verifier, "verify") as doctor:
            code, plan = installer._install_locked("python-runtime", assume_yes=True, dry_run=False,
                                                   packages_only=True)
        self.assertEqual(code, 0)
        pip.assert_called_once()
        for host in (apt, go, pdf, browser, assets, doctor):
            host.assert_not_called()
        self.assertIn("native-readiness", [item.name for item in plan.skipped])

    def test_pdf_installed_runtime_is_reused(self):
        pdf = module("reporting_runtime")
        provisioner = pdf.ReportingProvisioner()
        with patch.object(provisioner, "_probe", return_value=(True, "")), \
             patch.object(provisioner, "_run") as run:
            result = provisioner.install(Path(sys.executable), system="darwin", architecture="arm64")
        self.assertEqual(result.status.value, "skipped")
        run.assert_not_called()

    def test_mac_pdf_install_then_verification(self):
        pdf = module("reporting_runtime")
        provisioner = pdf.ReportingProvisioner()
        with patch.object(provisioner, "_probe", side_effect=[(False, "missing pango"), (True, "")]), \
             patch.object(pdf.shutil, "which", return_value="/opt/homebrew/bin/brew"), \
             patch.object(provisioner, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
            result = provisioner.install(Path(sys.executable), system="darwin", architecture="arm64")
        self.assertEqual(result.status.value, "success")
        self.assertEqual(run.call_args.args[0], ["/opt/homebrew/bin/brew", "install", "pango"])

    def test_windows_pdf_install_then_verification(self):
        pdf = module("reporting_runtime")
        provisioner = pdf.ReportingProvisioner()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            bash = root / "usr" / "bin" / "bash.exe"
            bash.parent.mkdir(parents=True)
            bash.touch()
            with patch.object(pdf, "msys2_root", return_value=root), \
                 patch.object(provisioner, "_probe", side_effect=[(False, "missing pango"), (True, "")]), \
                 patch.object(provisioner, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                result = provisioner.install(Path(sys.executable), system="windows", architecture="amd64")
        self.assertEqual(result.status.value, "success")
        self.assertEqual(run.call_args.args[0][0], str(bash))
        self.assertIn("mingw-w64-ucrt-x86_64-pango", run.call_args.args[0][-1])
        self.assertNotIn("-Sy", run.call_args.args[0][-1])

    def test_pdf_package_success_is_not_render_success(self):
        pdf = module("reporting_runtime")
        provisioner = pdf.ReportingProvisioner()
        with patch.object(provisioner, "_probe", return_value=(False, "render failed")), \
             patch.object(pdf.shutil, "which", return_value="/opt/homebrew/bin/brew"), \
             patch.object(provisioner, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            result = provisioner.install(Path(sys.executable), system="darwin", architecture="arm64")
        self.assertEqual(result.status.value, "failed")
        self.assertIn("rendering failed", result.message)

    def test_windows_arm64_does_not_install_x86_packages(self):
        pdf = module("reporting_runtime")
        provisioner = pdf.ReportingProvisioner()
        with patch.object(provisioner, "_probe", return_value=(False, "missing library")), \
             patch.object(provisioner, "_run") as run:
            result = provisioner.install(Path(sys.executable), system="windows", architecture="arm64")
        self.assertEqual(result.status.value, "failed")
        run.assert_not_called()

    def test_bootstrap_dry_run(self):
        result = subprocess.run([sys.executable, str(ROOT / "install.py"), "--dry-run"],
                                cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("DRY RUN", result.stdout)


if __name__ == "__main__":
    unittest.main()

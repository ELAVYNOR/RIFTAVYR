"""Step 04: no generated metadata in the source tree, no unconditional root secrets directory, safe cleanup."""
import importlib.util
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def load_cleaner():
    spec = importlib.util.spec_from_file_location("clean_generated_metadata", ROOT / "scripts" / "clean_generated_metadata.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_checkout(tmp: Path) -> Path:
    (tmp / "src" / "browser").mkdir(parents=True)
    (tmp / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    for parent in ("src", "src/browser"):
        meta = tmp / parent / "pkg.egg-info"
        meta.mkdir()
        for name in ("PKG-INFO", "SOURCES.txt", "top_level.txt"):
            (meta / name).write_text("x", encoding="utf-8")
    return tmp


class CleanupScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_checkout(Path(self.tmp.name))
        self.cleaner = load_cleaner()

    def tearDown(self):
        self.tmp.cleanup()

    def test_dry_run_lists_and_changes_nothing(self):
        result = self.cleaner.clean(self.root)
        self.assertEqual(sorted(result["targets"]), ["src/browser/pkg.egg-info", "src/pkg.egg-info"])
        self.assertFalse(result["applied"])
        self.assertTrue((self.root / "src" / "pkg.egg-info").is_dir())

    def test_apply_removes_only_generated_metadata(self):
        (self.root / "src" / "keep.py").write_text("x", encoding="utf-8")
        self.cleaner.clean(self.root, apply=True)
        self.assertFalse((self.root / "src" / "pkg.egg-info").exists())
        self.assertFalse((self.root / "src" / "browser" / "pkg.egg-info").exists())
        self.assertTrue((self.root / "src" / "keep.py").is_file())
        self.assertTrue((self.root / "pyproject.toml").is_file())

    def test_unexpected_content_and_symlinks_are_refused(self):
        (self.root / "src" / "pkg.egg-info" / "notes.txt").write_text("mine", encoding="utf-8")
        outside = Path(self.tmp.name + "-outside")
        outside.mkdir()
        try:
            (self.root / "src" / "link.egg-info").symlink_to(outside, target_is_directory=True)
            result = self.cleaner.clean(self.root, apply=True)
            self.assertEqual(result["targets"], ["src/browser/pkg.egg-info"])
            self.assertEqual(len(result["refused"]), 2)
            self.assertTrue((self.root / "src" / "pkg.egg-info" / "notes.txt").is_file())
            self.assertTrue(outside.is_dir())
        finally:
            shutil.rmtree(outside)

    def test_empty_secrets_is_retired_only_when_empty_and_requested(self):
        (self.root / "secrets").mkdir()
        self.assertNotIn("secrets", self.cleaner.clean(self.root, apply=True)["targets"])
        self.assertTrue((self.root / "secrets").is_dir())
        self.cleaner.clean(self.root, apply=True, retire_empty_secrets=True)
        self.assertFalse((self.root / "secrets").exists())

    def test_secrets_with_content_is_never_removed(self):
        (self.root / "secrets" / "scan").mkdir(parents=True)
        (self.root / "secrets" / "scan" / "state.json").write_text("{}", encoding="utf-8")
        result = self.cleaner.clean(self.root, apply=True, retire_empty_secrets=True)
        self.assertTrue((self.root / "secrets" / "scan" / "state.json").is_file())
        self.assertTrue(any("secrets" in item for item in result["refused"]))

    def test_refuses_a_directory_that_is_not_a_checkout(self):
        with tempfile.TemporaryDirectory() as other:
            with self.assertRaises(ValueError):
                self.cleaner.clean(Path(other), apply=True)


class SecretsLocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.cwd = os.getcwd()
        self.old_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.base / "home")
        (self.base / "work").mkdir()
        os.chdir(self.base / "work")

    def tearDown(self):
        os.chdir(self.cwd)
        if self.old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.old_home
        self.tmp.cleanup()

    def test_environment_setup_does_not_create_root_secrets(self):
        from security_analyzer.core.installer.project_environment import initialize_project_environment
        root = self.base / "work"
        initialize_project_environment(root)
        initialize_project_environment(root)
        self.assertFalse((root / "secrets").exists())
        self.assertTrue((root / "output").is_dir())
        self.assertTrue((root / ".env").is_file())

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_default_store_uses_protected_data_dir_and_not_the_project_root(self):
        from security_analyzer.authentication.storage_state_store import StorageStateStore
        store = StorageStateStore(scan_id="scan-a")
        path = store.write_secret_json("state.json", {"k": "v"})
        self.assertFalse((self.base / "work" / "secrets").exists())
        self.assertTrue(str(path).startswith(str(self.base / "home")))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(store.secrets_root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(store.scan_secrets_dir.stat().st_mode), 0o700)

    def test_existing_legacy_secrets_directory_is_preserved_but_not_used(self):
        from security_analyzer.authentication.storage_state_store import StorageStateStore
        legacy = self.base / "work" / "secrets" / "old-scan"
        legacy.mkdir(parents=True)
        (legacy / "state.json").write_text('{"old": true}', encoding="utf-8")
        store = StorageStateStore(scan_id="new-scan")
        self.assertTrue(store.secrets_root.is_relative_to(self.base / "home"))
        self.assertEqual((legacy / "state.json").read_text(encoding="utf-8"), '{"old": true}')
        self.assertFalse((self.base / "home").exists())

    def test_explicit_project_root_is_not_used_for_secrets(self):
        from security_analyzer.authentication.storage_state_store import StorageStateStore
        from security_analyzer.core.exceptions import ConfigurationError
        store = StorageStateStore(project_root=self.base / "work", scan_id="ok-1")
        self.assertTrue(store.scan_secrets_dir.is_relative_to(self.base / "home"))
        self.assertFalse((self.base / "work" / "secrets").exists())
        self.assertFalse(store.scan_secrets_dir.exists())
        with self.assertRaises(ConfigurationError):
            StorageStateStore(project_root=self.base / "work", scan_id="../escape")

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_cleanup_still_reaches_the_secrets_root_it_is_given(self):
        from security_analyzer.core.retention import cleanup_expired
        out, secrets = self.base / "out", self.base / "sec"
        (out / "old-scan").mkdir(parents=True)
        (out / "old-scan" / "scan_state.json").write_text("{}", encoding="utf-8")
        (secrets / "old-scan").mkdir(parents=True)
        os.utime(out / "old-scan" / "scan_state.json", (1, 1))
        summary = cleanup_expired(out, secrets, 1, execute=True)
        self.assertFalse((secrets / "old-scan").exists())
        self.assertEqual(len(summary["affected_paths"]), 2)


class PackagingTests(unittest.TestCase):
    def test_wheel_has_production_frontend_no_demo_support_and_leaves_the_tree_clean(self):
        if importlib.util.find_spec("setuptools") is None or importlib.util.find_spec("wheel") is None:
            self.skipTest("setuptools/wheel are not installed in this interpreter")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            for name in ("pyproject.toml", "setup.cfg", "setup.py", "MANIFEST.in", "README.md", "LICENSE", "install.py", "requirements.txt"):
                if (ROOT / name).is_file():
                    shutil.copy2(ROOT / name, source / name)
            (source / "scripts").mkdir()
            shutil.copy2(ROOT / "scripts" / "ops.py", source / "scripts" / "ops.py")
            for dirname in ("src", "riftavyr_audit", "config"):
                if (ROOT / dirname).is_dir():
                    shutil.copytree(ROOT / dirname, source / dirname, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info", ".env", ".env.*", "runtime_data"))
            data = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
            for files in data["tool"]["setuptools"].get("data-files", {}).values():
                for name in files:  # data files that are not part of this checkout are stubbed so the build can run
                    if not (source / name).exists():
                        (source / name).parent.mkdir(parents=True, exist_ok=True)
                        (source / name).touch()
            result = subprocess.run([sys.executable, "-m", "pip", "wheel", ".", "--no-deps", "--no-build-isolation", "--wheel-dir", "dist", "-q"],
                                    cwd=source, capture_output=True, text=True, timeout=600)
            self.assertEqual(result.returncode, 0, result.stderr[-800:])
            wheel = next((source / "dist").glob("*.whl"))
            names = set(zipfile.ZipFile(wheel).namelist())
            for required in ("frontend/monitor.py", "frontend/projection.py", "frontend/static/index.html", "frontend/static/js/main.js", "frontend/static/js/live-transport.js"):
                self.assertIn(required, names)
            self.assertFalse([n for n in names if n.startswith("frontend/fixtures/") or n.endswith("mock-stream.js") or n.startswith("secrets/")])
            self.assertTrue(any(n.endswith(".dist-info/entry_points.txt") for n in names))
            leftovers = [p for p in source.rglob("*.egg-info") if "build" not in p.relative_to(source).parts[:1]]
            self.assertEqual(leftovers, [])


class ReportArtifactTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bash"), "GitHub Actions report step uses Bash")
    def test_report_path_handles_local_and_installed_action(self):
        import yaml

        steps = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]
        resolve = next(step for step in steps if step.get("id") == "report_directory")
        upload = next(step for step in steps if step.get("name") == "Upload reports")
        self.assertEqual(resolve["shell"], "bash")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "checkout with spaces"
            reports = root / "output" / "example" / "reports"
            reports.mkdir(parents=True)
            for suffix in ("/.//", "/"):
                output = Path(tmp) / "step-output"
                output.write_text("", encoding="utf-8")
                env = {**os.environ, "GITHUB_OUTPUT": str(output), "GITHUB_ACTION_PATH": str(root) + suffix}
                subprocess.run(["bash", "-c", resolve["run"]], env=env, cwd=tmp, check=True)
                self.assertEqual(output.read_text(encoding="utf-8"), f"root={root}\n")
                self.assertEqual(
                    upload["with"]["path"],
                    "${{ steps.report_directory.outputs.root }}/output/*/reports/",
                )


if __name__ == "__main__":
    unittest.main()

import importlib.util
import io
import re
import tomllib
import unittest
import zipfile
from pathlib import Path

import _support  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "src" / "frontend"


def load_builder():
    spec = importlib.util.spec_from_file_location("build_native_package", ROOT / "scripts" / "build_native_package.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_wheel(tmp: Path, names, index=None) -> Path:
    path = tmp / "w.whl"
    required = [
        "browser/__init__.py", "qito/browser_transport.py", "ai_agent/__init__.py",
        "security_analyzer/core/installer/registry.py", "quiver_evolution/__init__.py",
        "security_analyzer/core/installer/reporting_runtime.py", "security_analyzer/core/installer/native_lock.py",
        "security_analyzer/utils/native_lock.py", "frontend/monitor.py", "frontend/recorded.py", "frontend/server.py",
        "frontend/projection.py", "frontend/static/index.html", "frontend/static/js/main.js",
        "quiver_local/__init__.py", "frontend/stage_results.py", "frontend/static/js/stage-results.js",
    ]
    with zipfile.ZipFile(path, "w") as z:
        for n in required:
            z.writestr(n, index if (n == "frontend/static/index.html" and index is not None) else "x")
        for n in names:
            z.writestr(n, "x")
    return path


class PackagingDeclarationTests(unittest.TestCase):
    def setUp(self):
        self.meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_frontend_is_packaged_with_static_assets(self):
        self.assertIn("frontend*", self.meta["tool"]["setuptools"]["packages"]["find"]["include"])
        self.assertIn("static/**/*", self.meta["tool"]["setuptools"]["package-data"]["frontend"])

    def test_demo_support_excluded(self):
        excluded = self.meta["tool"]["setuptools"]["exclude-package-data"]["frontend"]
        self.assertIn("fixtures/*", excluded)
        self.assertIn("static/js/mock-stream.js", excluded)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("prune src/frontend/fixtures", manifest)

    def test_entry_point_and_single_version_source(self):
        self.assertEqual(self.meta["project"]["scripts"]["quiver-frontend"], "frontend.server:main")
        self.assertIn("version", self.meta["project"])
        self.assertNotIn("version", (ROOT / "setup.cfg").read_text(encoding="utf-8").lower().split("[egg_info]")[0])

    def test_index_assets_exist_in_source(self):
        index = (FRONTEND / "static" / "index.html").read_text(encoding="utf-8")
        refs = re.findall(r'(?:src|href)="(/static/[^"?#]+)"', index)
        self.assertTrue(refs)
        for ref in refs:
            self.assertTrue((FRONTEND / ref[1:]).is_file(), ref)

    def test_no_new_runtime_dependency(self):
        deps = " ".join(self.meta["project"]["dependencies"]).lower()
        for name in ("uvicorn", "fastapi", "flask", "node"):
            self.assertNotIn(name, deps)


class WheelVerifierTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.builder = load_builder()

    def tearDown(self):
        self._tmp.cleanup()

    def test_accepts_complete_wheel(self):
        index = '<link href="/static/css/a.css"><script src="/static/js/main.js"></script>'
        wheel = make_wheel(self.tmp, ["frontend/static/css/a.css"], index)
        self.builder._verify_wheel(wheel)

    def test_rejects_missing_asset(self):
        wheel = make_wheel(self.tmp, [], '<link href="/static/css/missing.css">')
        with self.assertRaises(RuntimeError):
            self.builder._verify_wheel(wheel)

    def test_rejects_demo_fixture_and_mock(self):
        for bad in ("frontend/fixtures/demo_state.json", "frontend/static/js/mock-stream.js"):
            with self.assertRaises(RuntimeError):
                self.builder._verify_wheel(make_wheel(self.tmp, [bad], ""))

    def test_rejects_private_state(self):
        with self.assertRaises(RuntimeError):
            self.builder._verify_wheel(make_wheel(self.tmp, ["secrets/key"], ""))


if __name__ == "__main__":
    unittest.main()

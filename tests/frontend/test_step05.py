import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import _support  # noqa: F401

from frontend import config
from frontend.server import start_in_thread

JS_DIR = Path(__file__).resolve().parent / "js"
STATIC = config.STATIC_DIR
PACKAGE = config.PACKAGE_DIR
REPO = PACKAGE.parents[1]


@unittest.skipUnless(shutil.which("node"), "node is not installed; JS logic tests skipped (not required at runtime)")
class Step05JsTests(unittest.TestCase):
    def test_loader_contracts_sources_and_bounds(self):
        result = subprocess.run(["node", "--test", str(JS_DIR / "step05.test.mjs")], capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class Step05StaticTests(unittest.TestCase):
    def test_dynamic_imports_resolve_and_are_same_origin(self):
        pattern = re.compile(r'import\(\s*"([^"]+)"\s*\)')
        found = 0
        for path in (STATIC / "js").glob("*.js"):
            for spec in pattern.findall(path.read_text(encoding="utf-8")):
                found += 1
                self.assertTrue(spec.startswith("./"), f"{path.name}: {spec}")
                self.assertTrue((path.parent / spec).resolve().is_file(), f"{path.name} -> {spec}")
        self.assertGreaterEqual(found, 9)

    def test_no_eager_page_imports_in_entry_modules(self):
        for name in ("main.js", "pages.js"):
            text = (STATIC / "js" / name).read_text(encoding="utf-8")
            self.assertNotRegex(text, r'^import .* from "\./page-(?!loader)', name)

    def test_no_network_or_storage_beyond_display_preferences(self):
        banned = r"XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|indexedDB|document\.cookie|sessionStorage"
        for path in (STATIC / "js").glob("*.js"):
            self.assertNotRegex(path.read_text(encoding="utf-8"), banned, path.name)
        for path in (STATIC / "js").glob("*.js"):
            if path.name not in ("prefs.js", "theme-init.js"):
                self.assertNotIn("localStorage", path.read_text(encoding="utf-8"), path.name)

    def test_fetch_calls_target_only_local_api(self):
        for path in (STATIC / "js").glob("*.js"):
            for match in re.finditer(r"fetch\(([^,)]+)", path.read_text(encoding="utf-8")):
                self.assertNotRegex(match.group(1), r"https?:|//", f"{path.name}: {match.group(1)}")

    def test_frontend_does_not_import_project_packages(self):
        stdlib = {"__future__", "argparse", "base64", "contextlib", "dataclasses", "datetime", "hashlib", "http", "ipaddress", "json", "math", "os", "pathlib", "re", "socket", "sqlite3", "sys", "threading", "time", "typing", "urllib", "frontend"}
        # Only the read-only monitor and projection may import named display helpers; nothing else may reach into the project.
        allowed_project = {
            "monitor.py": {"security_analyzer.ui.sanitize", "security_analyzer.reporting.run_history"},
            "projection.py": {"security_analyzer.core.stage_registry", "security_analyzer.ui.sanitize"},
        }
        for path in PACKAGE.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for module in re.findall(r"^\s*(?:from|import)\s+([A-Za-z_][\w.]*)", text, re.M):
                if module in allowed_project.get(path.name, ()):
                    continue
                self.assertIn(module.split(".")[0], stdlib, f"{path.name}: {module}")

    def test_no_readme_and_no_root_packaging_files_in_frontend(self):
        names = {p.name.lower() for p in PACKAGE.rglob("*") if p.is_file()}
        self.assertNotIn("readme.md", names)
        for forbidden in ("package.json", "requirements.txt", "pyproject.toml", "setup.py", "manifest.in"):
            self.assertNotIn(forbidden, names)

    def test_every_packaged_asset_has_a_served_type(self):
        self.assertTrue((PACKAGE / "__init__.py").is_file())
        for path in list(STATIC.rglob("*")) + list(config.FIXTURE_DIR.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                self.assertIn(path.suffix.lower(), config.CONTENT_TYPES, path.name)

    def test_fixtures_are_labeled_demo_and_hold_no_secrets(self):
        for path in config.FIXTURE_DIR.glob("*.json"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?i)password\s*[:=]|api[_-]?key\s*[:=]|BEGIN [A-Z ]*PRIVATE KEY|Bearer\s+[A-Za-z0-9]{12,}", path.name)
        meta = json.loads(config.DEMO_FIXTURE.read_text(encoding="utf-8"))["meta"]
        self.assertEqual(meta["mode"], "demo")
        self.assertIn("Demo", meta["label"])


class Step05ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = start_in_thread(port=0)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def get(self, path, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def test_encoded_and_double_encoded_traversal_is_refused(self):
        for path in ("/static/%2e%2e/server.py", "/static/..%2fserver.py", "/static/%252e%252e/server.py", "/static/js/..%5c..%5cserver.py",
                     "/static/js/%00main.js", "/static/.%2e/config.py", "/static//etc/passwd", "/static/js/../../fixtures/demo_state.json"):
            resp, body = self.get(path)
            self.assertIn(resp.status, (400, 404), path)
            self.assertNotIn(b"PreviewHandler", body, path)

    def test_hidden_and_unlisted_types_are_not_served(self):
        for path in ("/static/js/", "/static/js", "/static/", "/static/.hidden", "/fixtures/demo_state.json", "/src/frontend/server.py"):
            resp, _ = self.get(path)
            self.assertEqual(resp.status, 404, path)

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlink_escaping_the_static_root_is_refused(self):
        outside = Path(tempfile.mkdtemp()) / "secret.js"
        outside.write_text("const secret = 1;", encoding="utf-8")
        link = STATIC / "js" / "zz_escape_test.js"
        try:
            link.symlink_to(outside)
            resp, body = self.get("/static/js/zz_escape_test.js")
            self.assertEqual(resp.status, 404)
            self.assertNotIn(b"secret", body)
        finally:
            link.unlink(missing_ok=True)
            outside.unlink(missing_ok=True)
            outside.parent.rmdir()

    def test_injected_and_oversized_file_ids_are_rejected(self):
        for file_id in ("..%2f..%2fetc%2fpasswd", "%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a" * 65, "x;rm", "id%00", ""):
            resp, body = self.get(f"/api/demo/files/{file_id}")
            self.assertIn(resp.status, (400, 404), file_id)
            self.assertNotIn(b"<script>", body)

    def test_very_long_url_and_odd_queries_do_not_crash_the_server(self):
        resp, _ = self.get("/static/" + "a" * 70000)
        self.assertIn(resp.status, (400, 404, 414))
        for path in ("/?mode=live", "/?mode=%3Cscript%3E", "/stages?q=" + "x" * 5000, "/findings?severity=%00"):
            resp, body = self.get(path)
            self.assertEqual(resp.status, 200, path)
            self.assertIn(b"<div id=\"root\">", body)
        resp, _ = self.get("/healthz")
        self.assertEqual(resp.status, 200)

    def test_every_static_asset_serves_with_a_matching_content_type(self):
        for path in STATIC.rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts:
                rel = path.relative_to(STATIC).as_posix()
                resp, body = self.get(f"/static/{rel}")
                self.assertEqual(resp.status, 200, rel)
                self.assertEqual(resp.getheader("Content-Type"), config.CONTENT_TYPES[path.suffix.lower()], rel)
                self.assertEqual(body, path.read_bytes(), rel)
                self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff", rel)


if __name__ == "__main__":
    unittest.main()

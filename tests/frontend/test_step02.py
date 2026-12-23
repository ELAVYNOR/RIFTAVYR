import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _support  # noqa: F401

from frontend import config, fileservice, server

JS_DIR = Path(__file__).resolve().parent / "js"
JS = config.STATIC_DIR / "js"


def _get(srv, path, host=None, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
    try:
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", host if host is not None else f"127.0.0.1:{srv.server_address[1]}")
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


@unittest.skipUnless(shutil.which("node"), "node is not installed; JS logic tests skipped (not required at runtime)")
class Step02JsTests(unittest.TestCase):
    def test_presentation_adapter_and_source_logic(self):
        result = subprocess.run(["node", "--test", str(JS_DIR / "step02.test.mjs")], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class PresentationWiringTests(unittest.TestCase):
    def read(self, name):
        return (JS / name).read_text(encoding="utf-8")

    def test_banner_and_pages_take_their_wording_from_the_mode(self):
        self.assertIn("presentation(meta?.mode)", self.read("components.js"))
        self.assertNotIn('h("strong", {}, "Demo")', self.read("components.js"))
        for name in ("page-dashboard.js", "page-stages.js", "page-history.js", "page-stage-detail.js", "page-files.js", "page-settings.js"):
            self.assertIn("presentation", self.read(name), name)
        for text in ("this demo run", "Overview of the demo run", "Demo files only", "safe demo previews", "downloads are demo excerpts"):
            for name in ("page-dashboard.js", "page-stages.js", "page-history.js", "page-stage-detail.js", "page-files.js"):
                self.assertNotIn(text, self.read(name), f"{text!r} hard-coded in {name}")

    def test_main_uses_shared_connection_labels_and_deferred_updates(self):
        main = self.read("main.js")
        self.assertIn("shellConnection(", main)
        self.assertNotIn("CONNECTION_LABEL", main)
        self.assertIn("document.hidden", main)
        self.assertIn("visibilitychange", main)
        self.assertIn("removeEventListener(\"visibilitychange\"", main)
        self.assertNotIn("CONNECTION_TEXT", self.read("page-logs.js"))

    def test_adapter_module_has_no_project_imports_or_network_access(self):
        for name in ("adapter.js", "presentation.js"):
            text = self.read(name)
            self.assertEqual(re.findall(r'from\s+"([^"]+)"', text) and [m for m in re.findall(r'from\s+"([^"]+)"', text) if not m.startswith("./")], [], name)
            self.assertNotRegex(text, r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|localStorage)\b", name)


class ServerHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.thread = server.start_in_thread(port=0)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(timeout=5)

    def test_validated_state_is_reused_until_the_fixture_changes(self):
        first = server.load_demo_state()
        first["meta"]["mode"] = "tampered"
        again = server.load_demo_state()
        self.assertEqual(again["meta"]["mode"], "demo")
        self.assertIsNot(again, first)
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "demo_state.json"
            copy.write_text(config.DEMO_FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
            with mock.patch.object(config, "DEMO_FIXTURE", copy):  # noqa: SIM117
                with mock.patch.object(server, "validate_demo_state", wraps=server.validate_demo_state) as loads:
                    server.load_demo_state()
                    server.load_demo_state()
                    self.assertEqual(loads.call_count, 1)
                    copy.write_text(copy.read_text(encoding="utf-8") + "\n", encoding="utf-8")
                    server.load_demo_state()
                    self.assertEqual(loads.call_count, 2)

    def test_invalid_fixture_is_never_cached_as_good(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "demo_state.json"
            bad.write_text(json.dumps({"meta": {"mode": "demo"}}), encoding="utf-8")
            with mock.patch.object(config, "DEMO_FIXTURE", bad):
                with self.assertRaises(ValueError):
                    server.load_demo_state()
                with self.assertRaises(ValueError):
                    server.load_demo_state()

    def test_file_store_is_reused_and_still_rejects_unknown_ids(self):
        store = fileservice.load_store()
        store.clear()
        self.assertTrue(fileservice.load_store())
        with mock.patch.object(fileservice, "_build_store", wraps=fileservice._build_store) as build:
            fileservice.load_store()
            self.assertEqual(build.call_count, 0)
        with self.assertRaises(fileservice.FileError) as ctx:
            fileservice.lookup(store, "no-such-file")
        self.assertEqual(ctx.exception.status, 404)

    def test_foreign_host_headers_are_refused(self):
        for host in ("evil.example", "127.0.0.1.evil.example", "localhost.evil.example:80", ""):
            status, _, _ = _get(self.srv, "/healthz", host=host)
            self.assertEqual(status, 421, host)
        self.assertEqual(_get(self.srv, "/healthz", host="localhost")[0], 200)

    def test_traversal_hidden_and_encoded_paths_are_refused(self):
        for path in ("/static/../server.py", "/static/%2e%2e/server.py", "/static/js/../../config.py", "/static/.hidden", "/static/js/%00.js", "/static//etc/passwd", "/static/js\\main.js"):
            self.assertIn(_get(self.srv, path)[0], (400, 404), path)

    def test_responses_carry_security_headers_and_no_external_loads(self):
        status, headers, body = _get(self.srv, "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotRegex(body.decode("utf-8"), r"https?://")

    def test_only_read_methods_are_allowed(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            status, headers, _ = _get(self.srv, "/api/demo/state", method=method)
            self.assertEqual(status, 405, method)
            self.assertEqual(headers.get("Allow"), "GET, HEAD")

    def test_a_symlink_inside_static_cannot_reach_outside_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            static, outside = Path(tmp) / "static", Path(tmp) / "outside.js"
            static.mkdir()
            outside.write_text("secret", encoding="utf-8")
            try:
                os.symlink(outside, static / "link.js")
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not available here")
            with mock.patch.object(config, "STATIC_DIR", static):
                status, _, body = _get(self.srv, "/static/link.js")
            self.assertEqual(status, 404)
            self.assertNotIn(b"secret", body)

    def test_html_report_is_sandboxed_and_downloads_are_octet_streams(self):
        state = server.load_demo_state()
        store = fileservice.load_store()
        html_ids = [f["id"] for f in state["files"] if store[f["id"]].mime == "text/html" and store[f["id"]].data is not None]
        self.assertTrue(html_ids)
        status, headers, _ = _get(self.srv, f"/api/demo/files/{html_ids[0]}/raw")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Security-Policy"].startswith("sandbox;"))
        status, headers, _ = _get(self.srv, f"/api/demo/files/{html_ids[0]}/download")
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertIn("attachment", headers["Content-Disposition"])


if __name__ == "__main__":
    unittest.main()

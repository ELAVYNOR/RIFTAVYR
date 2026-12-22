import base64
import copy
import http.client
import json
import re
import shutil
import subprocess
import unittest

import _support  # noqa: F401

from frontend import config, contracts, fileservice
from frontend.server import start_in_thread

JS = config.STATIC_DIR / "js"


def state() -> dict:
    return json.loads(config.DEMO_FIXTURE.read_text(encoding="utf-8"))


def content() -> dict:
    return json.loads(config.DEMO_FILES.read_text(encoding="utf-8"))


class FileContractTests(unittest.TestCase):
    def test_fixtures_are_valid_and_cover_every_preview_state(self):
        s, c = state(), content()
        self.assertEqual(contracts.validate_demo_state(s), [])
        self.assertEqual(contracts.validate_demo_files(s, c), [])
        statuses = {f.get("status") for f in s["files"]}
        self.assertTrue({"available", "missing", "too_large"} <= statuses)
        mimes = {e["mime"] for e in c["files"].values()}
        for needed in ("application/json", "text/markdown", "text/csv", "text/plain", "text/html", "image/png", "application/octet-stream"):
            self.assertIn(needed, mimes)

    def test_path_like_file_ids_are_rejected(self):
        for bad in ("../etc/passwd", "a/b", "..", "o01/../o02", "%2e%2e", "", " o01", "o01\n", "x" * 80):
            broken = state()
            broken["files"][0]["id"] = bad
            self.assertTrue(contracts.validate_demo_state(broken), repr(bad))

    def test_unhashable_file_ids_are_reported_as_invalid(self):
        for bad in ([], {}):
            broken = state()
            broken["files"][0]["id"] = bad
            errors = contracts.validate_demo_state(broken)
            self.assertTrue(any("invalid id" in error for error in errors), repr(bad))

    def test_duplicate_ids_and_non_plain_names_are_rejected(self):
        dup = state(); dup["files"][1]["id"] = dup["files"][0]["id"]  # noqa: E702
        self.assertTrue(any("duplicated" in e for e in contracts.validate_demo_state(dup)))
        for name in ("../x.json", "a/b.txt", "a\\b.txt", ""):
            broken = state(); broken["files"][0]["name"] = name  # noqa: E702
            self.assertTrue(contracts.validate_demo_state(broken), repr(name))

    def test_directories_must_be_virtual_labels(self):
        for bad in ("/etc", "../x", "a//b", "A", "a/b/c/d/e", "C:\\x", "a b"):
            broken = state(); broken["files"][0]["dir"] = bad  # noqa: E702
            self.assertTrue(contracts.validate_demo_state(broken), repr(bad))
        ok = state(); ok["files"][0]["dir"] = "a/b/c"  # noqa: E702
        self.assertEqual(contracts.validate_demo_state(ok), [])

    def test_status_confirmation_and_report_references_are_checked(self):
        for mutate in (lambda d: d["files"][0].update(status="deleted"),
                       lambda d: d["findings"][0].update(confirmation="certain"),
                       lambda d: d["findings"][0].update(report="nope"),
                       lambda d: d["history"][0].update(reports=[{"label": "x", "file": "nope"}]),
                       lambda d: d["history"][0].update(reports="x"),
                       lambda d: d["history"][0].update(components=[{"id": "ghost", "status": "healthy"}])):
            broken = state(); mutate(broken)  # noqa: E702
            self.assertTrue(contracts.validate_demo_state(broken))

    def test_content_fixture_must_match_metadata(self):
        s = state()
        cases = {
            "orphan content": lambda c: c["files"].update({"zz": {"mime": "text/plain", "encoding": "text", "content": "x"}}),
            "bad mime": lambda c: c["files"]["o01"].update(mime="application/x-evil"),
            "bad encoding": lambda c: c["files"]["o01"].update(encoding="hex"),
            "non-string": lambda c: c["files"]["o01"].update(content=5),
            "missing content": lambda c: c["files"].pop("o01"),
            "bad key": lambda c: c["files"].update({"../x": {"mime": "text/plain", "encoding": "text", "content": "x"}}),
        }
        for name, mutate in cases.items():
            c = copy.deepcopy(content()); mutate(c)  # noqa: E702
            self.assertTrue(contracts.validate_demo_files(s, c), name)
        self.assertTrue(contracts.validate_demo_files(s, []))

    def test_run_detail_paths(self):
        self.assertTrue(contracts.is_app_route("/run-history/demo-run-0003"))
        self.assertTrue(contracts.is_run_detail_path("/run-history/demo-run-0003/"))
        for bad in ("/run-history/a/b", "/run-history/%2e%2e", "/run-history/-x", "/run-history/" + "a" * 65, "/stages/../run-history"):
            self.assertFalse(contracts.is_run_detail_path(bad), bad)


class FileServiceTests(unittest.TestCase):
    def test_lookup_and_payloads(self):
        store = fileservice.load_store()
        self.assertEqual(fileservice.preview_payload(fileservice.lookup(store, "o01"))["encoding"], "text")
        self.assertEqual(fileservice.preview_payload(fileservice.lookup(store, "o06"))["encoding"], "html")
        self.assertEqual(fileservice.preview_payload(fileservice.lookup(store, "o08"))["encoding"], "base64")
        self.assertEqual(fileservice.preview_payload(fileservice.lookup(store, "o12"))["encoding"], "binary")
        for fid, status, reason in (("o10", 404, "missing"), ("o11", 413, "too_large"), ("nope", 404, "unknown_file"), ("../x", 400, "invalid_id"), (None, 400, "invalid_id")):
            with self.assertRaises(fileservice.FileError) as ctx:
                fileservice.lookup(store, fid)
            self.assertEqual((ctx.exception.status, ctx.exception.reason), (status, reason))

    def test_text_previews_are_bounded(self):
        record = fileservice.FileRecord({"id": "big", "name": "big.txt", "type": "text"}, "text/plain", "text", b"a" * (config.MAX_PREVIEW_BYTES + 500))
        payload = fileservice.preview_payload(record)
        self.assertTrue(payload["truncated"])
        self.assertEqual(len(payload["content"]), config.MAX_PREVIEW_BYTES)
        image = fileservice.FileRecord({"id": "img", "name": "i.png", "type": "image"}, "image/png", "base64", b"0" * (config.MAX_IMAGE_BYTES + 1))
        with self.assertRaises(fileservice.FileError):
            fileservice.preview_payload(image)

    def test_download_names_are_sanitised_and_html_is_never_served_as_html(self):
        self.assertEqual(fileservice.safe_filename('a"b\r\nc/../d.txt'), "a_b_c_.._d.txt")
        self.assertEqual(fileservice.safe_filename("..."), "download")
        self.assertLessEqual(len(fileservice.safe_filename("x" * 300)), 80)
        body, mime, headers = fileservice.download_headers(fileservice.lookup(fileservice.load_store(), "o06"))
        self.assertEqual(mime, "application/octet-stream")
        self.assertTrue(headers["Content-Disposition"].startswith("attachment;"))
        self.assertIn(b"<script>", body)  # the bytes are served untouched, but only as a download


class FileApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = start_in_thread(port=0)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join(timeout=5)  # noqa: E702

    def req(self, path, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path)
        res = conn.getresponse()
        body = res.read()
        headers = {k.lower(): v for k, v in res.getheaders()}
        conn.close()
        return res.status, headers, body

    def test_preview_json_for_each_kind(self):
        for fid, enc in (("o01", "text"), ("o07", "text"), ("o13", "text"), ("o08", "base64"), ("o06", "html"), ("o12", "binary")):
            status, headers, body = self.req(f"/api/demo/files/{fid}")
            self.assertEqual(status, 200, fid)
            self.assertEqual(headers["content-type"].split(";")[0], "application/json")
            self.assertEqual(json.loads(body)["encoding"], enc)
            self.assertEqual(headers["x-content-type-options"], "nosniff")
        payload = json.loads(self.req("/api/demo/files/o08")[2])
        self.assertTrue(base64.b64decode(payload["content"]).startswith(b"\x89PNG"))
        self.assertEqual(json.loads(self.req("/api/demo/files/o06")[2])["raw_url"], "/api/demo/files/o06/raw")

    def test_unavailable_artifacts_report_honest_status_codes(self):
        for fid, code, reason in (("o10", 404, "missing"), ("o11", 413, "too_large"), ("nope", 404, "unknown_file")):
            for suffix in ("", "/download"):
                status, _, body = self.req(f"/api/demo/files/{fid}{suffix}")
                self.assertEqual(status, code, fid + suffix)
                self.assertEqual(json.loads(body)["reason"], reason)

    def test_malicious_ids_and_paths_never_reach_the_filesystem(self):
        paths = ["/api/demo/files/../../etc/passwd", "/api/demo/files/..%2f..%2fetc%2fpasswd", "/api/demo/files/%2e%2e/%2e%2e/etc/passwd",
                 "/api/demo/files/o01/../../../etc/passwd", "/api/demo/files/o01%00.json", "/api/demo/files/C:%5CWindows%5Cwin.ini",
                 "/api/demo/files/", "/api/demo/files//download", "/api/demo/files/o01/download/x", "/api/demo/files/o01/other",
                 "/api/demo/files/%2fetc%2fpasswd", "/api/demo/files/" + "a" * 100, "/api/demo/files/o01;x", "/api/demo/files/o01%0d%0aX:1"]
        for path in paths:
            status, _, body = self.req(path)
            self.assertIn(status, (400, 404), path)
            self.assertNotIn(b"root:", body)

    def test_download_is_an_attachment_with_safe_headers(self):
        status, headers, body = self.req("/api/demo/files/o07/download")
        self.assertEqual(status, 200)
        self.assertRegex(headers["content-disposition"], r'^attachment; filename="[A-Za-z0-9._-]+"$')
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertTrue(body.startswith(b"host,classification"))
        self.assertEqual(int(headers["content-length"]), len(body))
        status, headers, _ = self.req("/api/demo/files/o06/download")
        self.assertEqual(headers["content-type"], "application/octet-stream")

    def test_html_preview_is_sandboxed_and_only_for_html(self):
        status, headers, body = self.req("/api/demo/files/o06/raw")
        self.assertEqual(status, 200)
        csp = headers["content-security-policy"]
        self.assertTrue(csp.startswith("sandbox;"))
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("script-src", csp)
        self.assertEqual(headers["x-frame-options"], "SAMEORIGIN")
        self.assertEqual(len([k for k in headers if k == "content-security-policy"]), 1)
        self.assertIn(b"<script>", body)  # present on purpose: the sandbox is what keeps it inert
        self.assertEqual(self.req("/api/demo/files/o01/raw")[0], 404)

    def test_head_works_and_other_methods_are_refused(self):
        status, headers, body = self.req("/api/demo/files/o01", "HEAD")
        self.assertEqual((status, body), (200, b""))
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            self.assertEqual(self.req("/api/demo/files/o01", method)[0], 405, method)

    def test_other_pages_keep_default_headers_and_run_detail_serves_the_app(self):
        status, headers, body = self.req("/api/demo/state")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertTrue(headers["content-security-policy"].startswith("default-src 'self'"))
        for path in ("/run-history/demo-run-0003", "/run-history/demo-run-0003/", "/output-files?folder=browser%2Fcaptures"):
            self.assertEqual(self.req(path)[0], 200, path)
        self.assertEqual(self.req("/run-history/a/b")[0], 404)
        self.assertEqual(self.req("/static/css/explorer.css")[0], 200)
        self.assertEqual(self.req("/static/js/page-logs.js")[0], 200)


NEW_MODULES = ("files-model.js", "preview.js", "logs-logic.js", "live-state.js", "mock-stream.js", "findings-logic.js",
               "page-files.js", "page-logs.js", "page-findings.js", "page-history.js", "page-settings.js")


class ExplorerSourceBoundaryTests(unittest.TestCase):
    def read(self, name):
        return (JS / name).read_text(encoding="utf-8")

    def test_no_dynamic_markup_code_execution_or_external_loads(self):
        for name in NEW_MODULES:
            source = self.read(name)
            self.assertNotRegex(source, r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|srcdoc|setAttribute\(\s*[\"']style", name)
            self.assertNotRegex(source, r"https?://|WebSocket|EventSource|XMLHttpRequest|sendBeacon|importScripts", name)

    def test_only_the_data_service_fetches_and_only_by_validated_ids(self):
        for name in NEW_MODULES + ("page-component.js", "component-model.js"):
            self.assertNotRegex(self.read(name), r"\bfetch\(", name)
        source = self.read("datasource.js")
        self.assertEqual(len(re.findall(r"\bfetch\(", source)), 2)
        self.assertIn("isSafeFileId(id)", source)
        self.assertNotRegex(source, r"method\s*:\s*[\"'](POST|PUT|DELETE|PATCH)")

    def test_html_preview_frame_is_sandboxed_without_permissions(self):
        source = self.read("page-files.js")
        self.assertIn('sandbox: ""', source)
        self.assertNotRegex(source, r"allow-(scripts|same-origin|forms|popups|top-navigation)")
        self.assertIn('referrerpolicy: "no-referrer"', source)

    def test_stream_code_has_no_transport_and_no_controls_for_real_runs(self):
        for name in ("live-state.js", "mock-stream.js", "page-logs.js"):
            self.assertNotRegex(self.read(name), r"fetch\(|EventSource|WebSocket|navigator\.sendBeacon", name)
        logs = self.read("page-logs.js")
        for verb in ("Start run", "Stop run", "Cancel run", "Retry", "Approve", "Kill", "Execute"):
            self.assertNotIn(f'label: "{verb}', logs)
        self.assertIn("Simulation only", logs)
        self.assertIn("never a real run", logs)

    def test_timers_and_listeners_are_released(self):
        logs = self.read("page-logs.js")
        self.assertIn("removeEventListener", logs)
        self.assertNotRegex(logs, r"setInterval|setTimeout")
        self.assertIn("onCleanup", logs)
        main = self.read("main.js")
        self.assertIn("pagehide", main)
        self.assertIn("disposeLive", main)
        self.assertIn("clearTimeout(remountTimer)", main)

    def test_pages_are_registered_and_stylesheet_linked(self):
        pages = self.read("pages.js")
        for name in ("outputFilesPage", "findingsPage", "liveLogsPage", "runHistoryPage", "runDetailPage", "settingsPage"):
            self.assertIn(name, pages)
        self.assertIn('"run-detail": () => import("./page-history.js").then((m) => m.runDetailPage)', pages)
        self.assertIn("/static/css/explorer.css", config.INDEX_FILE.read_text(encoding="utf-8"))

    def test_mock_labelling_is_present(self):
        self.assertIn("Mock preview", self.read("page-files.js"))
        self.assertIn("Mock stream", self.read("page-logs.js"))
        self.assertIn("Live transport is not connected", self.read("page-settings.js"))


CHROME = next((shutil.which(n) for n in ("google-chrome", "chromium", "chromium-browser", "chrome") if shutil.which(n)), None)


@unittest.skipUnless(CHROME, "no Chromium-based browser found; browser explorer tests skipped")
class ExplorerBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = start_in_thread(port=0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join(timeout=5)  # noqa: E702

    def dom(self, path, size="1280,1400"):
        import os
        args = [CHROME, "--headless=new", "--disable-gpu", f"--window-size={size}", "--virtual-time-budget=5000", "--dump-dom", self.base + path]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            args.insert(1, "--no-sandbox")
        result = subprocess.run(args, capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stderr[-500:])
        return result.stdout

    def test_every_page_renders(self):
        expect = {"/output-files": "Output Files", "/findings": "Unconfirmed", "/live-logs": "Mock stream", "/run-history": "demo-run-0003",
                  "/run-history/demo-run-0003": "Previous run", "/settings": "Rows per page"}
        for path, needle in expect.items():
            html = self.dom(path)
            self.assertIn(needle, html, path)
            self.assertNotIn("page failed to render", html, path)

    def test_folder_and_filters_apply_from_the_url(self):
        html = self.dom("/output-files?folder=browser%2Fcaptures&status=missing")
        self.assertIn("demo-archive.zip", html)
        self.assertNotIn("demo-summary.json", html)

    def test_finding_filter_from_the_url(self):
        html = self.dom("/findings?confirmation=unknown")
        self.assertIn("Showing 1\u20131 of 1", html)


if __name__ == "__main__":
    unittest.main()

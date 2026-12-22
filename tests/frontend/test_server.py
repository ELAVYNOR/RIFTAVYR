import http.client
import json
import unittest

import _support  # noqa: F401

from frontend import config
from frontend.contracts import ROUTES
from frontend.server import PreviewServer, start_in_thread


class PreviewServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = start_in_thread(port=0)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def request(self, method, path, host=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        if host is not None:
            hdrs["Host"] = host
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def test_binds_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        for host in ("0.0.0.0", "192.168.1.5", "example.com", ""):  # noqa: S104
            with self.assertRaises(ValueError):
                PreviewServer(host, 0)

    def test_every_route_serves_index(self):
        for route in ROUTES:
            for path in (route.path, route.path + "/" if route.path != "/" else "/"):
                resp, body = self.request("GET", path)
                self.assertEqual(resp.status, 200, path)
                self.assertIn("text/html", resp.getheader("Content-Type"))
                self.assertIn(b'type="module"', body)

    def test_stage_detail_routes_serve_index(self):
        for path in ("/stages/s01", "/stages/s01/", "/stages/unknown-id", "/stages?status=failed", "/stages/s01?x=1"):
            resp, body = self.request("GET", path)
            self.assertEqual(resp.status, 200, path)
            self.assertIn(b'type="module"', body)

    def test_unknown_routes_404(self):
        for path in ("/nope", "/stages/a/b", "/stages/-bad", "/stages/%2e%2e", "/api/unknown", "/index.html", "/static", "/static/"):
            resp, _ = self.request("GET", path)
            self.assertEqual(resp.status, 404, path)

    def test_static_assets_and_types(self):
        cases = {
            "/static/css/tokens.css": "text/css",
            "/static/js/main.js": "text/javascript",
            "/static/img/mark.svg": "image/svg+xml",
        }
        for path, ctype in cases.items():
            resp, body = self.request("GET", path)
            self.assertEqual(resp.status, 200, path)
            self.assertTrue(resp.getheader("Content-Type").startswith(ctype))
            self.assertTrue(body)

    def test_no_directory_listing_or_traversal(self):
        bad = [
            "/static/js", "/static/js/", "/static/../server.py", "/static/%2e%2e/server.py",
            "/static/%2e%2e%2fserver.py", "/static/js/..%5c..%5cserver.py", "/static/.hidden",
            "/static/js/%00main.js", "/static//etc/passwd", "/static/fixtures/demo_state.json",
        ]
        for path in bad:
            resp, body = self.request("GET", path)
            self.assertIn(resp.status, (400, 404), path)
            self.assertNotIn(b"PreviewHandler", body)

    def test_demo_api_and_health(self):
        resp, body = self.request("GET", "/api/demo/state")
        self.assertEqual(resp.status, 200)
        data = json.loads(body)
        self.assertEqual(data["meta"]["mode"], "demo")
        resp, body = self.request("GET", "/healthz")
        self.assertEqual(json.loads(body), {"status": "ok", "mode": "preview"})

    def test_only_get_and_head(self):
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            resp, _ = self.request(method, "/")
            self.assertEqual(resp.status, 405, method)
            self.assertEqual(resp.getheader("Allow"), "GET, HEAD")
        resp, body = self.request("HEAD", "/")
        self.assertEqual(resp.status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(resp.getheader("Content-Length")), 0)

    def test_security_headers(self):
        resp, _ = self.request("GET", "/")
        for key in config.SECURITY_HEADERS:
            self.assertIsNotNone(resp.getheader(key), key)
        self.assertIn("default-src 'self'", resp.getheader("Content-Security-Policy"))
        self.assertNotIn("Python", resp.getheader("Server") or "")

    def test_rejects_foreign_host_header(self):
        for host in ("evil.example", "evil.example:80", "10.0.0.1"):
            resp, _ = self.request("GET", "/", host=host)
            self.assertEqual(resp.status, 421, host)
        resp, _ = self.request("GET", "/", host=f"localhost:{self.port}")
        self.assertEqual(resp.status, 200)

    def test_malformed_requests(self):
        resp, _ = self.request("GET", "/static/js/main.js?x=" + "a" * 500)
        self.assertEqual(resp.status, 200)
        resp, _ = self.request("GET", "/%ZZ")
        self.assertEqual(resp.status, 404)
        resp, _ = self.request("GET", "/\\evil")
        self.assertIn(resp.status, (400, 404))


if __name__ == "__main__":
    unittest.main()

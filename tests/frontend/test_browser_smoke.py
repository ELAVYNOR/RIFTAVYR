import re
import unittest

import _support  # noqa: F401
from _browser import dump_dom, probe

from frontend.server import start_in_thread

CHROME, UNAVAILABLE_REASON = probe()


# An unusable browser is reported as a skip with the exact reason. A usable browser that renders wrongly fails.
@unittest.skipUnless(CHROME, f"browser environment unavailable: {UNAVAILABLE_REASON}")
class BrowserSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = start_in_thread(port=0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def dom(self, path, size="1280,900"):
        code, out, err = dump_dom(CHROME, self.base + path, size)
        self.assertEqual(code, 0, err[-500:])
        return out

    def test_dashboard_renders_derived_figures(self):
        html = self.dom("/")
        self.assertIn(">Dashboard</h1>", html)
        self.assertIn("demo-run-0004", html)
        self.assertEqual(len(re.findall(r'class="pipe__item"', html)), 11)
        self.assertIn('href="/stages?status=failed"', html)
        self.assertIn("Unavailable", html)
        self.assertNotIn("page failed to render", html)

    def test_demo_mode_is_labelled_as_demo(self):
        html = self.dom("/")
        self.assertIn('class="demo-banner"', html)
        self.assertIn("RIFTAVYR Monitor (Demo)", html)
        self.assertIn("Overview of the demo run", html)

    def test_live_mode_is_disconnected_and_never_shows_demo_data(self):
        html = self.dom("/?mode=live")
        self.assertIn("Live data could not be loaded", html)
        self.assertIn("not connected", html)
        self.assertNotIn("demo-run-0004", html)
        self.assertNotIn('class="demo-banner"', html)

    def test_stages_query_filter_applies(self):
        html = self.dom("/stages?status=failed")
        self.assertIn("Showing 1\u20131 of 1 (filtered from 11)", html)
        self.assertIn("Header baseline check", html)
        self.assertNotIn("Scope intake", html)

    def test_stage_detail_and_unknown_stage(self):
        html = self.dom("/stages/s11")
        self.assertIn(">Header baseline check</h1>", html)
        self.assertIn("Synthetic check exceeded its demo time limit.", html)
        self.assertIn("Failed: The stage stopped with a recorded error", html)
        self.assertIn("Stage not found", self.dom("/stages/does-not-exist"))

    def test_every_route_renders_on_desktop_and_narrow_screens(self):
        paths = ("/", "/stages", "/stages/s05", "/security-analyzer", "/riftavyr-evolution", "/qito", "/ai-agent", "/browser",
                 "/findings", "/output-files", "/live-logs", "/run-history", "/settings")
        for size in ("1280,900", "390,800"):
            for path in paths:
                html = self.dom(path, size=size)
                self.assertIn('id="page-title"', html, f"{path} at {size}")
                self.assertNotIn("page failed to render", html, f"{path} at {size}")
                self.assertNotIn("could not be loaded", html, f"{path} at {size}")


if __name__ == "__main__":
    unittest.main()

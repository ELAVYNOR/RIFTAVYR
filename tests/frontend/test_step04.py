"""Step 04: the integrated monitor shows only real summaries, and test-only demo support is not production."""
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

import _browser
import _support  # noqa: F401
from test_live_integration import Fixture

from frontend import config, server
from frontend.monitor import MonitorService, ReportStore

JS = Path(config.STATIC_DIR) / "js"
CHROME, WHY = _browser.probe()
ROUTES = ("/", "/stages", "/stages/s_part", "/security-analyzer", "/riftavyr-evolution", "/qito", "/ai-agent", "/browser",
          "/findings", "/output-files", "/live-logs", "/run-history", "/settings")


class StaticBoundaryTests(unittest.TestCase):
    def test_simulator_is_never_loaded_by_the_production_page(self):
        main = (JS / "main.js").read_text(encoding="utf-8")
        self.assertNotRegex(main, r"^import .*mock-stream", re.M)
        self.assertIn('await import("./mock-stream.js")', main)
        self.assertLess(main.index('source.mode === "demo"'), main.index('await import("./mock-stream.js")'))

    def test_packaging_excludes_demo_support_and_ships_the_frontend(self):
        root = Path(__file__).resolve().parents[2]
        pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('frontend = ["static/*", "static/**/*"]', pyproject)
        self.assertIn('frontend = ["fixtures/*", "static/js/mock-stream.js"]', pyproject)
        manifest = (root / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("prune src/frontend/fixtures", manifest)
        self.assertIn("exclude src/frontend/static/js/mock-stream.js", manifest)
        self.assertIn("egg_base = build/egg-info", (root / "setup.cfg").read_text(encoding="utf-8"))
        self.assertIn('"build", "egg-info"', (root / "setup.py").read_text(encoding="utf-8"))

    def test_preview_entry_point_refuses_honestly_without_fixtures(self):
        with mock.patch.object(config, "DEMO_FIXTURE", Path("/nonexistent/demo_state.json")), mock.patch.object(sys, "stderr") as err:
            self.assertEqual(server.main(["--port", "0"]), 2)
        self.assertIn("source checkout", "".join(call.args[0] for call in err.write.call_args_list))


@unittest.skipUnless(CHROME, f"no usable browser: {WHY}")
class IntegratedBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = Fixture()
        (cls.fixture.scan_dir / "reports" / "security_report.json").write_text('{"findings": []}', encoding="utf-8")
        cls.service = MonitorService()
        cls.service.attach(cls.fixture.orchestrator)
        cls.base = cls.service.start("127.0.0.1", 0)

    @classmethod
    def tearDownClass(cls):
        cls.service.stop(drain_seconds=0)
        cls.fixture.close()

    def dom(self, path, size="1280,900"):
        code, out, err = _browser.dump_dom(CHROME, self.base + path, size)
        self.assertEqual(code, 0, err[-400:])
        return out

    def test_every_route_renders_real_state_without_demo_or_simulation(self):
        for size in ("1280,900", "420,900"):
            for path in ROUTES:
                html = self.dom(path, size)
                self.assertNotIn("page failed to render", html, path)
                self.assertNotIn("could not be loaded", html, path)
                self.assertNotIn('class="demo-banner"', html, path)
                self.assertNotRegex(html, r"(?i)simulation only|mock stream|demo run|demo data|\(demo\)", path)

    def test_stage_statuses_come_from_the_run_not_from_fixtures(self):
        html = self.dom("/stages")
        for title in ("Preflight", "Mapping", "Analysis", "Optional", "Verify", "Report"):
            self.assertIn(title, html)
        self.assertNotIn("Scope intake", html)
        self.assertNotIn("demo-run-0004", self.dom("/"))
        self.assertIn("scan-one", self.dom("/"))

    def test_report_preview_and_unknown_file(self):
        rid = ReportStore.report_id("security_report.json")
        self.assertIn("findings", self.dom(f"/api/live/files/{rid}"))
        self.assertIn("Not Found", self.dom("/api/live/files/r-0000000000000000"))
        self.assertIn("Not Found", self.dom("/api/demo/state"))

    def test_reports_remain_after_the_service_closes(self):
        fx = Fixture("scan-two")
        try:
            (fx.scan_dir / "reports" / "a.md").write_text("# kept", encoding="utf-8")
            service = MonitorService()
            service.attach(fx.orchestrator)
            service.start("127.0.0.1", 0)
            service.finish(0)
            service.stop(drain_seconds=0)
            self.assertEqual([row["name"] for row in ReportStore(fx.scan_dir).listing()], ["a.md"])
        finally:
            fx.close()


if __name__ == "__main__":
    unittest.main()

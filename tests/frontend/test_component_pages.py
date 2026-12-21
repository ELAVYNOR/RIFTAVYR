import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import _support  # noqa: F401
from frontend import config, contracts
from frontend.server import load_demo_state, start_in_thread

JS = config.STATIC_DIR / "js"


def fixture() -> dict:
    return json.loads(config.DEMO_FIXTURE.read_text(encoding="utf-8"))


def component(state: dict, cid: str) -> dict:
    return next(c for c in state["components"] if c["id"] == cid)


class ComponentContractTests(unittest.TestCase):
    def test_demo_fixture_is_valid_and_every_component_has_detail(self):
        state = load_demo_state()
        self.assertEqual(contracts.validate_demo_state(state), [])
        self.assertEqual([c["id"] for c in state["components"]], list(contracts.COMPONENT_IDS))
        for row in state["components"]:
            for name in ("facts", "sections", "events", "reports"):
                self.assertTrue(row.get(name), f"{row['id']} missing {name}")

    def test_all_four_health_states_and_availabilities_are_exercised(self):
        statuses = {c["status"] for c in fixture()["components"]}
        self.assertTrue({"healthy", "degraded", "unavailable", "idle"} <= statuses)
        self.assertIn("unavailable", {c.get("availability") for c in fixture()["components"]})

    def test_references_point_at_existing_stages_and_files(self):
        state = fixture()
        stages = {s["id"] for s in state["stages"]}
        files = {f["id"] for f in state["files"]}
        for row in state["components"]:
            refs = [i["ref"] for s in row["sections"] for i in s.get("items", []) if i.get("ref")]
            refs += [{"type": "file", "id": r["file"]} for r in row["reports"] if r.get("file")]
            for ref in refs:
                self.assertIn(ref["id"], stages if ref["type"] == "stage" else files, f"{row['id']}: {ref}")

    def test_unavailable_metrics_are_null_not_zero(self):
        values = [m["value"] for c in fixture()["components"] for s in c["sections"] for m in s.get("metrics", [])]
        self.assertIn(None, values)
        self.assertIn(0, values)

    def test_invalid_detail_is_rejected(self):
        cases = {
            "availability": lambda c: c.update(availability="sideways"),
            "stale": lambda c: c.update(stale_after_s=0),
            "section kind": lambda c: c["sections"][0].update(kind="chart"),
            "metric value": lambda c: c["sections"][0]["metrics"][0].update(value=-1),
            "event level": lambda c: c["events"][0].update(level="fatal"),
            "error level": lambda c: c.update(errors=[{"level": "fatal", "message": "x"}]),
            "report status": lambda c: c["reports"][0].update(status="maybe"),
            "report file": lambda c: c["reports"][0].update(file="../x"),
            "facts type": lambda c: c.update(facts="nope"),
        }
        for name, mutate in cases.items():
            state = fixture()
            mutate(component(state, "security-analyzer"))
            self.assertTrue(contracts.validate_demo_state(state), name)

    def test_item_reference_must_be_well_formed(self):
        state = fixture()
        component(state, "ai-agent")["sections"][1]["items"][0]["ref"] = {"type": "url", "id": "x"}
        self.assertTrue(contracts.validate_demo_state(state))

    def test_malformed_nested_collections_and_references_are_reported(self):
        state = fixture()
        section = component(state, "security-analyzer")["sections"][0]
        section["metrics"] = {}
        section["items"] = {}
        ref = component(state, "quiver-evolution")["sections"][2]["items"][1]["ref"]
        ref["type"] = []

        errors = contracts.validate_demo_state(state)

        self.assertTrue(any("metrics must be a list" in error for error in errors))
        self.assertTrue(any("items must be a list" in error for error in errors))
        self.assertTrue(any("has an invalid item" in error for error in errors))

    def test_sensitive_keys_are_rejected_in_component_detail(self):
        for key in ("prompt", "reasoning", "token", "cookies", "session", "headers", "raw"):
            state = fixture()
            component(state, "qito")["sections"][0]["metrics"][0][key] = "x"
            errors = contracts.validate_demo_state(state)
            self.assertTrue(any("forbidden keys" in e for e in errors), key)

    def test_fixture_contains_no_secret_like_values(self):
        text = json.dumps(fixture()["components"])
        self.assertNotRegex(text, r"(?i)password|secret|api[_-]?key|bearer |BEGIN [A-Z ]*KEY|cookie|authorization")
        self.assertNotRegex(config.DEMO_FIXTURE.read_text(encoding="utf-8"), r"https?://")


class ComponentSourceBoundaryTests(unittest.TestCase):
    FILES = ("page-component.js", "component-model.js")

    def test_component_modules_have_no_network_control_or_storage(self):
        for name in self.FILES:
            source = (JS / name).read_text(encoding="utf-8")
            self.assertNotRegex(source, r"\bfetch\(|XMLHttpRequest|WebSocket|EventSource|localStorage|sessionStorage|method\s*:", name)
            self.assertNotRegex(source, r"innerHTML|outerHTML|insertAdjacentHTML|\beval\(|new Function", name)

    def test_component_page_has_no_action_controls(self):
        source = (JS / "page-component.js").read_text(encoding="utf-8")
        for verb in ("Start", "Stop", "Retry", "Restart", "Launch", "Approve", "Run now", "Interrupt", "Connect", "Execute"):
            self.assertNotRegex(source, rf'label:\s*"{verb}\b', verb)
        self.assertNotIn('type: "submit"', source)
        self.assertNotIn("<form", source)

    def test_no_import_of_project_packages(self):
        for path in config.PACKAGE_DIR.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"^\s*(from|import)\s+(security_analyzer|quiver_evolution|qito|ai_agent|browser)\b", path.name)

    def test_pages_module_routes_every_component_to_the_shared_page(self):
        pages = (JS / "pages.js").read_text(encoding="utf-8")
        self.assertIn('import("./page-component.js").then((m) => m.componentPage(id))', pages)
        self.assertIn("COMPONENT_ROUTE_IDS.map((id) => [id,", pages)
        ids = re.findall(r'id: "([a-z-]+)", path: "/[a-z-]+", label: "[^"]+", group: "Components"', (JS / "routes.js").read_text(encoding="utf-8"))
        self.assertEqual(ids, list(contracts.COMPONENT_IDS))

    def test_stylesheet_is_linked(self):
        self.assertIn("/static/css/component-pages.css", config.INDEX_FILE.read_text(encoding="utf-8"))


class ComponentServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = start_in_thread(port=0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def get(self, path):
        import urllib.request
        with urllib.request.urlopen(self.base + path, timeout=10) as response:
            return response.status, response.read()

    def test_component_routes_serve_the_app_shell_and_detail_is_in_the_api(self):
        for cid in contracts.COMPONENT_IDS:
            status, body = self.get("/" + cid)
            self.assertEqual(status, 200)
            self.assertIn(b'id="root"', body)
            self.assertEqual(self.get("/" + cid + "/")[0], 200)
        _, body = self.get("/api/demo/state")
        self.assertEqual(len(json.loads(body)["components"]), 5)
        self.assertEqual(self.get("/static/js/page-component.js")[0], 200)
        self.assertEqual(self.get("/static/css/component-pages.css")[0], 200)


CHROME = next((shutil.which(n) for n in ("google-chrome", "chromium", "chromium-browser", "chrome") if shutil.which(n)), None)


@unittest.skipUnless(CHROME, "no Chromium-based browser found; browser component tests skipped")
class ComponentBrowserTests(unittest.TestCase):
    EXPECT = {
        "security-analyzer": ("Scope classifications", "Header baseline check"),
        "quiver-evolution": ("Integration status", "Connected (demo)"),
        "qito": ("This component is degraded.", "Demo local transport (configured)"),
        "ai-agent": ("This component is idle.", "demo-model-1"),
        "browser": ("This component is unavailable.", "Data may be stale."),
    }

    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = start_in_thread(port=0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def dom(self, path, size="1280,1400"):
        import os
        args = [CHROME, "--headless=new", "--disable-gpu", f"--window-size={size}", "--virtual-time-budget=5000", "--dump-dom", self.base + path]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            args.insert(1, "--no-sandbox")
        result = subprocess.run(args, capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stderr[-500:])
        return result.stdout

    def test_each_component_page_renders_common_layout_and_its_own_state(self):
        for cid, needles in self.EXPECT.items():
            for size in ("1280,1400", "390,900"):
                html = self.dom("/" + cid, size)
                self.assertIn('id="page-title"', html, cid)
                self.assertNotIn("page failed to render", html, cid)
                for common in ("Read-only monitoring", "Status metrics", "Recent events", "Reports and artifacts", "Errors and warnings", 'aria-label="Breadcrumb"'):
                    self.assertIn(common, html, f"{cid}: {common}")
                for needle in needles:
                    self.assertIn(needle, html, f"{cid}: {needle}")

    def test_unavailable_metric_differs_from_zero(self):
        html = self.dom("/browser")
        self.assertIn("Unavailable", html)
        self.assertIn("Active sessions", html)

    def test_event_level_filter_from_the_url_applies(self):
        html = self.dom("/qito?level=error")
        self.assertIn("Showing 1\u20131 of 1 (filtered from 4)", html)
        self.assertIn("Demo request req-demo-044 timed out.", html)
        self.assertNotIn("Demo batch 1 scored.", html)

    def test_linked_stage_and_navigation_exist(self):
        html = self.dom("/ai-agent")
        self.assertIn('href="/stages/s06"', html)
        self.assertIn('href="/browser"', html)
        self.assertIn('href="/qito"', html)
        self.assertIn('href="/"', html)


if __name__ == "__main__":
    unittest.main()

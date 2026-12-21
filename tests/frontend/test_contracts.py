import copy
import json
import re
import unittest

import _support  # noqa: F401

from frontend import config
from frontend.contracts import (
    COMPONENT_IDS,
    ROUTES,
    SCOPE_CLASSIFICATIONS,
    STAGE_STATUSES,
    is_app_route,
    is_stage_detail_path,
    normalize_path,
    validate_demo_state,
)
from frontend.server import load_demo_state


class ContractTests(unittest.TestCase):
    def test_required_navigation(self):
        labels = [r.label for r in ROUTES]
        self.assertEqual(labels, ["Dashboard", "Stages", "Security Analyzer", "RIFTAVYR Evolution", "Qito", "AI Agent", "Browser", "Findings", "Output Files", "Live Logs", "Run History", "Settings"])
        self.assertEqual(len({r.path for r in ROUTES}), len(ROUTES))

    def test_python_and_js_routes_match(self):
        source = (config.STATIC_DIR / "js" / "routes.js").read_text(encoding="utf-8")
        js = re.findall(r'id: "([^"]+)", path: "([^"]+)", label: "([^"]+)", group: "([^"]+)"', source)
        self.assertEqual(js, [(r.id, r.path, r.label, r.group) for r in ROUTES])

    def test_path_helpers(self):
        self.assertEqual(normalize_path("/stages/"), "/stages")
        self.assertEqual(normalize_path("/"), "/")
        self.assertTrue(is_app_route("/qito/"))
        self.assertFalse(is_app_route("/qito/x"))
        self.assertTrue(is_app_route("/stages/s01"))
        self.assertTrue(is_stage_detail_path("/stages/stage-1.a_b/"))
        for bad in ("/stages/a/b", "/stages/-x", "/stages/%2e%2e", "/stages/" + "a" * 65, "/qito/s01"):
            self.assertFalse(is_stage_detail_path(bad), bad)

    def test_fixture_valid_and_labelled_demo(self):
        data = load_demo_state()
        self.assertEqual(validate_demo_state(data), [])
        self.assertIn("Demo", data["meta"]["label"])
        self.assertEqual({c["id"] for c in data["components"]}, set(COMPONENT_IDS))
        self.assertNotIn("password", json.dumps(data).lower())

    def test_validator_reports_malformed_input(self):
        data = load_demo_state()
        self.assertTrue(validate_demo_state(None))
        self.assertTrue(validate_demo_state([]))
        broken = copy.deepcopy(data)
        broken["stages"][0]["status"] = "exploded"
        broken["stages"][1]["progress"] = 400
        del broken["logs"]
        broken["meta"]["mode"] = "live"
        errors = validate_demo_state(broken)
        self.assertGreaterEqual(len(errors), 4)
        broken = copy.deepcopy(data)
        broken["findings"][0] = "nope"
        self.assertTrue(validate_demo_state(broken))

    def test_stage_count_not_hardcoded(self):
        data = load_demo_state()
        data["stages"] = data["stages"][:3]
        self.assertEqual(validate_demo_state(data), [])

    def test_schema_2_fixture_details(self):
        data = load_demo_state()
        self.assertEqual(data["meta"]["schema"], 2)
        statuses = {s["status"] for s in data["stages"]}
        self.assertEqual(statuses, set(STAGE_STATUSES) - {"partial"})  # partial is a terminal result only live data reports
        ids = [s["id"] for s in data["stages"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue({i["classification"] for i in data["scope"]["items"]} <= SCOPE_CLASSIFICATIONS)
        self.assertNotIn("queued", json.dumps(data["stages"]))

    def test_validator_rejects_bad_stage_data(self):
        base = load_demo_state()
        cases = {
            "duplicate id": lambda d: d["stages"].append(dict(d["stages"][0])),
            "bad progress": lambda d: d["stages"][0].update(progress={"done": 5, "total": 2}),
            "bad id": lambda d: d["stages"][0].update(id="../x"),
            "bad duration": lambda d: d["stages"][0].update(duration_s=-4),
            "bad issue": lambda d: d["stages"][0].update(issues=[{"level": "fatal", "message": "x"}]),
            "bad scope": lambda d: d["scope"]["items"][0].update(classification="maybe"),
            "old schema": lambda d: d["meta"].update(schema=1),
            "bad run status": lambda d: d["run"].update(status="exploded"),
        }
        for name, mutate in cases.items():
            broken = copy.deepcopy(base)
            mutate(broken)
            self.assertTrue(validate_demo_state(broken), name)

    def test_validator_reports_unhashable_and_non_finite_values(self):
        broken = load_demo_state()
        broken["stages"][0]["id"] = []
        broken["stages"][0]["status"] = []
        broken["stages"][1]["tasks"] = {}
        broken["stages"][2]["issues"] = [{"level": [], "message": "invalid"}]
        broken["stages"][3]["duration_s"] = float("inf")
        broken["stages"][4]["duration_s"] = 10**1000
        broken["run"]["status"] = []
        broken["components"][0]["status"] = []
        broken["findings"][0]["severity"] = []
        broken["logs"][0]["level"] = []
        broken["scope"]["items"][0]["classification"] = []

        errors = validate_demo_state(broken)

        self.assertGreaterEqual(len(errors), 10)

    def test_unknown_values_are_allowed_as_null(self):
        data = load_demo_state()
        data["stages"][0]["progress"] = None
        data["stages"][0]["duration_s"] = None
        del data["scope"]
        self.assertEqual(validate_demo_state(data), [])


if __name__ == "__main__":
    unittest.main()

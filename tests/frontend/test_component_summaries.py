import unittest

import _support  # noqa: F401

from frontend.projection import build_snapshot

DEFS = [{"id": "s1", "title": "S1", "phase": "p", "dependencies": ()}]


def snap(summaries, scan_id="run-1"):
    state = {"scan_id": scan_id, "stages": {"s1": {"status": "SUCCESS"}}, "component_summaries": summaries}
    return build_snapshot({"state": state, "definitions": DEFS, "scan_id": scan_id, "finished": False}, generated="2026-01-01T00:00:00.000Z")


def comp(s, cid):
    return next(c for c in s["components"] if c["id"] == cid)


class ComponentSummaryTests(unittest.TestCase):
    def test_absent_is_unavailable(self):
        s = snap(None)
        for cid in ("riftavyr-evolution", "qito", "ai-agent", "browser"):
            self.assertEqual(comp(s, cid)["availability"], "unavailable")
        self.assertEqual(comp(s, "security-analyzer")["availability"], "available")

    def test_valid_summary(self):
        s = snap({"qito": {"run_id": "run-1", "availability": "available", "status": "healthy", "summary": "Ready",
                           "metrics": [{"label": "Tests", "value": 0}, {"label": "Missing", "value": None}], "updated": "2026-01-01T00:00:00Z"}})
        c = comp(s, "qito")
        self.assertEqual((c["availability"], c["status"]), ("available", "healthy"))
        self.assertEqual(c["metrics"][0]["value"], 0)
        self.assertIsNone(c["metrics"][1]["value"])

    def test_stale_run_ignored(self):
        s = snap({"browser": {"run_id": "old", "availability": "available", "summary": "x"}})
        self.assertEqual(comp(s, "browser")["availability"], "unavailable")

    def test_malformed_ignored(self):
        s = snap({"qito": "bad", "ai-agent": {"run_id": "run-1", "availability": "bogus"}, "nope": {"run_id": "run-1"},
                  "browser": {"run_id": "run-1", "availability": "partial", "metrics": [{"label": "a", "value": True}, {"label": "", "value": 1}, 5, {"label": "n", "value": -3}]}})
        self.assertEqual(comp(s, "qito")["availability"], "unavailable")
        self.assertEqual(comp(s, "ai-agent")["availability"], "unavailable")
        b = comp(s, "browser")
        self.assertEqual(b["status"], "degraded")
        self.assertEqual([m["label"] for m in b["metrics"]], ["n"])
        self.assertIsNone(b["metrics"][0]["value"])
        self.assertEqual(len(s["components"]), 5)

    def test_secret_and_script_text(self):
        s = snap({"qito": {"run_id": "run-1", "availability": "available", "summary": "token=abc123 <script>x</script>"}})
        self.assertNotIn("abc123", comp(s, "qito")["summary"])

    def test_analyzer_not_overridden(self):
        s = snap({"security-analyzer": {"run_id": "run-1", "availability": "unavailable", "summary": "fake"}})
        self.assertEqual(comp(s, "security-analyzer")["summary"], "Derived from recorded stage results.")


if __name__ == "__main__":
    unittest.main()

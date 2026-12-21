import unittest

import _support  # noqa: F401

from frontend.projection import build_snapshot

DEFS = [{"id": "s1", "title": "S1", "phase": "p", "dependencies": ()}]


def snap(report):
    state = {"scan_id": "run-1", "stages": {"s1": {"status": "SUCCESS"}}}
    return build_snapshot({"state": state, "definitions": DEFS, "scan_id": "run-1", "finished": True, "report": report}, generated="2026-01-01T00:00:00.000Z")


class ResultsStateTests(unittest.TestCase):
    def test_no_report(self):
        s = snap(None)
        self.assertEqual(s["report_state"], {"status": "not_published", "findings": None, "invalid": 0})

    def test_zero_findings(self):
        self.assertEqual(snap({"findings": []})["report_state"], {"status": "published", "findings": 0, "invalid": 0})

    def test_invalid_entries(self):
        s = snap({"findings": [{"severity": "HIGH", "title": "A"}, {"severity": "nope", "title": "B"}, "x", {"severity": "LOW"}]})
        self.assertEqual(s["report_state"], {"status": "published", "findings": 1, "invalid": 3})
        self.assertEqual(len(s["findings"]), 1)

    def test_malformed_report(self):
        self.assertEqual(snap({"findings": "bad"})["report_state"]["status"], "not_published")

    def test_log_source_is_partial(self):
        ls = snap(None)["log_source"]
        self.assertFalse(ls["complete"])
        self.assertEqual(ls["kind"], "stage-derived")


if __name__ == "__main__":
    unittest.main()

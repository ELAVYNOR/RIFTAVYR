import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _support  # noqa: F401

from frontend import summaries
from frontend.projection import build_snapshot

DEFS = [{"id": "s1", "title": "S1", "phase": "p", "dependencies": ()}]


def make_db(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE ai_usage_events(scan_id TEXT, request_id TEXT, cost_usd REAL, input_tokens INTEGER, output_tokens INTEGER, cost_known INTEGER)")
    con.executemany("INSERT INTO ai_usage_events VALUES (?,?,?,?,?,?)", rows)
    con.commit()
    con.close()


class QitoProducerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.out = Path(self._tmp.name) / "output"
        self.scan = self.out / "run-1"
        self.scan.mkdir(parents=True)
        self.db = self.out / "state" / "ai_budget.sqlite3"
        patcher = mock.patch.dict(os.environ, {}, clear=False)
        patcher.start()
        os.environ.pop(summaries.QITO_DB_ENV, None)
        self.addCleanup(patcher.stop)

    def test_no_database_is_unpublished_and_nothing_is_created(self):
        self.assertIsNone(summaries.qito_summary(self.scan, "run-1"))
        self.assertFalse(self.db.parent.exists())

    def test_no_rows_for_run_is_unpublished(self):
        make_db(self.db, [("other", "r1", 1.0, 5, 5, 1)])
        self.assertIsNone(summaries.qito_summary(self.scan, "run-1"))

    def test_totals_for_this_run_only(self):
        make_db(self.db, [("run-1", "a", 0.5, 10, 4, 1), ("run-1", "b", 0.0, 6, 2, 0), ("other", "c", 9.0, 99, 99, 1)])
        s = summaries.qito_summary(self.scan, "run-1")
        values = {m["label"]: m["value"] for m in s["metrics"]}
        self.assertEqual((values["AI calls"], values["Input tokens"], values["Output tokens"]), (2, 16, 6))
        self.assertEqual(s["availability"], "partial")

    def test_snapshot_shows_summary_and_other_components_stay_unavailable(self):
        make_db(self.db, [("run-1", "a", 0.5, 10, 4, 1)])
        found = summaries.collect(self.scan, "run-1")
        state = {"scan_id": "run-1", "stages": {"s1": {"status": "SUCCESS"}}, "component_summaries": found}
        snap = build_snapshot({"state": state, "definitions": DEFS, "scan_id": "run-1", "finished": False}, generated="2026-01-01T00:00:00.000Z")
        by = {c["id"]: c for c in snap["components"]}
        self.assertEqual(by["qito"]["availability"], "available")
        for cid in ("riftavyr-evolution", "ai-agent", "browser"):
            self.assertEqual(by[cid]["availability"], "unavailable")

    def test_existing_recorded_summary_is_not_replaced(self):
        make_db(self.db, [("run-1", "a", 0.5, 10, 4, 1)])
        kept = {"qito": {"run_id": "run-1", "availability": "available"}}
        self.assertEqual(summaries.collect(self.scan, "run-1", kept)["qito"], kept["qito"])

    def test_invalid_scan_id_and_corrupt_database(self):
        self.db.parent.mkdir(parents=True)
        self.db.write_text("not sqlite", encoding="utf-8")
        self.assertIsNone(summaries.qito_summary(self.scan, "run-1"))
        self.assertIsNone(summaries.qito_summary(self.scan, "../x"))


if __name__ == "__main__":
    unittest.main()

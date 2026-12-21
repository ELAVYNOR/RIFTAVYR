import copy
import json
import shutil
import subprocess
import unittest
from pathlib import Path

import _support  # noqa: F401

from frontend import config
from frontend.contracts import validate_demo_state, validate_display_state

JS_DIR = Path(__file__).resolve().parent / "js"


def _state():
    return json.loads((config.PACKAGE_DIR / "fixtures" / "demo_state.json").read_text(encoding="utf-8"))


class Step01ContractTests(unittest.TestCase):
    def test_demo_and_live_marked_snapshots_share_one_contract(self):
        demo = _state()
        live = copy.deepcopy(demo)
        live["meta"]["mode"] = "live"
        self.assertEqual(validate_display_state(demo), [])
        self.assertEqual(validate_display_state(live), [])
        self.assertEqual(validate_demo_state(demo), [])
        self.assertTrue(validate_demo_state(live))

    def test_unknown_mode_and_malformed_rows_are_rejected(self):
        bad = _state()
        bad["meta"]["mode"] = "other"
        self.assertTrue(validate_display_state(bad))
        bad = _state()
        bad["stages"][0] = None
        self.assertTrue(validate_display_state(bad))


@unittest.skipUnless(shutil.which("node"), "node is not installed; JS logic tests skipped (not required at runtime)")
class Step01JsTests(unittest.TestCase):
    def test_step01_regressions(self):
        result = subprocess.run(["node", "--test", str(JS_DIR / "step01.test.mjs")], capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

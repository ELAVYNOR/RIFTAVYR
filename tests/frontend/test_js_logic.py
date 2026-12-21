import shutil
import subprocess
import unittest
from pathlib import Path

import _support  # noqa: F401

JS_DIR = Path(__file__).resolve().parent / "js"


@unittest.skipUnless(shutil.which("node"), "node is not installed; JS logic tests skipped (not required at runtime)")
class JsLogicTests(unittest.TestCase):
    def test_model_table_and_route_logic(self):
        result = subprocess.run(["node", "--test", str(JS_DIR / "model.test.mjs")], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_explorer_live_stream_and_preview_logic(self):
        result = subprocess.run(["node", "--test", str(JS_DIR / "explorer.test.mjs")], capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_component_page_logic(self):
        result = subprocess.run(["node", "--test", str(JS_DIR / "component.test.mjs")], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

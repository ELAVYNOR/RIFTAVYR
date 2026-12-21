"""Offline tests for the native platform compatibility layer."""
from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "_riftavyr_native_lock_test", ROOT / "src/security_analyzer/core/installer/native_lock.py"
)
assert spec is not None and spec.loader is not None
native_lock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native_lock)


class NativeRuntimeTests(unittest.TestCase):
    def test_lock_serializes_and_releases(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lock"
            path.write_bytes(b"\0")
            with path.open("r+b") as first, path.open("r+b") as second:
                native_lock.lock_fd(first.fileno(), blocking=False)
                try:
                    with self.assertRaises(OSError):
                        native_lock.lock_fd(second.fileno(), blocking=False)
                finally:
                    native_lock.unlock_fd(first.fileno())
                native_lock.lock_fd(second.fileno(), blocking=False)
                native_lock.unlock_fd(second.fileno())

    @unittest.skipUnless(os.name == "nt", "Windows process-query API")
    def test_process_query_does_not_signal_running_self(self):
        self.assertTrue(native_lock.windows_process_alive(os.getpid()))

    def test_portable_doctor_does_not_probe_external_cli_tools(self):
        dep_spec = importlib.util.spec_from_file_location(
            "_riftavyr_dep_test", ROOT / "src/security_analyzer/core/dependency_manager.py"
        )
        assert dep_spec is not None and dep_spec.loader is not None
        dep = importlib.util.module_from_spec(dep_spec)
        sys.modules[dep_spec.name] = dep
        dep_spec.loader.exec_module(dep)
        manager = dep.DependencyManager()

        def status(*, module_name, required):
            return dep.ToolStatus(module_name, "python", required, True, module_name, "test")

        browser = dep.ToolStatus("chromium", "browser", True, True, "test", "test")
        with patch.object(manager, "check_cli_tool") as cli_probe, \
             patch.object(manager, "check_python_module", side_effect=status), \
             patch.object(manager, "check_browser_runtime", return_value=browser), \
             patch.object(dep.importlib, "import_module", side_effect=lambda name:
                          (_ for _ in ()).throw(ImportError("host library missing")) if name.endswith(".reporting_runtime") else object()):
            report = manager.inspect_all("python-runtime")
        cli_probe.assert_not_called()
        self.assertFalse(report["ready"])
        self.assertIn("weasyprint", report["missing_required"])

    def test_native_lock_preserves_file_position(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lock"
            path.write_bytes(b"123")
            with path.open("r+b", buffering=0) as handle:
                handle.seek(2)
                native_lock.lock_fd(handle.fileno())
                self.assertEqual(handle.tell(), 2)
                native_lock.unlock_fd(handle.fileno())
                self.assertEqual(handle.tell(), 2)


if __name__ == "__main__":
    unittest.main()

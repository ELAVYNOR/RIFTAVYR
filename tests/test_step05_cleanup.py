"""Step 05: nested empty legacy secrets hierarchy, build-metadata scoping and Docker secrets storage."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("clean_generated_metadata", ROOT / "scripts" / "clean_generated_metadata.py")
cleaner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cleaner)


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "src").mkdir()
        (self.root / "pyproject.toml").write_text("", encoding="utf-8")

    def test_nested_empty_secrets_is_retired(self):
        (self.root / "secrets" / "a" / "b").mkdir(parents=True)
        cleaner.clean(self.root, apply=True, retire_empty_secrets=True)
        self.assertFalse((self.root / "secrets").exists())

    def test_nested_secrets_with_a_file_is_untouched(self):
        (self.root / "secrets" / "a").mkdir(parents=True)
        (self.root / "secrets" / "a" / "state.json").write_text("{}", encoding="utf-8")
        result = cleaner.clean(self.root, apply=True, retire_empty_secrets=True)
        self.assertTrue((self.root / "secrets" / "a" / "state.json").is_file())
        self.assertTrue(result["refused"])

    def test_symlink_inside_secrets_is_untouched(self):
        (self.root / "secrets").mkdir()
        (self.root / "secrets" / "link").symlink_to(self.root / "src", target_is_directory=True)
        cleaner.clean(self.root, apply=True, retire_empty_secrets=True)
        self.assertTrue((self.root / "secrets" / "link").is_symlink())

    def test_build_metadata_can_be_left_alone(self):
        for parent in ("src", "build/egg-info"):
            meta = self.root / parent / "pkg.egg-info"
            meta.mkdir(parents=True)
            (meta / "PKG-INFO").write_text("x", encoding="utf-8")
        cleaner.clean(self.root, apply=True, build_metadata=False)
        self.assertFalse((self.root / "src" / "pkg.egg-info").exists())
        self.assertTrue((self.root / "build" / "egg-info" / "pkg.egg-info").is_dir())

    def test_symlinked_checkout_root_is_refused(self):
        link = self.root.with_name(f"{self.root.name}-link")
        link.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(link.unlink, missing_ok=True)
        with self.assertRaises(ValueError):
            cleaner.clean(link, apply=True)

    def test_docker_storage_does_not_use_a_root_secrets_directory(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("./secrets", compose)
        self.assertNotIn("/app/secrets", compose)
        self.assertIn("riftavyr_sessions:/home/scanner/.local/share/riftavyr", compose)
        image = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
        self.assertNotIn("/app/secrets", image)
        self.assertIn("/home/scanner/.local/share/riftavyr", image)
        self.assertNotIn("$ROOT_DIR/secrets", (ROOT / "scripts" / "bootstrap.sh").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

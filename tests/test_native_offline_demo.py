"""Real Linux pip lifecycle demo using an isolated, network-free fixture."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# A tiny PEP 660 fixture backend. It builds a valid editable wheel without
# pulling in a third-party build backend or any RIFTAVYR scanner dependencies.
BACKEND = r'''
import base64
import csv
import hashlib
import io
import tomllib
import zipfile
from pathlib import Path

def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    root = Path(__file__).resolve().parent
    version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    dist_info = f"riftavyr_native_demo-{version}.dist-info"
    filename = f"riftavyr_native_demo-{version}-py3-none-any.whl"
    files = {
        "riftavyr_native_demo.pth": (str(root / "src") + "\n").encode(),
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\nName: riftavyr-native-demo\nVersion: {version}\n"
        ).encode(),
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        ).encode(),
    }
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    for name, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        writer.writerow((name, f"sha256={digest}", len(data)))
    record = f"{dist_info}/RECORD"
    writer.writerow((record, "", ""))
    files[record] = buffer.getvalue().encode()
    with zipfile.ZipFile(Path(wheel_directory) / filename, "w") as wheel:
        for name, data in files.items():
            wheel.writestr(name, data)
    return filename
'''


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux offline installation demonstration")
class NativeOfflineDemo(unittest.TestCase):
    def test_install_reinstall_and_upgrade_in_fresh_venv(self):
        with tempfile.TemporaryDirectory(prefix="riftavyr-native-demo-") as temporary:
            scratch = Path(temporary)
            checkout = scratch / "fixture project"
            checkout.mkdir()
            shutil.copy2(ROOT / "install.py", checkout / "install.py")
            shutil.copytree(
                ROOT / "src/security_analyzer/core/installer",
                checkout / "src/security_analyzer/core/installer",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            (checkout / "backend.py").write_text(BACKEND, encoding="utf-8")
            demo = checkout / "src/riftavyr_native_demo.py"

            def fixture(version: str) -> None:
                (checkout / "pyproject.toml").write_text(
                    '[build-system]\nrequires = []\nbuild-backend = "backend"\n'
                    'backend-path = ["."]\n[project]\nname = "riftavyr-native-demo"\n'
                    f'version = "{version}"\nrequires-python = ">=3.11"\n',
                    encoding="utf-8",
                )
                demo.write_text(f'VERSION = "{version}"\n', encoding="utf-8")

            env_dir = scratch / "venv"
            venv.EnvBuilder(with_pip=False).create(env_dir)
            interpreter = env_dir / "bin/python"
            home = scratch / "home"
            home.mkdir()
            environment = {key: value for key, value in os.environ.items() if not key.startswith("PIP_")}
            environment.update({
                "HOME": str(home),
                "PIP_CONFIG_FILE": os.devnull,
                "PIP_NO_INDEX": "1",
                "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                "PIP_NO_INPUT": "1",
            })

            def run(*args: str) -> str:
                result = subprocess.run(
                    [str(interpreter), *args], cwd=checkout, env=environment,
                    capture_output=True, text=True, timeout=120, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return result.stdout

            fixture("0.1")
            for version in ("0.1", "0.1", "0.2"):
                fixture(version)
                output = run("install.py", "--profile", "core-only", "--packages-only", "--yes")
                self.assertIn("PYTHON PACKAGES ONLY", output)
                installed = run(
                    "-I", "-c",
                    "import riftavyr_native_demo as demo; "
                    "from importlib.metadata import version; "
                    "print(demo.VERSION, version('riftavyr-native-demo'))",
                ).strip()
                self.assertEqual(installed, f"{version} {version}")
                self.assertIn("No broken requirements", run("-m", "pip", "check"))
            self.assertFalse((checkout / "output").exists())
            self.assertFalse((checkout / ".env").exists())


if __name__ == "__main__":
    unittest.main()

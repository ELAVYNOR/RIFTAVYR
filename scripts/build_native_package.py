"""Build fresh Python distributions with clean source packaging inputs."""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _verify_frontend_assets(archive: zipfile.ZipFile, entries: set[str]) -> None:
    """Every local asset named by the packaged index page must be in the wheel."""
    index = archive.read("frontend/static/index.html").decode("utf-8", errors="replace")
    for ref in re.findall(r'(?:src|href)="(/static/[^"?#]+)"', index):
        if f"frontend{ref}" not in entries:
            raise RuntimeError(f"Wheel is missing frontend asset {ref}")


def _verify_wheel(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        entries = set(archive.namelist())
        for required in (
            "browser/__init__.py", "qito/browser_transport.py", "ai_agent/__init__.py",
            "security_analyzer/core/installer/registry.py", "riftavyr_evolution/__init__.py",
            "security_analyzer/core/installer/reporting_runtime.py",
            "security_analyzer/core/installer/native_lock.py",
            "security_analyzer/utils/native_lock.py",
            "frontend/monitor.py", "frontend/recorded.py", "frontend/server.py", "frontend/projection.py",
            "frontend/static/index.html", "frontend/static/js/main.js",
            "riftavyr_local/__init__.py", "frontend/stage_results.py", "frontend/static/js/stage-results.js",
        ):
            if required not in entries:
                raise RuntimeError(f"Wheel is missing {required}")
        _verify_frontend_assets(archive, entries)
        for name in entries:
            parts = name.split("/")
            if any(p in {".env", "__pycache__", "runtime_data"} for p in parts):
                raise RuntimeError(f"Wheel contains local runtime state: {name}")
            if name.startswith("frontend/fixtures/") or name == "frontend/static/js/mock-stream.js":
                raise RuntimeError(f"Wheel contains test-only demo support: {name}")
            if name.startswith("secrets/") or "/secrets/" in name:
                raise RuntimeError(f"Wheel contains private state: {name}")


def prepare_source(source: Path) -> None:
    source.mkdir()
    for filename in ("pyproject.toml", "README.md", "NOTICE", "LICENSE", "MANIFEST.in",
                     "install.py", "requirements.txt", "setup.cfg", "setup.py"):
        shutil.copy2(ROOT / filename, source / filename)
    (source / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts/ops.py", source / "scripts/ops.py")
    for dirname in ("assets", "src", "riftavyr_audit", "config"):
        shutil.copytree(
            ROOT / dirname, source / dirname,
            ignore=shutil.ignore_patterns(
                "__pycache__", "*.pyc", "*.egg-info", ".env", ".env.*",
                "runtime_data", "*.lock", ".git", ".gradle", "*.key", "*.pem", "*.state",
                "*.db", "*.sqlite*", "*.har", "secrets", "env", "auth_profiles.yaml",
            ),
        )


def _verify_sdist(archive: Path) -> None:
    with tarfile.open(archive, "r:gz") as bundle:
        names = {"/".join(member.name.split("/")[1:]) for member in bundle.getmembers() if member.isfile()}
    for path in ("install.py", "requirements.txt", "pyproject.toml", "scripts/ops.py",
                 "config/settings.yaml", "config/wordlists/riftavyr-directories.txt"):
        if path not in names:
            raise RuntimeError(f"Source distribution is missing {path}")
    for name in names:
        parts = name.split("/")
        if any(p in {".env", "__pycache__", "runtime_data"} for p in parts):
            raise RuntimeError(f"Source distribution contains local runtime state: {name}")
        if name.startswith("src/frontend/fixtures/") or name == "src/frontend/static/js/mock-stream.js" or name.startswith("secrets/"):
            raise RuntimeError(f"Source distribution contains test-only or private files: {name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--outdir", type=Path, default=ROOT / "dist")
    args = parser.parse_args(argv)
    destination = args.outdir.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    # Scratch source excludes stale build/egg-info and private local state.
    with tempfile.TemporaryDirectory(prefix="riftavyr-package-") as temporary:
        scratch = Path(temporary)
        source = scratch / "source"
        prepare_source(source)
        output = scratch / "dist"
        subprocess.run([sys.executable, "-m", "build", "--outdir", str(output)], cwd=source, check=True)
        wheels = sorted(output.glob("*.whl"))
        sdists = sorted(output.glob("*.tar.gz"))
        if len(wheels) != 1 or len(sdists) != 1:
            raise RuntimeError("Expected one fresh wheel and one fresh source distribution.")
        _verify_wheel(wheels[0])
        _verify_sdist(sdists[0])
        artifacts = [*wheels, *sdists]
        subprocess.run([sys.executable, "-m", "twine", "check", *map(str, artifacts)], check=True)
        for artifact in artifacts:
            target = destination / artifact.name
            temporary_target = target.with_name(target.name + ".tmp")
            shutil.copy2(artifact, temporary_target)
            temporary_target.replace(target)
            print(target.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

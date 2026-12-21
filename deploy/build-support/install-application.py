"""Install the declared project runtime into the Docker builder environment."""
from __future__ import annotations

import argparse
import subprocess
import sys
import tomllib
from pathlib import Path


def runtime_target(project: Path, *, browser: bool) -> str:
    with (project / "pyproject.toml").open("rb") as manifest:
        groups = tomllib.load(manifest)["project"]["optional-dependencies"]
    selected = sorted(name for name in groups if name != "dev" and (browser or name != "browser"))
    if browser and "browser" not in selected:
        raise ValueError("Browser runtime dependency group is missing.")
    return f".[{','.join(selected)}]" if selected else "."


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser", choices=("true", "false"), required=True)
    args = parser.parse_args()
    target = runtime_target(Path.cwd(), browser=args.browser == "true")
    return subprocess.run([sys.executable, "-m", "pip", "install", target], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())

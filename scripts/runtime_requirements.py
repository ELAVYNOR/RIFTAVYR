"""Export a reference list from the canonical project runtime metadata."""
from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^]]+\])?\s*(.*)$")


def render(project: Path = ROOT) -> str:
    metadata = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    groups = metadata.get("optional-dependencies", {})
    raw = list(metadata["dependencies"])
    for group in sorted(groups):
        if group != "dev":
            raw.extend(groups[group])

    entries: dict[tuple[str, str, str], tuple[str, dict[str, None]]] = {}
    for requirement in raw:
        spec, _, marker = requirement.partition(";")
        match = REQUIREMENT.fullmatch(spec.strip())
        if not match:
            raise ValueError(f"Unsupported project requirement: {requirement}")
        name, extras, constraints = match.groups()
        extras = extras or ""
        if "@" in constraints or (
            constraints and not constraints.startswith(("=", "!", "<", ">", "~"))
        ):
            raise ValueError(f"Unsupported project requirement: {requirement}")
        canonical_name = re.sub(r"[-_.]+", "-", name).lower()
        key = (canonical_name, extras, marker.strip())
        _, versions = entries.setdefault(key, (name, {}))
        # Keep the order used by pyproject.toml and dependency update tools.
        for part in constraints.split(","):
            if part.strip():
                versions.setdefault(part.strip(), None)

    lines = [
        "# Generated from pyproject.toml; runtime dependency reference.",
        "# Regenerate with: python scripts/runtime_requirements.py --write",
        "# The canonical installer still uses pyproject.toml.",
        "",
    ]
    for (_, extras, marker), (name, versions) in sorted(entries.items()):
        line = name + extras + ",".join(versions)
        if marker:
            line += "; " + marker
        lines.append(line)
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate requirements.txt")
    parser.add_argument("--check", action="store_true", help="Check the generated file (default)")
    args = parser.parse_args()
    output = ROOT / "requirements.txt"
    expected = render()
    if args.write:
        output.write_text(expected, encoding="utf-8")
        return 0
    if not output.is_file() or output.read_text(encoding="utf-8") != expected:
        parser.exit(1, "requirements.txt differs from pyproject.toml; regenerate it.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

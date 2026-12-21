"""Remove stale generated egg-info directories and an empty legacy secrets folder from a checkout.

Dry run by default. Only exact, reviewed locations are considered, symlinks are never followed, and
nothing is removed unless its content is recognised generated metadata (or, for secrets, completely empty).
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

METADATA_FILES = {
    "PKG-INFO", "SOURCES.txt", "dependency_links.txt", "entry_points.txt", "requires.txt", "top_level.txt",
    "not-zip-safe", "zip-safe",
}
SEARCH_PARENTS = ("src", "src/browser", "build/egg-info")


def _is_root(root: Path) -> bool:
    return (root / "pyproject.toml").is_file() and (root / "src").is_dir() and not root.is_symlink()


def find_metadata(root: Path) -> tuple[list[Path], list[str]]:
    """Returns (removable egg-info directories, human-readable refusals)."""
    found: list[Path] = []
    refused: list[str] = []
    for relative in SEARCH_PARENTS:
        parent = root / relative
        if parent.is_symlink() or not parent.is_dir():
            continue
        for child in sorted(parent.iterdir()):
            if not child.name.endswith(".egg-info"):
                continue
            if child.is_symlink() or not child.is_dir():
                refused.append(f"{child}: not a plain directory")
                continue
            unknown = sorted(
                entry.name for entry in child.iterdir()
                if entry.name not in METADATA_FILES or entry.is_symlink() or not entry.is_file()
            )
            if unknown:
                refused.append(f"{child}: unexpected content {unknown[:3]}")
                continue
            found.append(child)
    return found, refused


def find_empty_secrets(root: Path) -> list[Path] | None:
    """Returns the root secrets hierarchy (deepest first) only when it holds nothing but plain empty directories."""
    path = root / "secrets"
    if path.is_symlink() or not path.is_dir():
        return None
    ordered: list[Path] = []

    def walk(directory: Path) -> bool:
        for entry in directory.iterdir():
            if entry.is_symlink() or not entry.is_dir() or not walk(entry):
                return False
        ordered.append(directory)
        return True

    return ordered if walk(path) else None


def clean(root: Path, apply: bool = False, retire_empty_secrets: bool = False, build_metadata: bool = True) -> dict:
    root = Path(root)
    if not _is_root(root):
        raise ValueError(f"{root} is not a RIFTAVYR checkout (pyproject.toml and src/ expected)")
    root = root.resolve()
    metadata, refused = find_metadata(root)
    if not build_metadata:
        metadata = [m for m in metadata if "build" not in m.relative_to(root).parts[:1]]
    targets = list(metadata)
    if retire_empty_secrets:
        secrets = find_empty_secrets(root)
        if secrets is None and (root / "secrets").exists():
            refused.append(f"{root / 'secrets'}: not empty, not a plain directory, or a symlink; left untouched")
        elif secrets is not None:
            targets.extend(secrets)
    removed: list[str] = []
    for target in targets:
        target.resolve().relative_to(root)  # never leave the checkout
        if apply:
            if target.is_dir() and not target.name.endswith(".egg-info"):
                target.rmdir()  # refuses a non-empty directory
            else:
                shutil.rmtree(target)
        removed.append(str(target.relative_to(root)))
    return {"applied": apply, "targets": removed, "refused": refused}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--apply", action="store_true", help="delete; without it only report")
    parser.add_argument("--retire-empty-secrets", action="store_true", help="also remove ./secrets when it is empty")
    args = parser.parse_args(argv)
    try:
        result = clean(args.root, apply=args.apply, retire_empty_secrets=args.retire_empty_secrets)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    verb = "removed" if result["applied"] else "would remove"
    for item in result["targets"]:
        print(f"{verb}: {item}")
    for item in result["refused"]:
        print(f"skipped: {item}")
    if not result["targets"]:
        print("nothing to remove")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

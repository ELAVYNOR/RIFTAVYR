"""Run with RIFTAVYR stopped. Default to a preview. Never overwrite existing results."""
from pathlib import Path
import argparse
import tempfile

if __package__:
    from .clean_generated_metadata import clean
else:
    from clean_generated_metadata import clean

GENERATED = ("state", "logs", "workspaces", "proposals", "reports", "artifacts",
             "approvals", "candidates", "releases", "queue", "rollback", "bin")


def check(path):
    if path.is_symlink() or (path.exists() and path.absolute() != path.resolve()):
        raise ValueError(f"Linked runtime path: {path}")


def migrate(root, apply=False):
    root = Path(root).absolute()
    source = root / "src/riftavyr_evolution"
    dest = root / "QR upgradation"
    check(root)
    check(source)
    check(dest)
    if not (source / "go.mod").is_file() or not (root / "pyproject.toml").is_file():
        raise ValueError("Expected a RIFTAVYR checkout")
    if dest.exists() and not dest.is_dir():
        raise ValueError("Invalid Evolution destination")
    moves = []
    for name in GENERATED:
        old, new = source / name, dest / name
        check(old)
        check(new)
        if not old.exists():
            continue
        if not old.is_dir():
            raise ValueError(f"Unexpected source file: {name}")
        for item in old.rglob("*"):
            check(item)
            if not item.is_dir() and (not item.is_file() or item.stat().st_nlink != 1):
                raise ValueError(f"Unexpected entry in {name}")
        moves.append((old, new))
    report = clean(root, apply=False, retire_empty_secrets=True, build_metadata=False)
    print(report)
    if not apply:
        for old, new in moves:
            print(old, "->", "private archive in QR upgradation" if new.exists() else new)
        return
    if moves:
        dest.mkdir(mode=0o700, exist_ok=True)
    backup = None
    for old, new in moves:
        if not any(old.iterdir()):
            old.rmdir()
            continue
        if new.exists():
            if backup is None:
                backup = Path(tempfile.mkdtemp(prefix="previous-", dir=dest))
            new = backup / old.name
        check(new)
        if new.exists():
            raise FileExistsError(new)
        old.rename(new)
        print(old, "->", new)
    print(clean(root, apply=True, retire_empty_secrets=True, build_metadata=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    migrate(Path(__file__).resolve().parents[1], parser.parse_args().apply)

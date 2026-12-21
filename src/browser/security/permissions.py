import os
import stat
from pathlib import Path


def ensure_owner_only(path: Path, *, directory: bool = False) -> None:
    if os.name == "posix":
        path.chmod(stat.S_IRWXU if directory else stat.S_IRUSR | stat.S_IWUSR)


def is_owner_only(path: Path) -> bool:
    if os.name != "posix" or not path.exists():
        return True
    return (path.stat().st_mode & 0o077) == 0


def harden_tree(root: Path) -> None:
    """Restricts an existing data directory. Symbolic links are never followed."""
    if os.name != "posix" or not root.is_dir() or root.is_symlink():
        return
    ensure_owner_only(root, directory=True)
    for current, directories, files in os.walk(root, followlinks=False):
        for name in (*directories, *files):
            path = Path(current) / name
            if path.is_symlink():
                continue
            if path.is_dir():
                ensure_owner_only(path, directory=True)
            elif path.is_file():
                ensure_owner_only(path)

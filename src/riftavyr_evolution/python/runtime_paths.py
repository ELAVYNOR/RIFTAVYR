"""Separate Evolution source/configuration paths from generated runtime data."""
from pathlib import Path

_RUNTIME_DIRS = {
    "approvals", "artifacts", "bin", "candidates", "logs", "proposals",
    "queue", "releases", "reports", "rollback", "state", "workspaces",
}


def runtime_root(value):
    requested = Path(value).expanduser()
    if requested.is_symlink():
        raise ValueError("Linked Evolution root")
    path = requested.resolve()
    for base in (path, *path.parents):
        source = base / "src/riftavyr_evolution"
        if not (base / "pyproject.toml").is_file() or not source.is_dir():
            continue
        dest = base / "QR upgradation"
        if path in (base, source, dest):
            if dest.is_symlink():
                raise ValueError("Linked Evolution output")
            return dest
    return path


def source_root(value):
    requested = Path(value).expanduser()
    if requested.is_symlink():
        raise ValueError("Linked Evolution root")
    path = requested.resolve()
    for base in (path, *path.parents):
        source = base / "src/riftavyr_evolution"
        dest = base / "QR upgradation"
        if (base / "pyproject.toml").is_file() and source.is_dir() and path in (base, source, dest):
            if dest.is_symlink():
                raise ValueError("Linked Evolution output")
            return source
    return path


class ProjectPaths:
    """Resolve source/config paths and generated runtime paths against separate roots."""

    def __init__(self, value):
        self.source = source_root(value)
        self.runtime = runtime_root(value)

    def __fspath__(self):
        return str(self.source)

    def __str__(self):
        return str(self.source)

    def __truediv__(self, value):
        relative = Path(value)
        if relative.parts and relative.parts[0] in _RUNTIME_DIRS:
            return self.runtime / relative
        return self.source / relative

    def __getattr__(self, name):
        return getattr(self.source, name)


def project_paths(value):
    return ProjectPaths(value)


def runtime_file(value):
    path = Path(value).expanduser().absolute()
    for base in path.parents:
        if base.name == "riftavyr_evolution" and base.parent.name == "src":
            mapped = runtime_root(base)
            if mapped != base:
                destination = mapped / path.relative_to(base)
                if ".." in destination.parts or not destination.resolve().is_relative_to(mapped):
                    raise ValueError("Invalid Evolution destination")
                return destination
    return path

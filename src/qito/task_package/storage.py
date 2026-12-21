"""Private temporary storage for serialized task packages."""
from __future__ import annotations

import os
import tempfile
import uuid
from pathlib import Path

from .models import TaskPackage
from .serializer import serialize_json, serialize_txt


def _atomic_write(destination: Path, payload: bytes) -> Path:
    temporary = destination.parent / f".{uuid.uuid4().hex}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        os.chmod(destination, 0o600)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return destination


def write_traced(package: TaskPackage, directory: str | Path) -> tuple[Path, Path]:
    """Write the JSON and TXT artifacts of one request as ``qito-<request_id>.json|txt``."""
    folder = Path(directory).expanduser().resolve()
    folder.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in package.request_id)
    return (
        _atomic_write(folder / f"qito-{safe}.json", serialize_json(package)),
        _atomic_write(folder / f"qito-{safe}.txt", serialize_txt(package)),
    )


def write_browser_json(package: TaskPackage, directory: str | Path) -> Path:
    """Persist the canonical, final task package for browser submission."""
    folder = Path(directory).expanduser().resolve()
    folder.mkdir(parents=True, exist_ok=True)
    return _atomic_write(folder / f"qito-{package.content_hash}.json", serialize_json(package))


class TaskPackageStore:
    """Store short-lived packages with restrictive permissions and explicit cleanup."""

    def __init__(self, root: str | Path | None = None) -> None:
        self._owned_root = True
        if root is None:
            self.root = Path(tempfile.mkdtemp(prefix="qito-task-"))
        else:
            parent = Path(root).expanduser().resolve()
            parent.mkdir(parents=True, exist_ok=True)
            self.root = parent / f"qito-task-{uuid.uuid4().hex}"
            self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)

    def write(self, package: TaskPackage, *, format: str = "json") -> Path:
        if format not in {"json", "txt"}:
            raise ValueError("format must be 'json' or 'txt'")
        payload = serialize_json(package) if format == "json" else serialize_txt(package)
        return _atomic_write(self.root / f"{uuid.uuid4().hex}.{format}", payload)

    def delete(self, path: str | Path) -> None:
        candidate = Path(path).resolve()
        if candidate.parent != self.root.resolve():
            raise ValueError("refusing to delete a task package outside its storage root")
        if candidate.suffix not in {".json", ".txt"}:
            raise ValueError("refusing to delete an unknown task-package file")
        candidate.unlink(missing_ok=True)

    def close(self) -> None:
        if self._owned_root:
            for child in self.root.iterdir():
                if child.is_file() and child.suffix in {".json", ".txt"}:
                    child.unlink(missing_ok=True)
            self.root.rmdir()

    def __enter__(self) -> "TaskPackageStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
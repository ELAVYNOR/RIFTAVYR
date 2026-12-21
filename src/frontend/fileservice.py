"""Fixture-backed output file service for the standalone preview.

Files are addressed only by stable artifact IDs that exist in the demo fixtures.
Nothing here reads a path supplied by a client or touches the real filesystem.
"""

from __future__ import annotations

import base64
import json
import re
import threading
from dataclasses import dataclass
from typing import Any

from . import config
from .contracts import ID_PATTERN, validate_demo_files, validate_demo_state

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
# Types whose bytes are never sent with their own content type from the download endpoint.
_DOWNLOAD_AS_OCTETS = frozenset({"text/html"})


_STORE_LOCK = threading.Lock()
_STORE_CACHE: dict = {}


class FileError(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class FileRecord:
    meta: dict
    mime: str | None
    encoding: str | None
    data: bytes | None


def safe_filename(name: str) -> str:
    cleaned = _SAFE_NAME.sub("_", str(name)).strip("._") or "download"
    return cleaned[:80]


def _read_json(path, limit: int) -> Any:
    if path.stat().st_size > limit:
        raise ValueError(f"{path.name} exceeds its size limit")
    return json.loads(path.read_text(encoding="utf-8"))


def _stamp(path) -> tuple:
    stat = path.stat()
    return (str(path), stat.st_mtime_ns, stat.st_size)


def load_store() -> dict[str, FileRecord]:
    """Load and validate both fixtures; raises ValueError when invalid.

    The built store is reused until either fixture changes. Each caller gets its own dict and metadata copies.
    """
    key = (_stamp(config.DEMO_FIXTURE), _stamp(config.DEMO_FILES))
    with _STORE_LOCK:
        cached = _STORE_CACHE.get("store")
        if cached is not None and cached[0] == key:
            return _copy_store(cached[1])
    store = _build_store()
    with _STORE_LOCK:
        _STORE_CACHE["store"] = (key, _copy_store(store))
    return store


def _copy_store(store: dict[str, FileRecord]) -> dict[str, FileRecord]:
    return {k: FileRecord(dict(v.meta), v.mime, v.encoding, v.data) for k, v in store.items()}


def _build_store() -> dict[str, FileRecord]:
    state = _read_json(config.DEMO_FIXTURE, config.MAX_FIXTURE_BYTES)
    errors = validate_demo_state(state)
    content = _read_json(config.DEMO_FILES, config.MAX_FILES_FIXTURE_BYTES)
    errors += validate_demo_files(state, content)
    if errors:
        raise ValueError("Invalid demo files: " + "; ".join(errors[:5]))
    store: dict[str, FileRecord] = {}
    for meta in state["files"]:
        entry = content["files"].get(meta["id"])
        data = None
        if entry is not None:
            data = base64.b64decode(entry["content"], validate=True) if entry["encoding"] == "base64" else entry["content"].encode("utf-8")
        store[meta["id"]] = FileRecord(meta, entry["mime"] if entry else None, entry["encoding"] if entry else None, data)
    return store


def lookup(store: dict[str, FileRecord], file_id: str) -> FileRecord:
    """Resolve an ID to servable content or raise FileError with an honest status."""
    if not isinstance(file_id, str) or not ID_PATTERN.match(file_id):
        raise FileError(400, "invalid_id")
    record = store.get(file_id)
    if record is None:
        raise FileError(404, "unknown_file")
    status = record.meta.get("status", "available")
    if status == "missing":
        raise FileError(404, "missing")
    if status == "too_large":
        raise FileError(413, "too_large")
    if record.data is None:
        raise FileError(404, "missing")
    return record


def preview_payload(record: FileRecord) -> dict:
    meta = record.meta
    base = {
        "id": meta["id"], "name": meta["name"], "type": meta["type"], "mime": record.mime,
        "size_bytes": meta.get("size_bytes"), "demo": True,
        "note": "Demo excerpt. The listed size is metadata and may differ from this synthetic content.",
    }
    data = record.data or b""
    if record.mime == "text/html":
        return {**base, "encoding": "html", "content": None, "truncated": False, "raw_url": f"/api/demo/files/{meta['id']}/raw"}
    if record.mime and record.mime.startswith("image/"):
        if len(data) > config.MAX_IMAGE_BYTES:
            raise FileError(413, "too_large")
        return {**base, "encoding": "base64", "content": base64.b64encode(data).decode("ascii"), "truncated": False}
    truncated = len(data) > config.MAX_PREVIEW_BYTES
    text = data[: config.MAX_PREVIEW_BYTES].decode("utf-8", errors="replace")
    if record.encoding == "base64" and record.mime == "application/octet-stream":
        return {**base, "encoding": "binary", "content": None, "truncated": False}
    return {**base, "encoding": "text", "content": text, "truncated": truncated}


def download_headers(record: FileRecord) -> tuple[bytes, str, dict]:
    mime = record.mime or "application/octet-stream"
    if mime in _DOWNLOAD_AS_OCTETS:
        mime = "application/octet-stream"
    name = safe_filename(record.meta["name"])
    return record.data or b"", mime, {"Content-Disposition": f'attachment; filename="{name}"'}

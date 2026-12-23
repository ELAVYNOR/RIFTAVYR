"""Safe primitives for pinned upstream release installation.

Step 1 exposes the reusable downloader/extractor contract. Release-specific entries are
added only when their upstream asset and integrity metadata are known.
"""
from __future__ import annotations

import hashlib
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlparse


class ReleaseInstallError(RuntimeError):
    pass


def download_verified(url: str, destination: Path, *, sha256: str, max_bytes: int = 512 * 1024 * 1024) -> Path:
    if urlparse(url).scheme != "https":
        raise ReleaseInstallError("Release downloads must use HTTPS.")
    if len(sha256) != 64 or any(char not in "0123456789abcdefABCDEF" for char in sha256):
        raise ReleaseInstallError("A valid SHA-256 digest is required.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(url, timeout=30) as response, destination.open("wb") as output:  # noqa: S310
            if urlparse(response.geturl()).scheme != "https":
                raise ReleaseInstallError("Release download redirected away from HTTPS.")
            while chunk := response.read(1024 * 1024):
                total += len(chunk)
                if total > max_bytes:
                    raise ReleaseInstallError("Release archive exceeds configured size limit.")
                digest.update(chunk)
                output.write(chunk)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    if digest.hexdigest().lower() != sha256.lower():
        destination.unlink(missing_ok=True)
        raise ReleaseInstallError("Release archive SHA-256 mismatch.")
    return destination


def safe_extract(
    archive: Path,
    destination: Path,
    *,
    max_unpacked_bytes: int = 1024 * 1024 * 1024,
) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as bundle:
            members = bundle.infolist()
            if sum(item.file_size for item in members) > max_unpacked_bytes:
                raise ReleaseInstallError("Archive expands beyond the configured size limit.")
            for member in members:
                target = (destination / member.filename).resolve()
                if target != root and root not in target.parents:
                    raise ReleaseInstallError("Archive contains a path traversal entry.")
            bundle.extractall(destination)  # noqa: S202
        return
    if tarfile.is_tarfile(archive):
        with tarfile.open(archive, "r:*") as bundle:
            tar_members = bundle.getmembers()
            if sum(item.size for item in tar_members if item.isfile()) > max_unpacked_bytes:
                raise ReleaseInstallError("Archive expands beyond the configured size limit.")
            for tar_member in tar_members:
                target = (destination / tar_member.name).resolve()
                if target != root and root not in target.parents:
                    raise ReleaseInstallError("Archive contains a path traversal entry.")
                if tar_member.issym() or tar_member.islnk() or tar_member.isdev():
                    raise ReleaseInstallError("Archive links and device nodes are not accepted.")
            bundle.extractall(destination, members=tar_members, filter="data")
        return
    raise ReleaseInstallError("Unsupported release archive format.")

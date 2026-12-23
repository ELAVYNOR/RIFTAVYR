import json
import os
import re
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from browser.security.permissions import ensure_owner_only
from browser.security.redaction import redact_mapping

_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}"),
    re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"(?i)\b(password|passwd|client_secret|api_key)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
)


class AuditLog:
    """Append-only, owner-only record of security-relevant actions. Never holds content."""

    def __init__(self, path: Path, *, max_bytes: int = 5_000_000, backups: int = 5) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.backups = backups

    def _rotate(self) -> None:
        if not self.path.is_file() or self.path.stat().st_size < self.max_bytes:
            return
        for number in range(self.backups - 1, 0, -1):
            older = self.path.with_name(f"{self.path.name}.{number}")
            if older.exists():
                os.replace(older, self.path.with_name(f"{self.path.name}.{number + 1}"))
        os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))

    def record(self, event: str, **fields: object) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        entry = {"at": datetime.now(UTC).isoformat(), "event": event, **redact_mapping(fields)}
        self._rotate()
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(self.path, flags, 0o600)
        try:
            os.write(descriptor, (json.dumps(entry, default=str) + "\n").encode())
        finally:
            os.close(descriptor)
        ensure_owner_only(self.path)


def scan_for_secrets(paths: Iterable[Path]) -> tuple[Path, ...]:
    found: list[Path] = []
    for root in paths:
        files = root.rglob("*") if root.is_dir() else (root,)
        for file in files:
            if file.is_file():
                text = file.read_bytes().decode("utf-8", errors="ignore")
                if any(pattern.search(text) for pattern in _PATTERNS):
                    found.append(file)
    return tuple(found)


def main(arguments: list[str]) -> int:
    targets = [Path(item) for item in arguments]
    missing = [target for target in targets if not target.exists()]
    if not targets or missing:
        print("Nothing to scan or path missing", file=sys.stderr)
        return 2
    found = scan_for_secrets(targets)
    if found:
        # Report only a count: even a filename can contain sensitive text.
        print(f"Possible secrets detected in {len(found)} file(s)", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

"""Evidence preservation: protected-token extraction and the immutable EvidenceVault.

Large originals are stored content-addressed (``qito://evidence/<sha256[:16]>``) in
memory and, when configured, on disk (point it at the existing artifact directory)
and/or a ``sink`` callback. The AI receives a digest holding every protected line
verbatim plus the reference, and can retrieve the exact original on demand.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import tempfile
import threading
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

REF_PREFIX = "qito://evidence/"
REF_RE = re.compile(r"qito://evidence/[0-9a-f]{16}")

_NOISE_PREFIX = frozenset({"UTF", "SHA", "MD", "AES", "RSA", "ISO", "TLS", "SSL", "RFC", "HTTP",
                           "TCP", "UDP", "IPV", "SSH", "GMT", "UTC"})
_ID = re.compile(r"\b[A-Z]{2,6}-\d+(?:-\d+)?\b")
_PATH = re.compile(r"(?<![\w.:/@-])/[\w.~%{}:@+-]+(?:/[\w.~%{}:@+-]+)*")
_URL = re.compile(r"https?://[^\s\"'<>)\]]+")
_PARAM = re.compile(r"[?&;]([A-Za-z_][\w.\[\]-]*)=")
_SEVERITY = re.compile(r"(?i)\bseverity\W{0,3}(critical|high|medium|low|info\w*)")
_CONFIDENCE = re.compile(r"(?i)\bconfidence\W{0,3}(\d+(?:\.\d+)?%?|high|medium|low)")
_ROLE = re.compile(r"(?i)\brole\W{0,3}([A-Za-z_][\w-]{1,30})")
_STATUS = re.compile(r"(?i)\b(unverified|verified|confirmed|false[ _-]positive|exploited|"
                     r"not[ _-]exploitable|out[ _-]of[ _-]scope|in[ _-]scope)\b")
_PROT = re.compile(
    r"(?i)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s|^\s*HTTP/\d|"
    r"\b(?:authorization|cookie|set-cookie|x-api-key|bearer|role|scope|permission|verified|"
    r"unverified|confirmed|false[ _-]positive|exploit\w*|severity|confidence|cvss|"
    r"finding[ _-]?id|evidence[ _-]?id|verification)\b|qito://")


def _ids(text: str) -> set[str]:
    return {m for m in _ID.findall(text) if m.split("-", 1)[0] not in _NOISE_PREFIX}


def is_protected_line(line: str) -> bool:
    """True for lines carrying security meaning (requests, auth, IDs, status, scope...)."""
    return bool(_PROT.search(line)) or bool(_ids(line))


@dataclass(frozen=True, slots=True)
class Protected:
    ids: frozenset[str]
    paths: frozenset[str]
    params: frozenset[str]
    statuses: frozenset[str]
    attrs: frozenset[str]


def extract_protected(text: str) -> Protected:
    paths = {p.rstrip(".,;:") for p in _PATH.findall(text)}
    for url in _URL.findall(text):
        try:
            path = urlsplit(url.rstrip(".,;:)")).path
        except ValueError:
            continue
        if len(path) > 1:
            paths.add(path)
    attrs = {f"severity={m.lower()}" for m in _SEVERITY.findall(text)}
    attrs |= {f"confidence={m.lower()}" for m in _CONFIDENCE.findall(text)}
    attrs |= {f"role={m.lower()}" for m in _ROLE.findall(text) if m.upper() != "REDACTED"}
    return Protected(
        ids=frozenset(_ids(text)),
        paths=frozenset(p for p in paths if p),
        params=frozenset(_PARAM.findall(text)),
        statuses=frozenset(re.sub(r"[ _-]+", " ", m.lower()) for m in _STATUS.findall(text)),
        attrs=frozenset(attrs),
    )


def _key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


class EvidenceVault:
    """Content-addressed store of original evidence/sections (tamper-checked on read)."""

    def __init__(self, directory: str | os.PathLike[str] | None = None,
                 sink: Callable[[str, str], None] | None = None) -> None:
        self._items: dict[str, str] = {}
        self._lock = threading.Lock()
        self.directory: Path | None = None
        self.sink = sink
        self._active_directory: ContextVar[Path | None] = ContextVar(
            f"qito_evidence_directory_{id(self)}", default=None
        )
        if directory:
            self._set_directory(directory)

    @staticmethod
    def _prepare_directory(directory: str | os.PathLike[str]) -> Path:
        path = Path(directory).expanduser()
        absolute = path.absolute()
        current = Path(absolute.anchor)
        for part in absolute.parts[1:]:
            current = current / part
            if current.is_symlink():
                raise OSError(f"QITO evidence path contains a symlink: {current}")
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink() or not path.is_dir():
            raise OSError("QITO evidence path is not a regular directory")
        os.chmod(path, 0o700)
        return path

    def _set_directory(self, directory: str | os.PathLike[str]) -> None:
        try:
            self.directory = self._prepare_directory(directory)
        except OSError as exc:
            logger.warning("QITO evidence directory unavailable (%s); using memory only", exc)
            self.directory = None

    def _effective_directory(self, directory: str | os.PathLike[str] | None = None) -> Path | None:
        if directory is not None:
            return self._prepare_directory(directory)
        return self._active_directory.get() or self.directory

    @contextmanager
    def use_directory(self, directory: str | os.PathLike[str]):
        """Bind disk persistence to the current scan/request context (async-safe)."""
        path = self._prepare_directory(directory)
        token: Token = self._active_directory.set(path)
        try:
            yield path
        finally:
            self._active_directory.reset(token)

    def attach(self, directory: str | os.PathLike[str] | None = None,
               sink: Callable[[str, str], None] | None = None) -> None:
        """Connect the existing artifact store; already vaulted items are flushed to it."""
        if directory:
            self._set_directory(directory)
        if sink is not None:
            self.sink = sink
        with self._lock:
            items = list(self._items.items())
        for ref, text in items:
            self._persist(ref, text)

    def _persist(self, ref: str, text: str,
                 directory: str | os.PathLike[str] | None = None) -> None:
        key = ref[len(REF_PREFIX):]
        target_dir = self._effective_directory(directory)
        if target_dir is not None:
            target = target_dir / f"{key}.txt"
            if target.is_symlink():
                raise OSError("QITO evidence object cannot be a symlink")
            temporary: str | None = None
            try:
                fd, temporary = tempfile.mkstemp(prefix=".qito-", dir=target_dir)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(text.encode("utf-8"))
                try:
                    os.link(temporary, target)
                except FileExistsError:
                    if target.is_symlink() or not target.is_file():
                        raise OSError("QITO evidence object is not a regular file")  # noqa: B904
                    existing = target.read_bytes().decode("utf-8")
                    if _key(existing) != key or existing != text:
                        raise OSError("QITO evidence digest collision or modified object")  # noqa: B904
            except (OSError, UnicodeError):
                logger.exception("QITO evidence persistence failed")
                raise
            finally:
                if temporary is not None:
                    os.unlink(temporary)
        if self.sink is not None:
            try:
                self.sink(ref, text)
            except Exception as exc:  # noqa: BLE001 - never break optimization
                logger.debug("QITO vault sink failed: %s", exc)

    def put(self, text: str) -> str:
        ref = REF_PREFIX + _key(text)
        # Publish the in-memory reference only after successful persistence.
        self._persist(ref, text)
        with self._lock:
            self._items[ref] = text
        return ref

    def get(self, ref: str, *,
            directory: str | os.PathLike[str] | None = None) -> str | None:
        if not ref.startswith(REF_PREFIX):
            return None
        key = ref[len(REF_PREFIX):]
        if not re.fullmatch(r"[0-9a-f]{16}", key):
            return None
        try:
            target_dir = self._effective_directory(directory)
            if target_dir is not None:
                candidate = target_dir / f"{key}.txt"
                if candidate.is_symlink() or not candidate.is_file():
                    return None
                text = candidate.read_bytes().decode("utf-8")
            else:
                with self._lock:
                    text = self._items.get(ref)
        except (OSError, TypeError, UnicodeError):
            return None
        if text is None or _key(text) != key:
            return None
        return text

    def __contains__(self, ref: str) -> bool:
        return self.get(ref) is not None

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def _digest(name: str, text: str, ref: str, inline_chars: int) -> str:
    lines = text.splitlines()
    keep = list(dict.fromkeys(ln.rstrip() for ln in lines if is_protected_line(ln)))
    budget, used, shown = int(inline_chars * 0.6), 0, []
    for ln in keep:
        if used + len(ln) > budget:
            break
        shown.append(ln)
        used += len(ln) + 1
    parts = [f'[qito evidence "{name}": {len(text)} chars, sha256:'
             f'{hashlib.sha256(text.encode("utf-8")).hexdigest()}; full original: {ref}]']
    parts.extend(shown)
    if len(keep) > len(shown):
        parts.append(f"[+{len(keep) - len(shown)} further protected lines in the original]")
    excerpt = "\n".join(lines[:5])[: max(0, inline_chars // 4)]
    if excerpt:
        parts += ["--- excerpt ---", excerpt]
    parts.append("[end excerpt; retrieve the exact full original with the reference above]")
    return "\n".join(parts)


def protect(evidence: Mapping[str, str], vault: EvidenceVault | None = None, *,
            inline_chars: int = 2_000) -> dict[str, str]:
    """Small evidence stays verbatim. Large evidence is vaulted (immutable ref) and replaced
    by a digest keeping every protected line verbatim. Without a vault nothing is altered."""
    out: dict[str, str] = {}
    for name, text in evidence.items():
        if vault is None or len(text) <= inline_chars:
            out[name] = text
            continue
        digest = _digest(name, text, vault.put(text), inline_chars)
        out[name] = digest if len(digest) < len(text) else text
    return out

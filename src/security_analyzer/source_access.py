"""Bounded, read-only access to explicitly mounted source trees."""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any

_ALLOWED_SUFFIXES = {
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".go", ".java", ".kt", ".rb", ".php", ".cs", ".fs", ".rs",
    ".c", ".h", ".cpp", ".hpp", ".yaml", ".yml", ".json", ".toml",
    ".xml", ".html", ".vue", ".sql", ".graphql", ".gql",
}
_DENIED_NAMES = {
    ".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
    "credentials", "secrets", "secrets.json", "service-account.json",
}
_SECRET_LINE = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client_secret)\s*[:=]|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"^\s*authorization\s*:\s*bearer\s+|"
    r"\bAKIA[0-9A-Z]{16}\b"
)
_MAX_FILE_BYTES = 65536
_MAX_LINES = 400


def list_readonly_source_roots(raw: Any) -> list[dict[str, Any]]:
    """Resolve only source mounts explicitly marked read_only=True."""
    if not isinstance(raw, list):
        return []
    accepted = []
    for item in raw:
        if not isinstance(item, dict) or item.get("read_only") is not True:
            continue
        source_path = item.get("source_path")
        workspace_subdir = item.get("workspace_subdir")
        if not isinstance(source_path, str) or not isinstance(workspace_subdir, str):
            continue
        root = Path(source_path).expanduser()
        if root.is_symlink():
            continue
        try:
            resolved = root.resolve(strict=True)
        except OSError:
            continue
        if resolved.is_dir():
            accepted.append({"root": resolved, "workspace_subdir": workspace_subdir[:160]})
    return accepted


def read_readonly_source_file(root: str | Path, relative_path: str) -> dict[str, Any]:
    """Read one bounded source/config file; reject traversal, symlinks and secrets."""
    resolved_root = Path(root).resolve(strict=True)
    if not isinstance(relative_path, str) or len(relative_path) > 512 or "\x00" in relative_path or "\\" in relative_path:
        return {"status": "denied", "reason": "invalid relative path"}
    rel = PurePosixPath(relative_path)
    if rel.is_absolute() or not rel.parts or any(part in {"", ".", ".."} for part in rel.parts):
        return {"status": "denied", "reason": "invalid relative path"}
    if any(part.lower() in _DENIED_NAMES or part.lower().startswith(".env") for part in rel.parts):
        return {"status": "denied", "reason": "sensitive file path"}
    if rel.suffix.lower() not in _ALLOWED_SUFFIXES:
        return {"status": "denied", "reason": "file extension is not allowed"}
    candidate = resolved_root
    for part in rel.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            return {"status": "denied", "reason": "symlink access is not allowed"}
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(resolved_root)
        if not resolved.is_file() or resolved.stat().st_size > _MAX_FILE_BYTES:
            return {"status": "denied", "reason": "file missing or exceeds size limit"}
        content = resolved.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return {"status": "denied", "reason": "file cannot be read safely"}
    raw_lines = content.splitlines()
    lines: list[str] = []
    in_private_key = False
    for line in raw_lines[:_MAX_LINES]:
        if "-----BEGIN " in line and "PRIVATE KEY-----" in line:
            in_private_key = True
            lines.append("[REDACTED: private key block]")
            continue
        if in_private_key:
            if "-----END " in line and "PRIVATE KEY-----" in line:
                in_private_key = False
            lines.append("[REDACTED: private key block]")
            continue
        if _SECRET_LINE.search(line):
            lines.append("[REDACTED: possible secret assignment]")
        else:
            lines.append(line[:2000])
    return {
        "status": "ok",
        "relative_path": rel.as_posix(),
        "line_count_returned": len(lines),
        "truncated": len(raw_lines) > _MAX_LINES,
        "content": "\n".join(lines),
    }


__all__ = ["list_readonly_source_roots", "read_readonly_source_file"]

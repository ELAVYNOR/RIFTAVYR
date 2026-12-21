"""Resolve a safe, repository-relative changed-file set for source scans."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path, PurePosixPath

_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def changed_source_files(
    source_root: str | Path, base_ref: str, *,
    max_changed_files: int | None = None,
    git_timeout_sec: int = 120,
) -> list[Path]:
    """Return existing changed files under ``source_root`` for ``base_ref...HEAD``."""
    # Kept as an ignored keyword for API compatibility with older callers.
    # Diff scope is constrained by the selected Git ref and repository boundary,
    # not by an arbitrary changed-file count.
    del max_changed_files
    if type(git_timeout_sec) is not int or not 1 <= git_timeout_sec <= 3600:
        raise ValueError("git_timeout_sec must be between 1 and 3600")
    root = Path(source_root).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Source root must be a directory")
    if (
        not isinstance(base_ref, str)
        or not _REF_RE.fullmatch(base_ref)
        or base_ref.startswith("-")
        or ".." in base_ref
        or base_ref.endswith("/")
    ):
        raise ValueError("Invalid Git diff base ref")
    ref_to_validate = base_ref if base_ref.startswith("refs/") else f"refs/heads/{base_ref}"
    checked = subprocess.run(
        ["git", "-C", str(root), "check-ref-format", ref_to_validate],
        check=False, capture_output=True, timeout=min(10, git_timeout_sec),
    )
    if checked.returncode:
        raise ValueError("Git diff base ref is not a valid ref")
    result = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR",
         "-z", f"{base_ref}...HEAD"],
        check=True, capture_output=True, timeout=git_timeout_sec,
    )
    names = [name for name in result.stdout.split(b"\0") if name]
    selected: list[Path] = []
    seen: set[str] = set()
    for raw_name in names:
        text = raw_name.decode("utf-8", errors="surrogateescape")
        relative = PurePosixPath(text)
        if relative.is_absolute() or not relative.parts or any(
            part in {"", ".", ".."} for part in relative.parts
        ):
            continue
        candidate = root.joinpath(*relative.parts)
        current = root
        has_symlink = False
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                has_symlink = True
                break
        if has_symlink or not candidate.is_file():
            continue
        try:
            resolved = candidate.resolve(strict=True)
            rel = resolved.relative_to(root).as_posix()
        except (OSError, ValueError):
            continue
        if rel not in seen:
            seen.add(rel)
            selected.append(resolved)
    return selected

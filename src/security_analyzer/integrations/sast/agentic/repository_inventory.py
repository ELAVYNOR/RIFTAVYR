from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

LANGS = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
         ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp"}
MANIFESTS = {"requirements.txt": "pip", "pyproject.toml": "pip", "Pipfile": "pipenv", "package.json": "npm",
             "pom.xml": "maven", "build.gradle": "gradle", "go.mod": "go", "Gemfile": "bundler", "composer.json": "composer"}
FRAMEWORKS = {"flask": "flask", "fastapi": "fastapi", "django": "django", "express": "express", "spring": "spring",
              "sqlalchemy": "sqlalchemy", "koa": "koa", "nestjs": "nestjs", "react": "react", "vue": "vue",
              "angular": "angular", "svelte": "svelte"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".tox", "vendor"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_inventory(root: Path) -> dict[str, Any]:
    """Read-only walk. Symlinks and explicitly excluded generated/vendor trees are not followed."""
    root = root.resolve(strict=True)
    files: list[dict[str, Any]] = []
    manifests: list[str] = []
    skipped: list[dict[str, str]] = []
    dep_chunks: list[str] = []
    unsupported_types: dict[str, int] = {}
    for dirpath, dirnames, names in os.walk(root, followlinks=False):
        excluded_dirs = [
            d for d in dirnames
            if d in SKIP_DIRS or (Path(dirpath) / d).is_symlink()
        ]
        for dirname in excluded_dirs:
            skipped.append({
                "path": (Path(dirpath) / dirname).relative_to(root).as_posix(),
                "reason": ("excluded_generated_or_vendor_tree" if dirname in SKIP_DIRS else "symlink_directory"),
            })
        dirnames[:] = sorted(d for d in dirnames if d not in excluded_dirs)
        for name in sorted(names):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                skipped.append({"path": rel, "reason": "symlink"})
                continue
            try:
                size = p.stat().st_size
            except OSError:
                skipped.append({"path": rel, "reason": "unreadable"})
                continue
            if name in MANIFESTS:
                manifests.append(rel)
                try:
                    with p.open("r", encoding="utf-8", errors="replace") as stream:
                        for chunk in iter(lambda: stream.read(65536), ""):
                            dep_chunks.append(chunk.lower())
                except OSError:
                    skipped.append({"path": rel, "reason": "unreadable_manifest"})
            lang = LANGS.get(p.suffix.lower())
            if lang:
                files.append({"path": rel, "language": lang, "size": size, "sha256": sha256_file(p)})
            elif name not in MANIFESTS:
                extension = p.suffix.lower() or "[no_extension]"
                unsupported_types[extension] = unsupported_types.get(extension, 0) + 1
    dep_text = "".join(dep_chunks)
    langs: dict[str, int] = {}
    for f in files:
        langs[f["language"]] = langs.get(f["language"], 0) + 1
    repo_hash = hashlib.sha256("".join(f"{f['path']}:{f['sha256']}\n" for f in files).encode()).hexdigest()
    return {
        "languages": dict(sorted(langs.items())), "files": files, "skipped": skipped,
        "package_managers": sorted({MANIFESTS[Path(m).name] for m in manifests}), "manifests": manifests,
        "frameworks_from_manifests": sorted({v for k, v in FRAMEWORKS.items() if k in dep_text}),
        "unsupported_file_types": dict(sorted(unsupported_types.items())),
        "repository_sha256": repo_hash, "file_count": len(files),
    }

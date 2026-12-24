"""Validate and atomically apply multi-file changes inside a candidate workspace."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

SKIP = {"state", "logs", "workspaces", "releases", "rollback", "bin", "__pycache__", ".git", "vendor"}
FORBIDDEN_PREFIXES = ("config/", "benchmarks/", "contracts/", "state/", "internal/sandbox/", "internal/patchcheck/",
                      "internal/protected/", "internal/killswitch/", "internal/promotion/", "python/evolution/", "cmd/raee-guard/",
                      "python/continuous/", "python/step4_cli.py")
SUFFIXES = (".py", ".go", ".json", ".yml", ".sql")
MAX_FILES = 12
MAX_BYTES = 200_000


class PatchSetError(ValueError):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def protected_paths(root: Path) -> set[str]:
    manifest = root / "state" / "protected.json"
    return set(json.loads(manifest.read_text(encoding="utf-8"))) if manifest.is_file() else set()


def check_path(root: Path, rel: str, action: str) -> None:
    pure = PurePosixPath(rel)
    if not rel or pure.is_absolute() or ".." in pure.parts or "\\" in rel or str(pure) != rel:
        raise PatchSetError(f"unsafe path {rel!r}")
    if rel.startswith(FORBIDDEN_PREFIXES) or rel in protected_paths(root) or pure.parts[0] in SKIP:
        raise PatchSetError(f"protected path {rel}")
    if pure.suffix not in SUFFIXES and rel not in ("go.mod", "go.sum"):
        raise PatchSetError(f"unsupported file type {rel}")
    is_test = rel.startswith("tests/") or rel.endswith("_test.go") or pure.name.startswith("test_")
    if is_test and action != "create":
        raise PatchSetError(f"existing tests cannot be modified: {rel}")
    current = root
    for part in pure.parts:
        current = current / part
        if current.is_symlink():
            raise PatchSetError(f"symlink in path {rel}")


def public_names(source: str, suffix: str) -> set[str]:
    if suffix == ".py":
        tree = ast.parse(source)
        names = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
                if isinstance(node, ast.ClassDef):
                    names |= {f"{node.name}.{m.name}" for m in node.body if isinstance(m, ast.FunctionDef)}
        return {n for n in names if not n.split(".")[-1].startswith("_")}
    if suffix == ".go":
        return set(re.findall(r"^func\s+(?:\([^)]*\)\s*)?([A-Z]\w*)", source, re.M)) | set(re.findall(r"^type\s+([A-Z]\w*)", source, re.M))
    return set()


def render(root: Path, changes: list[dict[str, Any]]) -> dict[str, tuple[str | None, str]]:
    if not changes or len(changes) > MAX_FILES:
        raise PatchSetError("change set is empty or too large")
    result: dict[str, tuple[str | None, str]] = {}
    for change in changes:
        rel, action = change["path"], change["action"]
        check_path(root, rel, action)
        path = root / rel
        before = path.read_text(encoding="utf-8") if path.is_file() else None
        current = result[rel][1] if rel in result else before
        base = change.get("base_sha256")
        if base and (before is None or sha(path.read_bytes()) != base):
            raise PatchSetError(f"stale source for {rel}")
        if action == "create":
            if current is not None:
                raise PatchSetError(f"{rel} already exists")
            after = change.get("content", "")
        elif action == "write":
            if current is None:
                raise PatchSetError(f"{rel} does not exist")
            after = change.get("content", "")
        elif action == "edit":
            find = change.get("find", "")
            if current is None or not find or current.count(find) != 1:
                raise PatchSetError(f"expected context not found exactly once in {rel}")
            after = current.replace(find, change.get("replace", ""), 1)
        else:
            raise PatchSetError(f"unknown action {action}")
        if not after.strip() or len(after.encode()) > MAX_BYTES:
            raise PatchSetError(f"invalid resulting content for {rel}")
        result[rel] = (before, after)
    for rel, (before, after) in result.items():
        suffix = PurePosixPath(rel).suffix
        try:
            if suffix == ".json":
                json.loads(after)
            removed = public_names(before, suffix) - public_names(after, suffix) if before else set()
            if suffix == ".py":
                ast.parse(after)
        except (SyntaxError, json.JSONDecodeError) as exc:
            raise PatchSetError(f"invalid syntax in {rel}: {exc}") from exc
        if removed:
            raise PatchSetError(f"public interface removed from {rel}: {sorted(removed)}")
    return result


def static_check(guard: Path | None, changes: list[dict[str, Any]]) -> None:
    code = [c for c in changes if c["path"].endswith((".py", ".go"))]
    if not code:
        return
    if guard is None or not guard.is_file():
        raise PatchSetError("patch checker unavailable")
    for change in code:
        patch = {"file": change["path"], "find": change.get("find", ""),
                 "replace": change.get("replace", change.get("content", ""))}
        proc = subprocess.run([str(guard), "patch"], input=json.dumps(patch), capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise PatchSetError(f"patch check rejected {change['path']}: {proc.stdout.strip() or proc.stderr.strip()}")


def copy_tree(source: Path, dest: Path) -> None:
    def ignore(directory: str, names: list[str]) -> list[str]:
        top = Path(directory) == source
        return [n for n in names if (Path(directory) / n).is_symlink() or n == "__pycache__" or (top and n in SKIP)]

    shutil.copytree(source, dest, ignore=ignore)


def apply(root: Path, base: Path, changes: list[dict[str, Any]]) -> dict[str, Any]:
    rendered = render(root, changes)
    staging = base / "candidate.tmp"
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True)
    copy_tree(root, base / "original")
    copy_tree(root, staging)
    manifest = []
    for rel, (before, after) in sorted(rendered.items()):
        path = staging / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(after, encoding="utf-8")
        manifest.append({"path": rel, "created": before is None, "before_sha256": sha(before.encode()) if before is not None else "",
                         "after_sha256": sha(after.encode())})
    staging.rename(base / "candidate")
    return {"files": manifest, "changes": changes}


def verify_manifest(base: Path, manifest: dict[str, Any]) -> list[str]:
    def hashes(top: Path) -> dict[str, str]:
        return {p.relative_to(top).as_posix(): sha(p.read_bytes()) for p in top.rglob("*") if p.is_file() and "__pycache__" not in p.parts}

    old, new = hashes(base / "original"), hashes(base / "candidate")
    listed = {f["path"] for f in manifest["files"]}
    return sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k) and k not in listed)

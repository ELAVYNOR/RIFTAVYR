"""Repository index: Python ast, Go AST tool, call graph, tests, disconnected code."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any

SKIP_DIRS = {"__pycache__", ".git", "state", "logs", "workspaces", "releases", "candidates", "benchmarks", "node_modules", "bin"}
ENTRY_NAMES = {"main", "init", "handle_request", "run", "cli"}
GO_FUNC = re.compile(r"^func\s+(?:\((?P<recv>[^)]*)\)\s*)?(?P<name>[A-Za-z_]\w*)\s*\(", re.M)
GO_TYPE = re.compile(r"^type\s+(\w+)\s+(struct|interface)", re.M)
GO_IMPORT_BLOCK = re.compile(r"import\s*\((.*?)\)", re.S)
GO_IMPORT_ONE = re.compile(r'^import\s+(?:\w+\s+)?"([^"]+)"', re.M)
GO_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
GO_KEYWORDS = {"if", "for", "func", "switch", "return", "make", "len", "append", "new", "panic", "string", "int", "error", "range", "select", "defer", "go"}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iter_files(root: Path) -> list[Path]:
    out = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.suffix not in (".py", ".go"):
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        out.append(path)
    return out


def _py_file(rel: str, source: str) -> dict[str, Any]:
    info: dict[str, Any] = {"language": "python", "symbols": [], "imports": [], "calls": {}, "syntax_error": ""}
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        info["syntax_error"] = str(exc)
        return info
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            info["imports"] += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            info["imports"].append(node.module)

    def collect(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{node.name}"
                kind = "class" if isinstance(node, ast.ClassDef) else "function"
                info["symbols"].append({"name": name, "kind": kind, "line": node.lineno, "end_line": getattr(node, "end_lineno", node.lineno)})
                if kind == "function":
                    called = set()
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            f = sub.func
                            called.add(f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else "")
                    info["calls"][name] = sorted(c for c in called if c)
                else:
                    collect(node.body, f"{name}.")
    collect(tree.body, "")
    module_calls = {n.func.id if isinstance(n.func, ast.Name) else n.func.attr for n in ast.walk(tree)
                    if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))}
    info["module_calls"] = sorted(module_calls)
    return info


def _go_file(source: str) -> dict[str, Any]:
    imports = []
    for block in GO_IMPORT_BLOCK.findall(source):
        imports += re.findall(r'"([^"]+)"', block)
    imports += GO_IMPORT_ONE.findall(source)
    symbols, calls = [], {}
    matches = list(GO_FUNC.finditer(source))
    for i, m in enumerate(matches):
        body = source[m.end(): matches[i + 1].start() if i + 1 < len(matches) else len(source)]
        recv = (m.group("recv") or "").split()[-1].lstrip("*") if m.group("recv") else ""
        name = f"{recv}.{m.group('name')}" if recv else m.group("name")
        symbols.append({"name": name, "kind": "method" if recv else "function", "line": source[:m.start()].count("\n") + 1})
        calls[name] = sorted({c for c in GO_CALL.findall(body) if c not in GO_KEYWORDS})
    for m in GO_TYPE.finditer(source):
        symbols.append({"name": m.group(1), "kind": m.group(2), "line": source[:m.start()].count("\n") + 1})
    return {"language": "go", "symbols": symbols, "imports": sorted(set(imports)), "calls": calls, "module_calls": sorted({c for v in calls.values() for c in v}), "syntax_error": ""}


def _go_ast_tool(root: Path) -> dict[str, dict[str, Any]] | None:
    from runtime_paths import runtime_file

    binary = runtime_file(root / "bin" / "qaee-index")
    if not binary.is_file():
        return None
    try:
        out = subprocess.run([str(binary), str(root)], capture_output=True, text=True, timeout=120, check=True)
        return json.loads(out.stdout)
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return None


def build_index(root: str | Path) -> dict[str, Any]:
    root = Path(root).resolve()
    go_tool = _go_ast_tool(root)
    files: dict[str, dict[str, Any]] = {}
    for path in _iter_files(root):
        rel = path.relative_to(root).as_posix()
        data = path.read_bytes()
        text = data.decode("utf-8", errors="replace")
        if path.suffix == ".py":
            info = _py_file(rel, text)
        else:
            info = go_tool.get(rel) if go_tool and rel in go_tool else _go_file(text)
            info["parser"] = "go/ast" if go_tool and rel in go_tool else "regex"
        info.update(path=rel, sha256=_sha(data), lines=text.count("\n") + 1, is_test=path.name.endswith("_test.go") or path.name.startswith("test_") or "/tests/" in f"/{rel}")
        files[rel] = info
    index = {"root": str(root), "files": files, "root_hash": _sha(json.dumps({k: v["sha256"] for k, v in sorted(files.items())}).encode())}
    index["call_graph"] = _call_graph(files)
    index["module_graph"] = _module_graph(files)
    return index


def _call_graph(files: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    defs: dict[str, list[str]] = {}
    for rel, info in files.items():
        if info["is_test"]:
            continue
        for sym in info["symbols"]:
            if sym["kind"] in ("function", "method"):
                defs.setdefault(sym["name"].split(".")[-1], []).append(f"{rel}::{sym['name']}")
    graph: dict[str, list[str]] = {}
    for rel, info in files.items():
        for caller, callees in info["calls"].items():
            targets = sorted({t for c in callees for t in defs.get(c, []) if t != f"{rel}::{caller}"})
            graph[f"{rel}::{caller}"] = targets
    return graph


def _module_name(rel: str) -> str:
    parts = Path(rel).with_suffix("").parts
    if parts and parts[0] == "python":
        parts = parts[1:]
    return ".".join(parts)


def _module_graph(files: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    by_module = {_module_name(rel): rel for rel, i in files.items() if i["language"] == "python"}
    by_pkg: dict[str, list[str]] = {}
    for rel, i in files.items():
        if i["language"] == "go":
            by_pkg.setdefault(str(Path(rel).parent.as_posix()), []).append(rel)
    graph: dict[str, list[str]] = {}
    for rel, info in files.items():
        deps = set()
        for imp in info["imports"]:
            if info["language"] == "python":
                for cand in (imp, imp + ".__init__"):
                    if cand in by_module:
                        deps.add(by_module[cand])
                head = imp.split(".")[0]
                if head in by_module and head != imp:
                    deps.add(by_module[head])
            else:
                tail = imp.split("riftavyr_evolution/", 1)[-1] if "riftavyr_evolution/" in imp else ""
                for f in by_pkg.get(tail, []):
                    deps.add(f)
        graph[rel] = sorted(deps - {rel})
    return graph


def callers_of(index: dict[str, Any], rel: str) -> list[str]:
    return sorted({src for src, deps in index["module_graph"].items() if rel in deps})


def affected_by(index: dict[str, Any], rel: str, depth: int = 3) -> list[str]:
    seen, frontier = {rel}, [rel]
    for _ in range(depth):
        nxt = []
        for f in frontier:
            for c in callers_of(index, f):
                if c not in seen:
                    seen.add(c)
                    nxt.append(c)
        frontier = nxt
    return sorted(seen - {rel})


def tests_for(index: dict[str, Any], rel: str) -> list[str]:
    targets = {rel, *affected_by(index, rel)}
    stem = Path(rel).stem
    found = set()
    for path, info in index["files"].items():
        if not info["is_test"]:
            continue
        if targets & set(index["module_graph"].get(path, [])) or stem in path or any(stem in imp for imp in info["imports"]):
            found.add(path)
    same_pkg = [p for p, i in index["files"].items() if i["is_test"] and Path(p).parent == Path(rel).parent and rel.endswith(".go")]
    return sorted(found | set(same_pkg))


def disconnected(index: dict[str, Any]) -> dict[str, list[str]]:
    root = Path(index["root"])
    mods = []
    for rel, info in index["files"].items():
        if info["is_test"] or info["language"] != "python" or rel.endswith("__init__.py"):
            continue
        text = (root / rel).read_text(encoding="utf-8", errors="replace")
        if "__main__" in text or callers_of(index, rel):
            continue
        mods.append(rel)
    called = {t for targets in index["call_graph"].values() for t in targets}
    funcs = [f"{rel}::{s['name']}" for rel, info in index["files"].items() if not info["is_test"] for s in info["symbols"]
             if s["kind"] == "function" and "." not in s["name"] and not s["name"].startswith("_") and s["name"] not in ENTRY_NAMES
             and f"{rel}::{s['name']}" not in called and not any(s["name"] in i["module_calls"] for r, i in index["files"].items() if r != rel)]
    return {"modules": sorted(mods), "functions": sorted(funcs)}


def duplicated(index: dict[str, Any], min_len: int = 3) -> list[list[str]]:
    seen: dict[str, list[str]] = {}
    for rel, info in index["files"].items():
        for sym in info["symbols"]:
            if sym["kind"] == "function" and not sym["name"].startswith("_") and "." not in sym["name"]:
                seen.setdefault(sym["name"], []).append(rel)
    return sorted([sorted(v) for k, v in seen.items() if len(set(v)) >= 2 and len(k) >= min_len and k not in ENTRY_NAMES])


def config_links(root: Path, index: dict[str, Any]) -> dict[str, list[str]]:
    keys = set(re.findall(r"^([a-z_]+):", (root / "config" / "settings.yml").read_text(encoding="utf-8"), re.M))
    keys |= {k.lower() for k in re.findall(r"^([A-Z][A-Z_]+)\s*:", (root / "config" / "settings.py").read_text(encoding="utf-8"), re.M)}
    links: dict[str, list[str]] = {}
    for rel in index["files"]:
        text = (root / rel).read_text(encoding="utf-8", errors="replace")
        used = sorted(k for k in keys if k in text.lower())
        if used:
            links[rel] = used
    return links


def save_index(root: str | Path, index: dict[str, Any]) -> Path:
    from runtime_paths import runtime_file

    out = runtime_file(Path(root) / "state" / "code_index.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(index, sort_keys=True), encoding="utf-8")
    tmp.replace(out)
    return out


def symbol_source(root: Path, rel: str, name: str, index: dict[str, Any], max_lines: int = 80) -> str:
    info = index["files"].get(rel)
    if not info:
        return ""
    for sym in info["symbols"]:
        if sym["name"] == name:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            start = sym["line"] - 1
            end = min(sym.get("end_line", start + max_lines), start + max_lines)
            return "\n".join(lines[start:end])
    return ""

"""Route discovery from source. Stores route strings, methods, files and lines only."""
from __future__ import annotations

import re
from pathlib import Path

_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "vendor"}
_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt", ".go", ".rb", ".php"}
_PATTERNS = (
    ("python-or-node", re.compile(
        r"""[@.](?P<m>get|post|put|patch|delete|route)\(\s*['\"](?P<p>/[^'\"]*)['\"]""", re.I)),
    ("spring", re.compile(
        r"""@(?P<m>Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*)?['\"](?P<p>/[^'\"]*)['\"]""")),
    ("go", re.compile(
        r'''\.(?P<m>GET|POST|PUT|PATCH|DELETE|Handle|HandleFunc)\(\s*"(?P<p>/[^"]*)"''')),
    ("django", re.compile(r"""\bpath\(\s*['\"](?P<p>[^'\"]+)['\"]\s*,""")),
)


def normalize_route(route: str) -> str:
    """Normalize common dynamic route parameter styles."""
    route = route.split("?", 1)[0]
    if not route.startswith("/"):
        route = "/" + route
    route = re.sub(r"<[^>]+>|:[A-Za-z_][\w]*|\{[^}]*\}", "{}", route)
    return route.rstrip("/") or "/"


def extract_routes(source_root: Path, paths: list[Path] | None = None) -> list[dict]:
    routes: list[dict] = []
    candidates = paths if paths is not None else source_root.rglob("*")
    for path in (sorted(candidates) if paths is not None else candidates):
        if path.is_symlink() or not path.is_file() or path.suffix not in _EXTENSIONS:
            continue
        if _SKIP_DIRS & set(path.relative_to(source_root).parts):
            continue
        try:
            stream = path.open("r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        relative = path.relative_to(source_root).as_posix()
        with stream:
            for number, line_text in enumerate(stream, start=1):
                for framework, pattern in _PATTERNS:
                    match = pattern.search(line_text)
                    if not match:
                        continue
                    method = (match.groupdict().get("m") or "ANY").upper()
                    if method in {"ROUTE", "REQUEST", "HANDLE", "HANDLEFUNC"}:
                        method = "ANY"
                    routes.append({
                        "method": method, "route": normalize_route(match.group("p")),
                        "path": relative, "line": number, "framework": framework,
                    })
                    break
    return routes


def attach_sources(findings, routes, *, window: int = 80):
    """Attach the nearest preceding route to a finding, without source text."""
    from dataclasses import replace

    by_file: dict[str, list[dict]] = {}
    for route in routes:
        by_file.setdefault(route["path"], []).append(route)
    output = []
    for finding in findings:
        best = None
        if finding.line is not None:
            for route in by_file.get(finding.path, []):
                if 0 <= finding.line - route["line"] <= window:  # noqa: SIM102
                    if best is None or route["line"] > best["line"]:
                        best = route
        output.append(replace(finding, source=f"{best['method']} {best['route']}") if best else finding)
    return tuple(output)

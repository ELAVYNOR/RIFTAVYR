from __future__ import annotations

import ast
import re
from typing import Any

SOURCE_ATTRS = {"args", "form", "json", "values", "cookies", "headers", "files", "data", "GET", "POST", "body",
                "query_params", "get_json", "get_data"}
SINKS: dict[str, tuple[str, str]] = {  # dotted-suffix -> (sink_type, CWE)
    "execute": ("sql", "CWE-89"), "executemany": ("sql", "CWE-89"), "raw": ("sql", "CWE-89"),
    "os.system": ("command", "CWE-78"), "os.popen": ("command", "CWE-78"),
    "subprocess.run": ("command", "CWE-78"), "subprocess.call": ("command", "CWE-78"),
    "subprocess.Popen": ("command", "CWE-78"), "subprocess.check_output": ("command", "CWE-78"),
    "eval": ("code_eval", "CWE-95"), "exec": ("code_eval", "CWE-95"),
    "pickle.loads": ("deserialization", "CWE-502"), "yaml.load": ("deserialization", "CWE-502"),
    "open": ("file", "CWE-22"), "send_file": ("file", "CWE-22"),
    "requests.get": ("http", "CWE-918"), "requests.post": ("http", "CWE-918"), "requests.request": ("http", "CWE-918"),
    "httpx.get": ("http", "CWE-918"), "httpx.post": ("http", "CWE-918"), "urlopen": ("http", "CWE-918"),
    "render_template_string": ("template", "CWE-79"), "Markup": ("template", "CWE-79"),
    "redirect": ("redirect", "CWE-601"),
}
SANITIZERS = {"int", "float", "bool", "escape", "quote", "secure_filename", "basename", "fullmatch", "uuid", "UUID",
              "html.escape", "shlex.quote", "bleach.clean", "abspath_checked"}
SANITIZER_PREFIXES = ("validate", "sanitize", "clean_", "is_safe")
_SANITIZER_SINKS = {
    "int": {"sql", "command"}, "float": {"sql", "command"}, "bool": {"sql", "command"},
    "escape": {"template"}, "html.escape": {"template"}, "bleach.clean": {"template"},
    "shlex.quote": {"command"}, "secure_filename": {"file"}, "basename": {"file"},
    "uuid": {"sql"},
    "UUID": {"sql", "file"}, "fullmatch": set(),
}
ROUTE_VERBS = {"route", "get", "post", "put", "delete", "patch"}
AUTH_MARKERS = ("login_required", "jwt_required", "require_auth", "authenticated", "get_current_user",
                "token_required", "auth_required", "permission_classes", "verify_token")
AUTHZ_MARKERS = ("roles_required", "role_required", "permission_required", "has_role", "admin_required",
                 "require_role", "require_permission", "is_admin", "check_permission", "get_current_admin")


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Subscript):
        return dotted(node.value)
    return ""


def _is_sanitizer(name: str) -> bool:
    last = name.rsplit(".", 1)[-1]
    return name in SANITIZERS or last in SANITIZERS or last.startswith(SANITIZER_PREFIXES)


def _sink_of(name: str):
    if name in SINKS:
        return SINKS[name]
    for key, val in SINKS.items():
        if "." in key and name.endswith("." + key.split(".")[-1]) and name.split(".")[-2:] == key.split("."):
            return val
    last = name.rsplit(".", 1)[-1]
    if last in ("execute", "executemany", "raw"):
        return SINKS[last]
    return None


class _Env:
    def __init__(self) -> None:
        self.tainted: dict[str, set[str]] = {}
        self.sanitized: dict[str, tuple[set[str], list[str]]] = {}


def _taint(node: ast.AST, env: _Env) -> tuple[set[str], list[str]]:
    """Return (origins, sanitizers_applied). Sanitizer calls cut the taint but are recorded."""
    if isinstance(node, ast.Call):
        name = dotted(node.func)
        if _is_sanitizer(name):
            origins: set[str] = set()
            applied: list[str] = [name]
            for child in list(node.args) + [kw.value for kw in node.keywords]:
                child_origins, child_sanitizers = _taint(child, env)
                origins.update(child_origins)
                applied.extend(child_sanitizers)
            return origins, applied
    if isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
        name = dotted(node)
        if name.startswith("request.") and name.split(".")[1] in SOURCE_ATTRS:
            return {name.split(".")[0] + "." + name.split(".")[1]}, []
    if isinstance(node, ast.Name):
        if node.id in env.tainted:
            return set(env.tainted[node.id]), []
        if node.id in env.sanitized:
            origins, sanitizers = env.sanitized[node.id]
            return set(origins), list(sanitizers)
        return set(), []
    origins: set[str] = set()
    sans: list[str] = []
    for child in ast.iter_child_nodes(node):
        o, s = _taint(child, env)
        origins |= o
        sans += s
    return origins, sans


def _built(node: ast.AST) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    return isinstance(node, ast.Call) and dotted(node.func).endswith(".format")


def _decorator_info(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    info: dict[str, Any] = {"routes": [], "auth": False, "authz": False, "markers": []}
    for dec in fn.decorator_list:
        text = ast.unparse(dec)
        name = dotted(dec)
        last = name.rsplit(".", 1)[-1]
        if isinstance(dec, ast.Call) and last in ROUTE_VERBS and dec.args and isinstance(dec.args[0], ast.Constant):
            methods = [last.upper()] if last != "route" else ["GET"]
            for kw in dec.keywords:
                if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    methods = [str(e.value).upper() for e in kw.value.elts if isinstance(e, ast.Constant)]
            info["routes"].append({"path": str(dec.args[0].value), "methods": methods})
        if any(m in text for m in AUTH_MARKERS):
            info["auth"] = True
            info["markers"].append(text[:80])
        if any(m in text for m in AUTHZ_MARKERS):
            info["authz"] = True
            info["markers"].append(text[:80])
    for default in list(fn.args.defaults) + list(fn.args.kw_defaults):
        if default is not None:
            text = ast.unparse(default)
            if "Depends" in text and any(m in text for m in AUTH_MARKERS):
                info["auth"] = True
                info["markers"].append(text[:80])
            if "Depends" in text and any(m in text for m in AUTHZ_MARKERS):
                info["authz"] = True
                info["markers"].append(text[:80])
    return info


def _analyze_function(fn, rel: str, lines: list[str], params_tainted: bool) -> dict[str, Any]:
    env = _Env()
    params = [a.arg for a in fn.args.args if a.arg not in ("self", "cls", "request")]
    if params_tainted:
        for p in params:
            env.tainted[p] = {f"param:{p}"}
    flows: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    body_nodes = sorted((n for n in ast.walk(fn) if hasattr(n, "lineno")), key=lambda n: (n.lineno, n.col_offset))
    for node in body_nodes:
        if isinstance(node, ast.Assign):
            origins, sans = _taint(node.value, env)
            for target in node.targets:
                for t in ([target] if isinstance(target, ast.Name) else
                          [e for e in getattr(target, "elts", []) if isinstance(e, ast.Name)]):
                    if origins and sans:
                        env.tainted.pop(t.id, None)
                        env.sanitized[t.id] = (set(origins), list(dict.fromkeys(sans)))
                    elif origins:
                        env.tainted[t.id] = origins
                        env.sanitized.pop(t.id, None)
                    else:
                        env.tainted.pop(t.id, None)
                        if sans:
                            env.sanitized[t.id] = (set(), list(dict.fromkeys(sans)))
                        else:
                            env.sanitized.pop(t.id, None)
        elif isinstance(node, ast.Call):
            name = dotted(node.func)
            arg_nodes = list(node.args) + [k.value for k in node.keywords]
            per_arg = [_taint(a, env) for a in node.args]
            calls.append({"callee": name, "line": node.lineno,
                          "arg_origins": [sorted(o) for o, _ in per_arg]})
            sink = _sink_of(name)
            if sink and arg_nodes:
                first = arg_nodes[0]
                origins, sans = _taint(first, env)
                all_sans = list(sans)
                if not origins and not all_sans:
                    continue
                if sink[0] == "sql" and not _built(first) and not origins:
                    continue
                valid_sanitizers = [
                    sanitizer for sanitizer in all_sans
                    if _SANITIZER_SINKS.get(sanitizer, set()) and sink[0] in _SANITIZER_SINKS[sanitizer]
                ]
                status = "sanitized" if valid_sanitizers else "unsanitized"
                if sink[0] == "sql" and origins and not _built(first) and not valid_sanitizers:
                    status = "unsanitized"
                flows.append({
                    "sink_type": sink[0], "cwe": sink[1], "sink_call": name, "file": rel, "line": node.lineno,
                    "function": fn.name, "origins": sorted(origins), "sanitizers": all_sans, "status": status,
                    "sink_expr": lines[node.lineno - 1].strip()[:240] if node.lineno <= len(lines) else "",
                    "constructed_string": _built(first),
                })
    return {"flows": flows, "calls": calls, "params": params}


def _import_bindings(rel: str, tree: ast.AST) -> dict[str, dict[str, str]]:
    """Capture explicit import aliases so cross-file calls can be resolved without guessing."""
    from pathlib import PurePosixPath

    parent = list(PurePosixPath(rel).parent.parts)
    symbols: dict[str, str] = {}
    modules: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            base = parent[:]
            if node.level:
                base = base[:max(0, len(base) - (node.level - 1))]
            if node.module:
                base.extend(part for part in node.module.split(".") if part)
            module = ".".join(base)
            for alias in node.names:
                if alias.name != "*":
                    symbols[alias.asname or alias.name] = f"{module}.{alias.name}".strip(".")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                modules[local] = alias.name
    return {"symbols": symbols, "modules": modules}


def _module_file(module: str, analyses: dict[str, dict[str, Any]]) -> str | None:
    base = module.replace(".", "/")
    for candidate in (base + ".py", base + "/__init__.py"):
        if candidate in analyses:
            return candidate
    return None


def _resolve_local_function(
    rel: str,
    callee: str,
    analyses: dict[str, dict[str, Any]],
    functions_by_name: dict[str, list[tuple[str, dict[str, Any]]]],
) -> tuple[str, dict[str, Any]] | None:
    bindings = analyses.get(rel, {}).get("import_bindings") or {}
    target = (bindings.get("symbols") or {}).get(callee)
    if target:
        module, _, function_name = target.rpartition(".")
        target_file = _module_file(module, analyses)
        fn = (analyses.get(target_file, {}).get("functions") or {}).get(function_name) if target_file else None
        if fn:
            return target_file, fn
    if "." in callee:
        prefix, _, suffix = callee.partition(".")
        module = (bindings.get("modules") or {}).get(prefix)
        target_file = _module_file(module, analyses) if module else None
        fn = (analyses.get(target_file, {}).get("functions") or {}).get(suffix) if target_file else None
        return (target_file, fn) if fn else None
    candidates = functions_by_name.get(callee, [])
    return candidates[0] if len(candidates) == 1 else None


def _django_routes(
    tree: ast.AST,
    rel: str,
    functions: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Extract local Django path()/re_path() bindings without guessing imported views."""
    routes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or dotted(node.func).rsplit(".", 1)[-1] not in {"path", "re_path", "url"}:
            continue
        if len(node.args) < 2 or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
            continue
        view_name = dotted(node.args[1]).rsplit(".", 1)[-1]
        fn = functions.get(view_name)
        if not fn:
            continue
        methods = ["GET"]
        method_inferred = False
        # Explicit method decorators are authoritative; otherwise GET is only a
        # conservative inventory default and runtime correlation remains required.
        for decorator in fn.get("decorators", {}).get("markers", []):
            match = re.search(r"require_http_methods\s*\(\s*\[([^]]+)\]", decorator)
            if match:
                found = re.findall(r"['\"]([A-Za-z]+)['\"]", match.group(1))
                if found:
                    methods = [item.upper() for item in found]
                    method_inferred = True
        key = (str(node.args[0].value), view_name)
        if key in seen:
            continue
        seen.add(key)
        routes.append({
            "path": str(node.args[0].value),
            "methods": methods,
            "handler": view_name,
            "file": rel,
            "line": int(getattr(node, "lineno", fn.get("line", 1))),
            "auth_required": bool(fn.get("decorators", {}).get("auth") or fn.get("uses_auth_context")),
            "authz_checked": bool(fn.get("decorators", {}).get("authz") or fn.get("uses_authz_context")),
            "auth_markers": list(fn.get("decorators", {}).get("markers") or []),
            "framework_route_source": "django_urlpatterns",
            "methods_explicit": method_inferred,
        })
    return routes


def analyze_python(rel: str, text: str) -> dict[str, Any]:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return {"error": f"syntax_error:{exc.lineno}", "functions": {}, "flows": [], "routes": [], "models": [],
                "imports": []}
    lines = text.splitlines()
    imports = sorted({(n.module or "").split(".")[0] if isinstance(n, ast.ImportFrom) else a.name.split(".")[0]
                      for n in ast.walk(tree) for a in (n.names if isinstance(n, (ast.Import, ast.ImportFrom)) else [])
                      if isinstance(n, (ast.Import, ast.ImportFrom))})
    models = [n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
              and any(dotted(b) in ("models.Model", "db.Model", "Base", "declarative_base") for b in n.bases)]
    functions: dict[str, Any] = {}
    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        deco = _decorator_info(fn)
        res = _analyze_function(fn, rel, lines, params_tainted=True)
        body_text = " ".join(
            ast.unparse(n) for n in ast.walk(fn)
            if isinstance(n, (ast.Name, ast.Attribute, ast.Call))
        )
        uses_user = "current_user" in body_text
        uses_auth_context = any(marker in body_text for marker in (
            "request.user", "is_authenticated", "request.auth", "request.identity",
        ))
        uses_authz_context = any(marker in body_text for marker in (
            "has_perm", "has_perms", "is_staff", "is_superuser", "check_permission",
            "has_role", "require_permission",
        ))
        functions[fn.name] = {"name": fn.name, "file": rel, "line": fn.lineno,
                              "end_line": getattr(fn, "end_lineno", fn.lineno), "params": res["params"],
                              "calls": res["calls"], "flows": res["flows"], "decorators": deco,
                              "uses_current_user": uses_user, "uses_auth_context": uses_auth_context,
                              "uses_authz_context": uses_authz_context}
    routes = []
    for f in functions.values():
        for r in f["decorators"]["routes"]:
            routes.append({"path": r["path"], "methods": r["methods"], "handler": f["name"], "file": rel,
                           "line": f["line"], "auth_required": f["decorators"]["auth"] or f["uses_current_user"] or f["uses_auth_context"],
                           "authz_checked": f["decorators"]["authz"] or f["uses_authz_context"],
                           "auth_markers": f["decorators"]["markers"]})
    routes.extend(_django_routes(tree, rel, functions))
    return {"functions": functions, "routes": routes, "models": models, "imports": imports,
            "import_bindings": _import_bindings(rel, tree)}


def trace_flows(analyses: dict[str, dict[str, Any]], *, max_call_depth: int = 8) -> list[dict[str, Any]]:
    """Trace route-originated taint through uniquely resolved local calls across files.

    Ambiguous/dynamic calls remain unresolved. Traversal is bounded and cycle-safe;
    results are static evidence for review, never runtime confirmation.
    """
    functions_by_name: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for rel, analysis in analyses.items():
        for name, fn in (analysis.get("functions") or {}).items():
            functions_by_name.setdefault(name, []).append((rel, fn))

    def substitute(origins: set[str], env: dict[str, set[str]]) -> set[str]:
        mapped: set[str] = set()
        for origin in origins:
            if origin.startswith("param:"):
                mapped.update(env.get(origin.split(":", 1)[1], set()))
            else:
                mapped.add(origin)
        return mapped

    output: list[dict[str, Any]] = []
    for route_rel, analysis in sorted(analyses.items()):
        for route in analysis.get("routes", []):
            root_fn = (analysis.get("functions") or {}).get(route["handler"])
            if not root_fn:
                continue
            route_label = f"{','.join(route['methods'])} {route['path']}"
            root_env = {
                param: {f"param:{route['handler']}.{param}"}
                for param in root_fn.get("params", [])
            }
            visited: set[tuple[str, str]] = set()

            def walk(current_rel: str, fn: dict[str, Any], env: dict[str, set[str]],
                     chain: list[str], depth: int) -> None:
                key = (current_rel, str(fn.get("name") or ""))
                if key in visited or depth > max_call_depth:  # noqa: B023
                    return
                visited.add(key)  # noqa: B023
                for flow in fn.get("flows", []):
                    origins = substitute(set(flow.get("origins") or []), env)
                    if not origins:
                        continue
                    output.append({
                        **flow, "origins": sorted(origins), "route": route_label,  # noqa: B023
                        "call_chain": list(chain), "reachable": True,
                        "chain_resolved": True, "auth_required": bool(route.get("auth_required")),  # noqa: B023
                        "source_file": route_rel,  # noqa: B023
                    })
                for call in fn.get("calls", []):
                    resolved = _resolve_local_function(
                        current_rel, str(call.get("callee") or ""), analyses, functions_by_name
                    )
                    if resolved is None:
                        continue
                    child_rel, child_fn = resolved
                    child_env: dict[str, set[str]] = {}
                    child_params = list(child_fn.get("params") or [])
                    arg_origins = call.get("arg_origins") or []
                    for index, param in enumerate(child_params):
                        origins = set(arg_origins[index] or []) if index < len(arg_origins) else set()
                        child_env[param] = substitute(origins, env)
                    if any(child_env.values()):
                        walk(child_rel, child_fn, child_env,
                             [*chain, str(child_fn.get("name") or "")], depth + 1)
                visited.remove(key)  # noqa: B023

            walk(route_rel, root_fn, root_env, [str(root_fn.get("name") or route["handler"])], 0)

    seen: set[tuple[Any, ...]] = set()
    unique: list[dict[str, Any]] = []
    for flow in output:
        key = (flow.get("file"), flow.get("line"), flow.get("sink_type"),
               tuple(flow.get("call_chain") or []), flow.get("route"))
        if key not in seen:
            seen.add(key)
            unique.append(flow)
    return unique


_JS_SRC = re.compile(r"\breq\.(query|body|params|headers|cookies)\b")
_JS_SINKS = [(re.compile(r"\.(query|execute|raw)\s*\("), "sql", "CWE-89"),
             (re.compile(r"\b(exec|execSync|spawn)\s*\("), "command", "CWE-78"),
             (re.compile(r"\beval\s*\("), "code_eval", "CWE-95"),
             (re.compile(r"\bfs\.(readFile|readFileSync|createReadStream)\s*\("), "file", "CWE-22"),
             (re.compile(r"\b(axios\.\w+|fetch)\s*\("), "http", "CWE-918")]
_JS_ROUTE = re.compile(r"\b(?:app|router)\.(get|post|put|delete|patch)\(\s*['\"]([^'\"]+)['\"](.*)")
_JS_AUTH = re.compile(r"\b(auth|authenticate|requireAuth|isAuthenticated|verifyToken|passport\.authenticate)\b")
_JS_AUTHZ = re.compile(r"\b(requireRole|isAdmin|authorize|checkPermission|hasRole)\b")


def analyze_javascript(rel: str, text: str) -> dict[str, Any]:
    """Heuristic (non-AST) analysis; results are labelled method=regex so the reviewer treats them cautiously."""
    lines = text.splitlines()
    routes, flows = [], []
    starts = [i for i, ln in enumerate(lines) if _JS_ROUTE.search(ln)]
    for n, i in enumerate(starts):
        m = _JS_ROUTE.search(lines[i])
        end = starts[n + 1] if n + 1 < len(starts) else len(lines)
        block = lines[i:end]
        header = lines[i]
        routes.append({"path": m.group(2), "methods": [m.group(1).upper()], "handler": f"{rel}:{i + 1}", "file": rel,
                       "line": i + 1, "auth_required": bool(_JS_AUTH.search(header)),
                       "authz_checked": bool(_JS_AUTHZ.search(header)), "auth_markers": []})
        tainted: set[str] = set()
        for off, ln in enumerate(block):
            assign = re.match(r"\s*(?:const|let|var)\s+(\w+)\s*=\s*(.*)", ln)
            if assign and _JS_SRC.search(assign.group(2)):
                tainted.add(assign.group(1))
            for rx, kind, cwe in _JS_SINKS:
                if rx.search(ln) and (_JS_SRC.search(ln) or any(re.search(rf"\b{t}\b", ln) for t in tainted)):
                    flows.append({"sink_type": kind, "cwe": cwe, "file": rel, "line": i + off + 1, "function": f"route@{i + 1}",
                                  "origins": ["req.input"], "sanitizers": [], "status": "unsanitized",
                                  "sink_expr": ln.strip()[:240], "route": f"{m.group(1).upper()} {m.group(2)}",
                                  "call_chain": [f"route@{i + 1}"], "reachable": True, "chain_resolved": True,
                                  "auth_required": bool(_JS_AUTH.search(header)), "method": "regex",
                                  "constructed_string": "`" in ln or "+" in ln})
    return {"functions": {}, "routes": routes, "flows": flows, "models": [], "imports": []}

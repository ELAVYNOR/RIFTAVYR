"""Step-by-step static audit of the whole RIFTAVYR project (`riftavyr audit project`).

Every step must be 100% clean before the next one starts. Steps:
  1 syntax       every .py file parses
  2 imports      every security_analyzer module imports (finds missing deps / broken imports)
  3 registry     stage registry integrity (ids, dependencies, order, artifacts)
  4 wiring       every registered stage has a real runner wired in main.py
  5 stubs        no NotImplementedError / stub-only functions / TODO-FIXME markers in src
  6 swallowed    no `except ...: pass` that silently hides failures
  7 hygiene      ledger, branding boundary, entry point (existing ProjectVerifier checks)
  8 tests        pytest actually executed (only with --run-tests)
"""
from __future__ import annotations

import ast
import importlib
import os
import pkgutil
import sys
import traceback
from pathlib import Path
from typing import Any, Callable

from .diagnostics import diagnose, last_exception_line, traceback_location
from .project_verifier import IGNORED, ProjectVerifier

Problem = dict[str, Any]  # {"path","line","error","fix"}
STUB_MARKERS = ("TODO", "FIXME", "XXX", "HACK", "NOT IMPLEMENTED", "PLACEHOLDER")


class ProjectAudit:
    def __init__(self, root: Path, run_tests: bool = False, test_timeout: int = 1800,
                 full_import_profile: bool = False) -> None:
        self.root = Path(root).resolve()
        self.run_tests = run_tests
        self.test_timeout = test_timeout
        self.full_import_profile = full_import_profile
        self.import_warnings: list[Problem] = []
        self.src = self.root / "src"
        if str(self.src) not in sys.path:
            sys.path.insert(0, str(self.src))
        if str(self.root) not in sys.path:
            sys.path.insert(0, str(self.root))

    # ---- helpers --------------------------------------------------------
    def _py(self, base: Path):
        for cur, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in IGNORED and not (Path(cur) / d).is_symlink()]
            for name in files:
                if name.endswith(".py"):
                    yield Path(cur) / name

    def _rel(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root).as_posix()
        except ValueError:
            return str(path)

    # ---- steps ------------------------------------------------------------
    def step_syntax(self) -> list[Problem]:
        out: list[Problem] = []
        for path in self._py(self.root):
            try:
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (SyntaxError, UnicodeError, OSError) as exc:
                out.append({"path": self._rel(path), "line": getattr(exc, "lineno", 0) or 0,
                            "error": f"{type(exc).__name__}: {exc}", "fix": "Fix the syntax error on that line."})
        return out

    def step_imports(self) -> list[Problem]:
        out: list[Problem] = []
        self.import_warnings = []
        seen_missing: set[str] = set()
        seen_warnings: set[str] = set()
        try:
            package = importlib.import_module("security_analyzer")
        except Exception:  # noqa: BLE001
            text = traceback.format_exc()
            return [{"path": "security_analyzer/__init__.py", "line": 0, "error": last_exception_line(text) or text[-400:],
                     "fix": "Install the project first: pip install -e \".[dev]\""}]
        optional_hint = {"playwright": "browser", "textual": "ui", "reportlab": "reporting", "pydantic": "agents",
                         "mcp": "integrations", "litellm": "agent", "agents": "agent", "docker": "agent",
                         "cvss": "agent", "pypdf": "agent", "markdown_it": "agent", "boto3": "agent", "rich": "agent"}
        for info in pkgutil.walk_packages(package.__path__, prefix="security_analyzer."):
            if ".tests" in info.name or info.name.endswith("__main__"):
                continue
            try:
                importlib.import_module(info.name)
            except BaseException as exc:  # noqa: BLE001 - SystemExit from a module is also a defect
                if isinstance(exc, KeyboardInterrupt):
                    raise
                text = traceback.format_exc()
                fix = (diagnose(text) or [{"fix": "Open the file and fix the failing import."}])[0]["fix"]
                missing = getattr(exc, "name", None)
                missing_top = missing.split(".")[0] if missing else None
                if missing_top and missing_top in optional_hint:
                    fix = f"pip install -e \".[{optional_hint[missing_top]}]\"   (provides '{missing}')"
                    if missing_top not in seen_warnings:
                        seen_warnings.add(missing_top)
                        loc = traceback_location(text, self.root) or {}
                        warning = {"path": loc.get("file") or info.name, "line": loc.get("line", 0),
                                   "error": f"WARNING (optional dependency): {info.name}: {last_exception_line(text) or type(exc).__name__}",
                                   "fix": fix}
                        self.import_warnings.append(warning)
                        if self.full_import_profile:
                            out.append(warning)
                    continue
                dedupe_key = missing_top or info.name
                if dedupe_key in seen_missing:
                    continue
                seen_missing.add(dedupe_key)
                loc = traceback_location(text, self.root) or {}
                out.append({"path": loc.get("file") or info.name, "line": loc.get("line", 0),
                            "error": f"{info.name}: {last_exception_line(text) or type(exc).__name__}", "fix": fix})
        return out

    def step_registry(self) -> list[Problem]:
        out: list[Problem] = []
        try:
            from security_analyzer.core.stage_registry import STAGE_DEFINITIONS
        except Exception as exc:  # noqa: BLE001
            return [{"path": "core/stage_registry.py", "line": 0, "error": f"{type(exc).__name__}: {exc}", "fix": "Fix the registry import."}]
        ids = [d.stage_id for d in STAGE_DEFINITIONS]
        pos = {s: i for i, s in enumerate(ids)}
        for dup in sorted({s for s in ids if ids.count(s) > 1}):
            out.append({"path": "core/stage_registry.py", "line": 0, "error": f"duplicate stage id '{dup}'", "fix": "Stage ids must be unique."})
        for d in STAGE_DEFINITIONS:
            for dep in d.dependencies:
                if dep not in pos:
                    out.append({"path": "core/stage_registry.py", "line": 0, "error": f"{d.stage_id} depends on unknown stage '{dep}'", "fix": "Fix the dependency name."})
                elif pos[dep] >= pos[d.stage_id]:
                    out.append({"path": "core/stage_registry.py", "line": 0, "error": f"{d.stage_id} depends on later stage '{dep}'", "fix": "Reorder so dependencies come first."})
            if not d.artifacts:
                out.append({"path": "core/stage_registry.py", "line": 0, "error": f"{d.stage_id} declares NO artifacts, so its completion can never be verified",
                            "fix": "Declare at least one ArtifactSpec for the stage."})
        return out

    def step_wiring(self) -> list[Problem]:
        out: list[Problem] = []
        try:
            from security_analyzer import main as qmain
            from security_analyzer.core.stage_registry import STAGE_DEFINITIONS
        except Exception as exc:  # noqa: BLE001
            return [{"path": "main.py", "line": 0, "error": f"{type(exc).__name__}: {exc}", "fix": "Fix main.py imports first (step 2)."}]

        class Recorder:  # captures register_runner calls without running anything
            definitions = {d.stage_id: d for d in STAGE_DEFINITIONS}
            def __init__(self) -> None: self.runners: dict[str, Any] = {}
            def register_runner(self, stage_id, runner): self.runners[stage_id] = runner
            def validate_runner_registry(self) -> None: return None

        rec = Recorder()
        try:
            qmain.register_available_stages(rec)  # type: ignore[arg-type]
        except Exception as exc:  # noqa: BLE001
            return [{"path": "main.py", "line": 0, "error": f"register_available_stages crashed: {type(exc).__name__}: {exc}",
                     "fix": "Fix register_available_stages (a stage adapter fails to build)."}]
        for d in STAGE_DEFINITIONS:
            runner = rec.runners.get(d.stage_id)
            if runner is None:
                out.append({"path": "main.py", "line": 0, "error": f"stage '{d.stage_id}' ({d.title}) has NO runner registered - it is not implemented/wired",
                            "fix": "Implement the runner and register it in register_available_stages()."})
            elif not callable(runner):
                out.append({"path": "main.py", "line": 0, "error": f"runner for '{d.stage_id}' is not callable", "fix": "Register a function or adapter.run."})
        return out

    # Reviewed, intentional cases (not stubs). Anything else still fails the audit.
    REVIEWED_INTENTIONAL = {
        ("integrations/proxy/intelligence.py", "NotImplementedError"),  # metadata-only provider needs Burp bridge
        ("agent_engine/telemetry/logging.py", "stream"),  # logging.Handler compatibility shim
    }

    def step_stubs(self) -> list[Problem]:
        out: list[Problem] = []
        # (see REVIEWED_INTENTIONAL)
        for path in self._py(self.src / "security_analyzer"):
            try:
                text = path.read_text(encoding="utf-8")
                tree = ast.parse(text)
            except (OSError, SyntaxError, UnicodeError):
                continue
            protocol_functions: set[int] = set()

            def _collect_protocol_functions(node: ast.AST, in_protocol_class: bool = False,
                                            _found: set[int] = protocol_functions) -> None:
                if isinstance(node, ast.ClassDef):
                    in_protocol_class = any(
                        (isinstance(base, ast.Name) and base.id == "Protocol")
                        or (isinstance(base, ast.Attribute) and base.attr == "Protocol")
                        or (isinstance(base, ast.Subscript) and isinstance(base.value, (ast.Name, ast.Attribute))
                            and getattr(base.value, "id", getattr(base.value, "attr", "")) == "Protocol")
                        for base in node.bases
                    )
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and in_protocol_class:
                    _found.add(id(node))
                for child in ast.iter_child_nodes(node):
                    _collect_protocol_functions(child, in_protocol_class, _found)

            _collect_protocol_functions(tree)
            for node in ast.walk(tree):
                if isinstance(node, ast.Raise) and node.exc is not None:
                    target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
                    if isinstance(target, ast.Name) and target.id == "NotImplementedError":
                        if any(self._rel(path).endswith(f) and k == "NotImplementedError" for f, k in self.REVIEWED_INTENTIONAL):
                            continue
                        out.append({"path": self._rel(path), "line": node.lineno, "error": "raises NotImplementedError (feature not implemented)",
                                    "fix": "Implement it, or remove the dead code path."})
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    body = [b for b in node.body if not (isinstance(b, ast.Expr) and isinstance(getattr(b, "value", None), ast.Constant)
                                                          and isinstance(b.value.value, str))]
                    is_stub = body and all(isinstance(b, ast.Pass) or (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant)
                                                                        and b.value.value is Ellipsis) for b in body)
                    decorated_abstract = any(
                        any(token in ast.unparse(d) for token in ("abstractmethod", "abstractproperty", "@overload", "overload"))
                        for d in node.decorator_list)
                    reviewed = any(self._rel(path).endswith(f) and k == node.name for f, k in self.REVIEWED_INTENTIONAL)
                    if is_stub and not decorated_abstract and not reviewed and not node.name.startswith("__") \
                            and id(node) not in protocol_functions:
                        out.append({"path": self._rel(path), "line": node.lineno, "error": f"function '{node.name}' has an empty (stub) body",
                                    "fix": "Implement the function or delete it."})
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#") and any(m in stripped.upper() for m in STUB_MARKERS):
                    out.append({"path": self._rel(path), "line": lineno, "error": f"unfinished-work marker: {stripped[:100]}",
                                "fix": "Finish the work and remove the marker."})
        return out

    def step_swallowed(self) -> list[Problem]:
        out: list[Problem] = []
        for path in self._py(self.src / "security_analyzer"):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except (OSError, SyntaxError, UnicodeError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and len(node.body) == 1:
                    body = node.body[0]
                    swallowed = isinstance(body, ast.Pass) or (
                        isinstance(body, ast.Expr) and isinstance(body.value, ast.Constant)
                        and body.value.value is Ellipsis) or (
                        isinstance(body, ast.Return)
                        and (body.value is None or (isinstance(body.value, ast.Constant) and body.value.value is None)))
                    if not swallowed:
                        continue

                    def _is_broad(handler_type: ast.expr | None) -> bool:
                        if handler_type is None:
                            return True
                        if isinstance(handler_type, ast.Name):
                            return handler_type.id in {"Exception", "BaseException"}
                        if isinstance(handler_type, ast.Attribute):
                            return handler_type.attr in {"Exception", "BaseException"}
                        if isinstance(handler_type, ast.Tuple):
                            return any(_is_broad(elt) for elt in handler_type.elts)
                        return False

                    if _is_broad(node.type):
                        out.append({"path": self._rel(path), "line": node.lineno,
                                    "error": "broad `except: pass/.../return None` silently hides failures (a stage can look healthy while broken)",
                                    "fix": "Log the exception, record it via coverage.record_request_failure / skipped_check, or narrow the exception type."})
        return out

    def step_hygiene(self) -> list[Problem]:
        result = ProjectVerifier(self.root).verify(run_tests=False)
        out: list[Problem] = []
        for check in result["checks"]:
            if check["id"] in {"pytest_execution"}:
                continue
            if check["status"] in {"FAILED", "WARNING"}:
                out.append({"path": check["id"], "line": 0, "error": f"{check['status']}: {check['detail'][:300]}",
                            "fix": "See the check description; " + ("; ".join(check.get("paths", [])[:5]) if check.get("paths") else "fix the item named.")})
        return out

    def step_tests(self) -> list[Problem]:
        if not self.run_tests:
            return [{"path": "pytest", "line": 0, "error": "tests were NOT executed - nothing proves they pass",
                     "fix": "Re-run with: riftavyr audit project --run-tests"}]
        result = ProjectVerifier(self.root).verify(run_tests=True, test_timeout=self.test_timeout)
        out: list[Problem] = []
        for check in result["checks"]:
            if check["id"] == "pytest_execution" and check["status"] != "PASSED":
                out.append({"path": "pytest", "line": 0, "error": check["detail"][-3000:], "fix": "Fix the failing tests shown above (first failure first)."})
        return out

    def steps(self) -> list[tuple[str, str, Callable[[], list[Problem]]]]:
        return [("syntax", "Python syntax of every file", self.step_syntax),
                ("imports", "Every module imports (dependencies present)", self.step_imports),
                ("registry", "Stage registry integrity", self.step_registry),
                ("wiring", "Every stage has a real runner wired", self.step_wiring),
                ("stubs", "No stubs / NotImplemented / TODO markers", self.step_stubs),
                ("swallowed", "No silently swallowed failures", self.step_swallowed),
                ("hygiene", "Ledger, branding boundary, entry point", self.step_hygiene),
                ("tests", "Test suite actually executed and passing", self.step_tests)]


def run_gated(audit: ProjectAudit, *, interactive: bool, out=print) -> tuple[int, list[dict[str, Any]]]:
    """Run steps in order; stop at the first step that is not clean. Returns (exit_code, report)."""
    report: list[dict[str, Any]] = []
    steps = audit.steps()
    for index, (step_id, title, fn) in enumerate(steps, 1):
        while True:
            out(f"\n>> AUDIT STEP {index}/{len(steps)} {step_id}: {title} ...")
            try:
                problems = fn()
            except Exception:  # noqa: BLE001 - audit must fail closed
                problems = [{"path": step_id, "line": 0, "error": "audit step crashed: " + traceback.format_exc()[-1200:], "fix": "Fix riftavyr_audit/project_audit.py."}]
            if not problems:
                out(f"[PASS 100%] {title}")
                warnings = (getattr(audit, "import_warnings", [])
                            if step_id == "imports" and not getattr(audit, "full_import_profile", False) else [])
                for warning in warnings:
                    where = f"{warning['path']}:{warning['line']}" if warning.get("line") else warning["path"]
                    out(f"  - {where}\n      WARNING: {warning['error']}\n      FIX  : {warning['fix']}")
                report.append({"step": step_id, "verdict": "PASSED", "problems": [], "warnings": warnings})
                break
            out(f"[NOT 100%] {title} - {len(problems)} problem(s):")
            for p in problems[:40]:
                where = f"{p['path']}:{p['line']}" if p.get("line") else p["path"]
                out(f"  - {where}\n      ERROR: {p['error']}\n      FIX  : {p['fix']}")
            if len(problems) > 40:
                out(f"  ... {len(problems) - 40} more (see --json report)")
            report.append({"step": step_id, "verdict": "FAILED", "problems": problems})
            if not interactive:
                out(f"\nSTOPPED at step {index} ({step_id}). Fix it and run again; later steps are not run.")
                return 1, report
            try:
                answer = input("Fix the files, then press [r] to re-check this step, or [q] to quit > ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = "q"
            if answer != "r":
                out(f"STOPPED at step {index} ({step_id}).")
                return 1, report
            report.pop()
            _purge_project_modules()
    out("\nALL AUDIT STEPS PASSED 100%.")
    return 0, report


def _purge_project_modules() -> None:
    prefixes = ("security_analyzer", "riftavyr_audit")
    for name in [m for m in sys.modules
                 if any(m == prefix or m.startswith(prefix + ".") for prefix in prefixes)]:
        sys.modules.pop(name, None)
    importlib.invalidate_caches()

"""Build and test the original and candidate in isolation, then compare."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

PROLOGUE = ('set -e; export HOME=/tmp GOCACHE=/tmp/gocache GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local '
            'PYTHONDONTWRITEBYTECODE=1 PATH="$PATH:/usr/local/go/bin:/usr/lib/go/bin"; cp -r "$RAEE_INPUT" /tmp/w; cd /tmp/w; ')
PY_COMPILE = ("python3 -c \"import ast,pathlib;[ast.parse(p.read_text(),str(p)) for p in pathlib.Path('python').rglob('*.py')]\"")
PY_IMPORT = ("cd python && python3 -c \"import importlib,pathlib;[importlib.import_module('.'.join(p.with_suffix('').parts)) "
             "for p in sorted(pathlib.Path('.').rglob('*.py')) if p.name not in ('__init__.py','__main__.py') and len(p.parts)>1]\"")
CHECKS = (
    ("python_syntax", PY_COMPILE, True),
    ("python_imports", PY_IMPORT, True),
    ("python_unit_and_integration", "python3 -m unittest discover -s tests -p 'test_*.py'", True),
    ("go_build", "go build ./...", True),
    ("go_vet", "go vet ./...", True),
    ("go_unit", "go test ./...", True),
    ("go_protocol", "go test ./internal/protocol/...", True),
    ("go_race", "go test -race ./internal/...", False),
)

Runner = Callable[[Path, str, int], dict[str, Any]]


def guard_runner(guard: Path) -> Runner:
    goroot = subprocess.run(["go", "env", "GOROOT"], capture_output=True, text=True).stdout.strip() if shutil.which("go") else ""
    toolchain = f'export PATH="{goroot}/bin:$PATH"; ' if goroot else ""

    def run(workspace: Path, script: str, timeout: int) -> dict[str, Any]:
        proc = subprocess.run([str(guard), "exec", "--input", str(workspace), "--timeout", str(timeout), "--script", PROLOGUE + toolchain + script],
                              capture_output=True, text=True, timeout=timeout + 60)
        if proc.returncode != 0:
            raise RuntimeError(f"sandbox unavailable: {proc.stderr.strip()[:300]}")
        return json.loads(proc.stdout)

    return run


def vendor(workspace: Path) -> str:
    if not (workspace / "go.mod").is_file() or not shutil.which("go"):
        return ""
    proc = subprocess.run(["go", "mod", "vendor"], cwd=workspace, capture_output=True, text=True, timeout=600)
    return "" if proc.returncode == 0 else proc.stderr.strip()[-500:]


def new_dependencies(base: Path, files: list[dict[str, Any]]) -> list[str]:
    local = {p.stem for p in (base / "candidate" / "python").glob("*")}
    found = set()
    for entry in files:
        rel = entry["path"]
        if rel == "go.mod":
            old = set((base / "original" / rel).read_text().split("\n"))
            found |= {line.strip() for line in (base / "candidate" / rel).read_text().split("\n") if line not in old and line.strip()}
        if not rel.endswith(".py"):
            continue
        for node in ast.walk(ast.parse((base / "candidate" / rel).read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and node.module and node.level == 0 else []
            found |= {n.split(".")[0] for n in names} - local - set(sys.stdlib_module_names)
    return sorted(found)


def run_checks(workspace: Path, runner: Runner, timeout: int = 600) -> dict[str, dict[str, Any]]:
    vendor_error = vendor(workspace)
    results = {}
    for name, script, required in CHECKS:
        if name.startswith("go_") and not (workspace / "go.mod").is_file():
            continue
        if name == "python_unit_and_integration" and not (workspace / "tests").is_dir():
            continue
        if name.startswith("go_") and vendor_error:
            results[name] = {"passed": False, "required": required, "output": vendor_error, "duration_ms": 0}
            continue
        out = runner(workspace, script, timeout)
        passed = out["exit_code"] == 0 and not out["timed_out"]
        reason = ""
        if name == "python_unit_and_integration" and passed:
            ran = re.search(r"\bRan\s+(\d+)\s+tests?\b", out["stdout"] + out["stderr"])
            if not ran or int(ran.group(1)) == 0:
                passed, reason = False, "zero tests discovered\n"
        results[name] = {"passed": passed, "required": required,
                         "timed_out": out["timed_out"], "duration_ms": out["duration_ms"],
                         "output": reason + (out["stdout"] + out["stderr"])[-1500:]}
    return results


def validate(base: Path, manifest: dict[str, Any], runner: Runner) -> dict[str, Any]:
    original = run_checks(base / "original", runner)
    candidate = run_checks(base / "candidate", runner)
    reasons = []
    deps = new_dependencies(base, manifest["files"])
    if deps:
        reasons.append(f"unapproved new dependencies: {deps}")
    for name, result in candidate.items():
        before = original.get(name, {}).get("passed", False)
        if before and not result["passed"]:
            reasons.append(f"regression in {name}")
        elif result["required"] and not result["passed"]:
            reasons.append(f"{name} fails")
    if not candidate:
        reasons.append("no validation checks ran")
    comparison = {n: {"before": original.get(n, {}).get("passed"), "after": r["passed"],
                      "duration_delta_ms": r["duration_ms"] - original.get(n, {}).get("duration_ms", 0)} for n, r in candidate.items()}
    return {"accepted": not reasons, "reasons": reasons, "new_dependencies": deps, "original": original,
            "candidate": candidate, "comparison": comparison}

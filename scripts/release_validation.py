#!/usr/bin/env python3
"""Unified release acceptance, wheel verification and release maintenance commands.

Commands:
  acceptance [--report PATH] [--run-tests] [--integration] [--slow]
  verify-wheel
  validate-release [TARGET]
  migrate-legacy-outputs
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Release acceptance implementation (kept as module-level API).

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
EXPECTED_DEFAULT_STAGES = 21
EXPECTED_MAX_STAGES = 27
REQUIRED_STEP_FILES = (
    "src/security_analyzer/exploitation/proof.py",
    "src/security_analyzer/exploitation/result_processor.py",
    "src/security_analyzer/intelligence/exploit_chains/integration.py",
    "src/security_analyzer/deep_checks/authz_matrix.py",
    "src/security_analyzer/deep_checks/workflow_state.py",
    "src/security_analyzer/integrations/sast/agentic/workflow.py",
    "src/security_analyzer/intelligence/delegation.py",
    "src/security_analyzer/verification/critic.py",
    "src/security_analyzer/reconciliation/root_cause.py",
    "src/security_analyzer/agent_engine/skills/validate.py",
    "src/security_analyzer/agent_engine/agents/factory.py",
)


def _result(name: str, status: str, detail: str = "") -> dict[str, str]:
    return {"check": name, "status": status, "detail": detail}


def validate_graph(definitions: Iterable[Any]) -> tuple[bool, str]:
    items = tuple(definitions)
    ids = [str(item.stage_id) for item in items]
    if len(ids) != len(set(ids)):
        return False, "duplicate stage IDs"
    known = set(ids)
    graph: dict[str, set[str]] = {}
    for item in items:
        deps = set(item.dependencies) | set(getattr(item, "optional_dependencies", ()))
        missing = deps - known
        if missing:
            return False, f"{item.stage_id} references missing dependencies: {sorted(missing)}"
        graph[item.stage_id] = deps
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(node: str) -> bool:
        if node in visiting:
            return False
        if node in visited:
            return True
        visiting.add(node)
        for dep in graph[node]:
            if not visit(dep):
                return False
        visiting.remove(node)
        visited.add(node)
        return True

    if not all(visit(node) for node in graph):
        return False, "stage dependency cycle detected"
    return True, f"{len(items)} stages; unique IDs, known dependencies, acyclic graph"


def _tracked_env_files(root: Path) -> list[str] | None:
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True, timeout=10
        )
    except (OSError, subprocess.SubprocessError):
        return None
    tracked = [p.decode("utf-8", "replace") for p in proc.stdout.split(b"\0") if p]
    return [p for p in tracked if (Path(p).name == ".env" or
            (Path(p).name.startswith(".env.") and Path(p).name != ".env.example"))]


def run_audit(root: Path) -> dict[str, Any]:
    checks: list[dict[str, str]] = []
    required = ("pyproject.toml", "uv.lock", ".gitignore", ".dockerignore", ".env.example",
                ".github/workflows/ci.yml")
    missing = [name for name in required if not (root / name).is_file()]
    checks.append(_result("release_files", "PASS" if not missing else "FAIL",
                          "all required release files present" if not missing else f"missing: {missing}"))

    absent = [name for name in REQUIRED_STEP_FILES if not (root / name).exists()]
    checks.append(_result("step_1_to_3_carryover", "PASS" if not absent else "FAIL",
                          "required implementation surfaces present" if not absent else f"missing: {absent}"))

    sys.path.insert(0, str(root / "src"))
    try:
        from security_analyzer.core.stage_registry import definitions_for_config
        default_defs = definitions_for_config({})
        full_defs = definitions_for_config({
            "source": {"path": str(root)},
            "agents": {"enabled": True},
            "ai_triage": {"enabled": True, "decision_stage": True},
            "remediation": {"enabled": True},
        })
        default_ok = len(default_defs) == EXPECTED_DEFAULT_STAGES
        full_ok = len(full_defs) == EXPECTED_MAX_STAGES
        graph_ok, graph_detail = validate_graph(full_defs)
        stage_ok = default_ok and full_ok and graph_ok
        detail = (f"default={len(default_defs)}/{EXPECTED_DEFAULT_STAGES}; "
                  f"max={len(full_defs)}/{EXPECTED_MAX_STAGES}; {graph_detail}")
        checks.append(_result("pipeline_stage_registry", "PASS" if stage_ok else "FAIL", detail))
    except Exception as exc:  # noqa: BLE001 - preserve the bootstrap failure in the audit report
        checks.append(_result("pipeline_stage_registry", "FAIL", f"{type(exc).__name__}: {exc}"))

    bad_artifacts: list[str] = []
    git_available = (root / ".git").exists() and shutil_which("git") is not None
    if git_available:
        try:
            tracked = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True,
                                     check=True, timeout=10).stdout.split(b"\0")
            for raw in tracked:
                if not raw:
                    continue
                rel = raw.decode("utf-8", "replace")
                path = Path(rel)
                if path.suffix in {".pyc", ".pyo"} or "__pycache__" in path.parts or path.name.endswith((".orig", ".rej")):
                    bad_artifacts.append(rel)
        except (OSError, subprocess.SubprocessError):
            git_available = False
    if not git_available:
        # A ZIP has no index; ignore runtime __pycache__ directories created by pytest/imports,
        # but reject bytecode accidentally stored outside those generated directories.
        for folder in (root / "src", root / "tests", root / "scripts"):
            if folder.exists():
                for path in folder.rglob("*"):
                    if path.is_file() and "__pycache__" not in path.parts and (path.suffix in {".pyc", ".pyo"} or path.name.endswith((".orig", ".rej"))):
                        bad_artifacts.append(str(path.relative_to(root)))
    checks.append(_result("source_tree_hygiene", "PASS" if not bad_artifacts else "FAIL",
                          "no generated bytecode or patch rejects tracked in source tree" if not bad_artifacts
                          else f"generated artifacts: {bad_artifacts[:30]}"))

    tracked_env = _tracked_env_files(root)
    if tracked_env is None:
        checks.append(_result("tracked_environment_secrets", "SKIP", "Git metadata unavailable"))
    else:
        checks.append(_result("tracked_environment_secrets", "PASS" if not tracked_env else "FAIL",
                              "no .env credential files tracked" if not tracked_env
                              else f"credential files tracked: {tracked_env}"))

    uv = shutil_which("uv")
    if uv:
        try:
            proc = subprocess.run([uv, "lock", "--check"], cwd=root, capture_output=True,
                                  text=True, timeout=45, check=False)
            checks.append(_result("uv_lock", "PASS" if proc.returncode == 0 else "FAIL",
                                  (proc.stdout + proc.stderr).strip()[-1200:]))
        except (OSError, subprocess.TimeoutExpired) as exc:
            checks.append(_result("uv_lock", "FAIL", type(exc).__name__))
    else:
        checks.append(_result("uv_lock", "SKIP", "uv executable not installed"))

    checks.append(_result("hypothesis_dev_dependency", "PASS" if importlib.util.find_spec("hypothesis")
                          else "BLOCKED", "installed" if importlib.util.find_spec("hypothesis")
                          else "missing in this interpreter; install with: uv sync --extra dev --locked"))
    checks.append(_result("agent_optional_dependency", "PASS" if importlib.util.find_spec("agents")
                          else "OPTIONAL", "agents package available" if importlib.util.find_spec("agents")
                          else "optional agent extra not installed; install with: uv sync --extra dev --extra agent --locked"))

    # These checks cannot be truthfully inferred from a source archive or mocked tests.
    for name, detail in (
        ("burp_live_acceptance", "requires a running Burp Suite Professional instance and valid API credentials"),
        ("mcp_live_acceptance", "requires a reachable authenticated MCP test server"),
        ("docker_native_parity", "requires Docker daemon and equivalent native/Docker lab runs"),
        ("authorized_lab_acceptance", "requires an explicitly authorized isolated vulnerable application"),
        ("full_pipeline_27_stage_run", "requires local toolchain, scope, network policy and full 27-stage execution"),
    ):
        checks.append(_result(name, "MANUAL", detail))

    statuses = {item["status"] for item in checks}
    blockers = [item for item in checks if item["status"] in {"FAIL", "BLOCKED", "MANUAL"}]
    return {
        "schema_version": "1.0",
        "project": "QUIVER",
        "root": str(root),
        "status": "RELEASE_ACCEPTANCE_OPEN" if blockers else "STATIC_ACCEPTANCE_PASSED",
        "checks": checks,
        "blocking_or_manual_items": blockers,
        "summary": {status: sum(1 for item in checks if item["status"] == status)
                    for status in sorted(statuses)},
    }


def shutil_which(command: str) -> str | None:
    import shutil
    return shutil.which(command)


def main_acceptance_impl() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write JSON report to this path")
    parser.add_argument("--run-tests", action="store_true", help="run pytest -q after static checks")
    parser.add_argument("--integration", action="store_true", help="also run pytest -m integration -v")
    parser.add_argument("--slow", action="store_true", help="also run pytest -m slow -v")
    args = parser.parse_args()
    report = run_audit(ROOT)
    if args.run_tests:
        commands = [[sys.executable, "-m", "pytest", "-q"]]
        if args.integration:
            commands.append([sys.executable, "-m", "pytest", "-m", "integration", "-v"])
        if args.slow:
            commands.append([sys.executable, "-m", "pytest", "-m", "slow", "-v"])
        for command in commands:
            try:
                proc = subprocess.run(command, cwd=ROOT, text=True, capture_output=True,
                                      timeout=3600, check=False)
                status = "PASS" if proc.returncode == 0 else "FAIL"
                report["checks"].append(_result("command:" + " ".join(command), status,
                                                (proc.stdout + proc.stderr)[-5000:]))
            except subprocess.TimeoutExpired:
                report["checks"].append(_result("command:" + " ".join(command), "FAIL", "timed out after 3600 seconds"))
        report["blocking_or_manual_items"] = [item for item in report["checks"]
            if item["status"] in {"FAIL", "BLOCKED", "MANUAL"}]
        report["status"] = "RELEASE_ACCEPTANCE_OPEN" if report["blocking_or_manual_items"] else "STATIC_ACCEPTANCE_PASSED"
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.report:
        destination = args.report.expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(rendered + "\n", encoding="utf-8")
    return 1 if any(item["status"] in {"FAIL", "BLOCKED"} for item in report["checks"]) else 0




_SOURCES = {
'verify-wheel': '"""Verify an installed Quiver wheel. Run outside the source tree: python -I verify_wheel.py"""\nfrom __future__ import annotations\n\nimport asyncio\nimport importlib\nimport os\nimport subprocess\nimport sys\nimport tempfile\nfrom pathlib import Path\n\n\ndef main() -> int:\n    with tempfile.TemporaryDirectory() as tmp:\n        config = Path(tmp) / "config"\n        config.mkdir()\n        (config / "settings.yaml").write_text("assessment: {}\\n")\n        os.environ["QUIVER_PROJECT_ROOT"] = tmp\n\n        for name in ("ai_agent", "qito", "security_analyzer", "quiver_evolution", "ai_agent.api",\n                     "security_analyzer.ai.gateway"):\n            module = importlib.import_module(name)\n            assert "site-packages" in module.__file__, f"{name} imported from {module.__file__}"\n\n        from ai_agent.prompts.registry import PromptRegistry\n        from ai_agent.skills.registry import SkillRegistry\n\n        prompts, skills = PromptRegistry(), SkillRegistry()\n        prompts.load_library()\n        assert "AUTHORITATIVE SCOPE" in prompts.require("scope").render(system_prompt_context={\n            "assessment_mode": "inactive", "authorized_targets": [], "allowed_hosts": [], "allowed_ports": [],\n            "excluded_paths": [], "mcp_available": False, "targets": []})\n        assert skills.load_library() > 0\n\n        from ai.prompts import build_request\n        from ai.providers import OfflineProvider\n        from integrations.ai_agent_client import EvolutionAIClient\n\n        root = Path(importlib.import_module("quiver_evolution").__file__).parent\n        offline = OfflineProvider("offline", {"kind": "offline", "model": "o", "local": True})\n        with EvolutionAIClient(root, usage_db=Path(tmp) / "usage.db", providers={"offline": offline}) as client:\n            client.cfg["routes"] = {"root_cause": ["offline"]}\n            context = {"evidence_ids": ["ev:1"], "items": [], "repeat_count": 2,\n                       "rule_diagnosis": {"cause": "wrong_probe", "confidence": 0.74}}\n            request = build_request("root_cause", context, "diagnose")\n            assert client.call(request).ok\n            assert asyncio.run(client.acall(request)).ok\n        # a worker process must resolve the installed packages without the source tree\n        code = ("import quiver_evolution; from ai.router import ModelRouter; "\n                "from integrations.registration import ensure_registered; ensure_registered()")\n        subprocess.run([sys.executable, "-I", "-c", code], cwd=tmp, check=True, timeout=60)\n    print(f"installed package verified ({len(prompts.ids())} prompts, {len(skills)} skills)")\n    return 0\n\n\nif __name__ == "__main__":\n    sys.exit(main())\n',
'validate-release': '#!/usr/bin/env bash\nset -Eeuo pipefail\n\nPYTHON_BIN="${PYTHON:-python3}"\nPROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"\ncd "$PROJECT_ROOT"\n\nAUDIT_ROOT="$PROJECT_ROOT/output/audit"\nVALIDATION_ROOT="$AUDIT_ROOT/validation"\nmkdir -p "$VALIDATION_ROOT"\n\nexport PYTHONPATH="$PROJECT_ROOT/src:$PROJECT_ROOT${PYTHONPATH:+:$PYTHONPATH}"\n\n"$PYTHON_BIN" -m compileall -q src/security_analyzer quiver_audit scripts\n"$PYTHON_BIN" scripts/architecture_audit.py semantic \\\n  --root "$PROJECT_ROOT" \\\n  --out "$AUDIT_ROOT/stage1/semantic"\n\n"$PYTHON_BIN" scripts/architecture_audit.py callgraph \\\n  --root "$PROJECT_ROOT" \\\n  --out "$AUDIT_ROOT/stage_callgraph"\n\n"$PYTHON_BIN" scripts/architecture_audit.py restriction-review \\\n  --root "$PROJECT_ROOT"\n\nfor pass in 1 2 3; do\n  "$PYTHON_BIN" -m pytest -q \\\n    >"$VALIDATION_ROOT/pytest-pass-${pass}.log" 2>&1\ndone\n\n"$PYTHON_BIN" -m quiver_audit project \\\n  --root "$PROJECT_ROOT" \\\n  --run-tests \\\n  --non-interactive \\\n  --json "$VALIDATION_ROOT/project-audit.json" \\\n  >"$VALIDATION_ROOT/project-audit.log" 2>&1\n\nif [[ -n "${1:-}" ]]; then\n  "$PYTHON_BIN" -m quiver_audit scan "$1" --output-root output \\\n    >"$VALIDATION_ROOT/scan-audit-${1}.log" 2>&1\nfi\n\nprintf \'QUIVER release validation passed. Evidence: %s\\n\' "$VALIDATION_ROOT"\n',
'migrate-legacy-outputs': '#!/usr/bin/env bash\nset -Eeuo pipefail\n\nPROJECT_ROOT="${QUIVER_PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"\ncd "$PROJECT_ROOT"\n\nmkdir -p output/agent_runs output/audit/stage1/previous_semantic\n\nif [[ -d quiver_agent_runs ]]; then\n  shopt -s dotglob nullglob\n  for source in quiver_agent_runs/*; do\n    [[ -e "$source" ]] || continue\n    destination="output/agent_runs/$(basename "$source")"\n    if [[ -e "$destination" ]]; then\n      printf \'CONFLICT: %s already exists; refusing to overwrite %s\\n\' "$source" "$destination" >&2\n      exit 1\n    fi\n    mv -- "$source" "$destination"\n  done\n  rmdir quiver_agent_runs\nfi\n\nif [[ -d quiver_stage1_audit/semantic ]]; then\n  cp -a quiver_stage1_audit/semantic/. output/audit/stage1/previous_semantic/\n  rm -rf -- quiver_stage1_audit\nfi\n\nwhile IFS= read -r -d \'\' duplicate_dir; do\n  scan_dir="${duplicate_dir%/analysis/agent}"\n  removable=true\n  while IFS= read -r -d \'\' duplicate; do\n    name="$(basename "$duplicate")"\n    case "$name" in\n      adaptive_investigation.json|agent_quality.json|agent_engine_findings.json|agent_memory_summary.json|agent_investigation.json) ;;\n      *) removable=false; break ;;\n    esac\n    canonical="$scan_dir/analysis/$name"\n    if [[ ! -f "$canonical" ]] || ! cmp -s "$duplicate" "$canonical"; then\n      removable=false\n      break\n    fi\n  done < <(find "$duplicate_dir" -mindepth 1 -maxdepth 1 -type f -print0)\n  if find "$duplicate_dir" -mindepth 1 -maxdepth 1 ! -type f -print -quit | grep -q .; then\n    removable=false\n  fi\n  if [[ "$removable" == true ]]; then\n    rm -rf -- "$duplicate_dir"\n  fi\ndone < <(find output -type d -path \'*/analysis/agent\' -prune -print0)\n\nprintf \'Legacy output migration complete. All retained agent/audit artifacts are under output/.\\n\'\n',
}

def _run_shell(name: str, args: list[str]) -> int:
    source = _SOURCES[name]
    fd, temporary = tempfile.mkstemp(prefix=f".{name}-", suffix=".sh", dir=Path(__file__).resolve().parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(source)
        os.chmod(temporary, 0o700)
        return subprocess.run(["bash", temporary, *args],
                              cwd=ROOT, env={**os.environ, "QUIVER_PROJECT_ROOT": os.environ.get("QUIVER_PROJECT_ROOT", str(ROOT))}).returncode
    finally:
        Path(temporary).unlink(missing_ok=True)

def _run_python(name: str, args: list[str]) -> int:
    source = _SOURCES[name]
    script = Path(__file__).resolve().parent / f"{name.replace('-', '_')}.py"
    namespace = {"__name__": "__main__", "__file__": str(script), "__package__": None}
    old_argv = sys.argv
    sys.argv = [str(script), *args]
    try:
        exec(compile(source, str(script), "exec"), namespace)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return 0

def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help", "help"}:
        print(__doc__)
        return 0 if args else 2
    command, rest = args[0], args[1:]
    if command in {"acceptance", "release-acceptance"}:
        return main_acceptance(rest)
    if command in {"verify-wheel", "verify_wheel"}:
        return _run_python("verify-wheel", rest)
    if command in {"validate-release", "validate_release"}:
        return _run_shell("validate-release", rest)
    if command in {"migrate-legacy-outputs", "migrate_legacy_outputs"}:
        return _run_shell("migrate-legacy-outputs", rest)
    print(f"unknown release-validation command: {command}", file=sys.stderr)
    return 2

def main_acceptance(argv: list[str]) -> int:
    old_argv = sys.argv
    sys.argv = [str(Path(__file__).resolve().parent / "release_acceptance.py"), *argv]
    try:
        return main_acceptance_impl()
    finally:
        sys.argv = old_argv

if __name__ == "__main__":
    raise SystemExit(main())

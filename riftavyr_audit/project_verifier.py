"""Deep, evidence-producing repository checks. Never reports file existence as test execution."""
from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

IGNORED={".git",".venv","venv","node_modules","output","__pycache__",".pytest_cache",".mypy_cache",".ruff_cache","dist","build"}
class ProjectVerifier:
    def __init__(self, root: str|Path):
        self.root=Path(root).resolve()
        if not self.root.is_dir(): raise ValueError("project root must be a directory")  # noqa: E701
    def _files(self, suffixes):
        for base,dirs,files in os.walk(self.root):
            dirs[:]=[d for d in dirs if d not in IGNORED and not (Path(base)/d).is_symlink()]
            for name in files:
                path=Path(base)/name
                if path.suffix.lower() in suffixes and not path.is_symlink(): yield path  # noqa: E701
    def release_hygiene_checks(self) -> list[dict[str, Any]]:
        """Validate release-only inputs without duplicating the project AST/test audit."""
        checks: list[dict[str, Any]] = []

        def add(check_id: str, ok: bool, detail: str) -> None:
            checks.append({
                "id": check_id,
                "status": "PASSED" if ok else "FAILED",
                "detail": detail[:1000],
            })

        required_docs = (
            "README.md", "CHANGELOG.md", "docs/architecture.md",
            "docs/integrations.md", "docs/reference.md",
        )
        missing_docs = [name for name in required_docs if not (self.root / name).is_file()]
        add("release_documentation", not missing_docs,
            "Required release documentation present" if not missing_docs else
            "Missing: " + ", ".join(missing_docs))

        ignore_patterns = (".env", "secrets/", "output/", "__pycache__/")
        ignore_failures = []
        for name in (".gitignore", ".dockerignore"):
            path = self.root / name
            try:
                content = path.read_text(encoding="utf-8")
                missing = [pattern for pattern in ignore_patterns if pattern not in content]
                if missing:
                    ignore_failures.append(f"{name}: {', '.join(missing)}")
            except (OSError, UnicodeError):
                ignore_failures.append(f"{name}: missing or unreadable")
        add("release_ignore_hygiene", not ignore_failures,
            "Git and Docker ignore rules cover secrets and generated output" if not ignore_failures
            else "; ".join(ignore_failures))

        env_example = self.root / ".env.example"
        try:
            sample = env_example.read_text(encoding="utf-8")
            has_placeholders = "USER_A_PASSWORD=" in sample and "USER_B_TOKEN=" in sample
            populated_secrets = [
                line.split("=", 1)[0].strip()
                for line in sample.splitlines()
                if "=" in line and not line.lstrip().startswith("#")
                and re.search(r"(?:PASSWORD|TOKEN|SECRET|API_KEY)$", line.split("=", 1)[0].strip(), re.I)
                and line.split("=", 1)[1].strip()
            ]
            env_ok = has_placeholders and not populated_secrets
            env_detail = "Safe empty credential placeholders present" if env_ok else (
                "Missing required placeholders or populated secret fields"
            )
        except (OSError, UnicodeError):
            env_ok, env_detail = False, ".env.example missing or unreadable"
        add("release_env_template", env_ok, env_detail)

        project_version = package_version = ""
        package_data_ok = scripts_ok = python_constraint_ok = False
        pyproject_path = self.root / "pyproject.toml"
        try:
            metadata = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
            project = metadata.get("project") if isinstance(metadata.get("project"), dict) else {}
            project_version = str(project.get("version") or "")
            requires_python = str(project.get("requires-python") or "")
            python_constraint_ok = bool(re.match(r"^>=3\.11(?:\s|$)", requires_python))
            scripts = project.get("scripts") if isinstance(project.get("scripts"), dict) else {}
            scripts_ok = all(name in scripts for name in ("riftavyr", "attack", "security-analyzer"))
            package_data = metadata.get("tool", {}).get("setuptools", {}).get("package-data", {})
            package_data_ok = any(
                isinstance(pattern, str) and pattern.endswith("*.md")
                for values in package_data.values() if isinstance(values, list)
                for pattern in values
            )
            init_path = self.root / "src/security_analyzer/__init__.py"
            init_text = init_path.read_text(encoding="utf-8")
            match = re.search(r"(?m)^__version__\s*=\s*['\"]([^'\"]+)['\"]", init_text)
            package_version = match.group(1) if match else ""
        except (OSError, UnicodeError, ValueError, tomllib.TOMLDecodeError):
            pass
        add("release_version_consistency",
            bool(project_version and package_version and project_version == package_version),
            f"pyproject={project_version or 'missing'}; package={package_version or 'missing'}")
        add("release_python_compatibility_metadata", python_constraint_ok,
            "Python >=3.11 is declared" if python_constraint_ok else
            "requires-python must explicitly declare the supported Python >=3.11 baseline")
        add("release_cli_compatibility", scripts_ok,
            "Canonical and legacy CLI entry points are registered" if scripts_ok else
            "Missing riftavyr, attack, or security-analyzer entry point")
        add("release_skill_assets", package_data_ok,
            "Markdown skill files are included in package data" if package_data_ok else
            "Markdown skill assets are not included in package data")

        lock_path = self.root / "uv.lock"
        lock_ok = False
        lock_detail = "uv.lock missing"
        try:
            lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
            packages = lock.get("package")
            lock_ok = (
                isinstance(lock.get("version"), int)
                and isinstance(lock.get("requires-python"), str)
                and isinstance(packages, list)
                and all(
                    isinstance(item, dict)
                    and isinstance(item.get("name"), str)
                    and isinstance(item.get("version"), str)
                    for item in packages
                )
            )
            lock_detail = f"Valid TOML lockfile with {len(packages) if isinstance(packages, list) else 0} package records"
            if not lock_ok:
                lock_detail = "uv.lock is parseable but lacks lock version, Python constraint, or pinned package records"
        except (OSError, UnicodeError, ValueError, tomllib.TOMLDecodeError):
            pass
        add("release_dependency_lock", lock_ok, lock_detail)

        forbidden_dirs = {
            ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache",
            ".mypy_cache", ".hypothesis", "node_modules", "build", "dist",
        }
        generated: list[str] = []
        for base, dirs, filenames in os.walk(self.root, topdown=True, followlinks=False):
            base_path = Path(base)
            dirs[:] = [name for name in dirs if name != ".git"]
            for name in list(dirs):
                candidate = base_path / name
                rel = candidate.relative_to(self.root).as_posix()
                if candidate.is_symlink() or name in forbidden_dirs:
                    generated.append(rel)
                    dirs.remove(name)
                elif name == "secrets":
                    try:
                        has_secret_entries = any(p.name != ".gitkeep" for p in candidate.iterdir())
                    except OSError:
                        has_secret_entries = True
                    if has_secret_entries:
                        generated.append(rel)
                    dirs.remove(name)
            for name in filenames:
                candidate = base_path / name
                rel = candidate.relative_to(self.root).as_posix()
                if candidate.is_symlink():
                    generated.append(rel + " [symlink]")
                elif name.endswith(".pyc") or name == ".env" or name.endswith((".pem", ".key")) or rel.startswith("output/") and name != ".gitkeep":
                    generated.append(rel)
            if len(generated) >= 100:
                break
        add("release_generated_artifacts", not generated,
            "No bytecode, caches, virtual environments, local secrets, or scan output"
            if not generated else "Remove: " + ", ".join(generated[:30]))

        return checks

    def verify(self, *, run_tests: bool=False, test_timeout: int=1800) -> dict[str,Any]:
        checks=[]; stats={"python_files":0,"python_ast_passed":0,"test_files":0,"tests_collected":None}  # noqa: E702
        started=time.time()
        checks.extend(self.release_hygiene_checks())
        pyfiles=list(self._files({".py"})); stats["python_files"]=len(pyfiles)  # noqa: E702
        ast_errors=[]
        for path in pyfiles:
            try: ast.parse(path.read_text(encoding="utf-8"),filename=str(path))  # noqa: E701
            except (SyntaxError,UnicodeError,OSError) as exc:
                ast_errors.append({"path":path.relative_to(self.root).as_posix(),"error":f"{type(exc).__name__}: {str(exc)[:500]}"})
        stats["python_ast_passed"]=len(pyfiles)-len(ast_errors)
        checks.append({"id":"python_ast","status":"PASSED" if not ast_errors else "FAILED","detail":f"{stats['python_ast_passed']}/{stats['python_files']} Python files parsed","errors":ast_errors[:200]})
        tests=list(self.root.glob("tests/test_*.py"))
        stats["test_files"]=len(tests)
        checks.append({"id":"test_inventory","status":"PASSED" if tests else "WARNING","detail":f"Found {len(tests)} test modules. File presence is not evidence tests passed."})
        registry=self.root/"src/security_analyzer/core/stage_registry.py"
        if registry.is_file():
            try:
                ast.parse(registry.read_text(encoding="utf-8"))
                # Import at runtime gives authoritative registry count.
                sys.path.insert(0,str(self.root/"src"))
                from security_analyzer.core.stage_registry import STAGE_DEFINITIONS
                ids=[x.stage_id for x in STAGE_DEFINITIONS]
                duplicates=sorted({x for x in ids if ids.count(x)>1})
                checks.append({"id":"pipeline_registry","status":"PASSED" if ids and not duplicates else "FAILED","detail":f"Runtime registry has {len(ids)} stages; duplicate IDs={duplicates}; stage count is discovered dynamically"})
            except Exception as exc: checks.append({"id":"pipeline_registry","status":"FAILED","detail":f"{type(exc).__name__}: {str(exc)[:500]}"})  # noqa: BLE001,E701
        else: checks.append({"id":"pipeline_registry","status":"FAILED","detail":"Stage registry file missing"})  # noqa: E701
        ledger=self.root/"docs/implementation_ledger.md"
        checks.append({"id":"implementation_ledger","status":"PASSED" if ledger.is_file() else "FAILED","detail":"Implementation ledger present" if ledger.is_file() else "docs/implementation_ledger.md missing"})
        banned=[]
        reference_brand_pattern = re.compile(r"(?i)\\b" + "str" + "ix" + r"\\b")
        for path in self._files({".py",".md",".toml",".yaml",".yml",".json",".sh",".txt"}):
            try:
                if reference_brand_pattern.search(path.read_text(encoding="utf-8",errors="ignore")):
                    banned.append(path.relative_to(self.root).as_posix())
            except OSError: pass  # noqa: E701
        checks.append({"id":"reference_branding_boundary","status":"FAILED" if banned else "PASSED","detail":f"Reference-branding matches: {len(banned)}","paths":banned[:100]})
        project_toml=self.root/"pyproject.toml"
        if project_toml.is_file():
            content=project_toml.read_text(encoding="utf-8",errors="replace")
            checks.append({"id":"package_entrypoint","status":"PASSED" if 'riftavyr = "security_analyzer.cli:main"' in content else "WARNING","detail":"RIFTAVYR console entry point present" if 'riftavyr = "security_analyzer.cli:main"' in content else "RIFTAVYR console entry point not found"})
        else: checks.append({"id":"package_entrypoint","status":"FAILED","detail":"pyproject.toml missing"})  # noqa: E701
        if run_tests:
            # The repository has an explicit no-bytecode hygiene regression test.
            # Remove generated caches before the test process, then disable bytecode writes in that child.
            removed_caches=0
            for base,dirs,files in os.walk(self.root,topdown=True):
                dirs[:]=[d for d in dirs if d not in (IGNORED - {"__pycache__"}) and not (Path(base)/d).is_symlink()]
                if "__pycache__" in dirs:
                    shutil.rmtree(Path(base)/"__pycache__",ignore_errors=True)
                    dirs.remove("__pycache__")
                    removed_caches+=1
                for filename in files:
                    if filename.endswith(".pyc"):
                        try: (Path(base)/filename).unlink(); removed_caches+=1  # noqa: E701,E702
                        except OSError: pass  # noqa: E701
            checks.append({"id":"bytecode_cache_hygiene","status":"PASSED","detail":f"Removed {removed_caches} generated bytecode cache entries before tests"})
            command=[sys.executable,"-m","pytest","-q"]
            test_env=os.environ.copy()
            test_env["PYTHONDONTWRITEBYTECODE"]="1"
            try:
                proc=subprocess.run(command,cwd=self.root,env=test_env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=test_timeout,check=False)
                output=proc.stdout[-20000:]
                checks.append({"id":"pytest_execution","status":"PASSED" if proc.returncode==0 else "FAILED","return_code":proc.returncode,"detail":output})
            except subprocess.TimeoutExpired as exc:
                out=(exc.stdout or b"")
                if isinstance(out,bytes): out=out.decode("utf-8","replace")  # noqa: E701
                checks.append({"id":"pytest_execution","status":"FAILED","detail":f"Timed out after {test_timeout}s. Partial output:\n{str(out)[-10000:]}"})
        else:
            checks.append({"id":"pytest_execution","status":"NOT_RUN","detail":"Tests were not executed. Re-run with --run-tests; test file presence is not a pass."})
        statuses=[x["status"] for x in checks]
        overall="FAILED" if "FAILED" in statuses else ("PARTIAL" if any(x in statuses for x in ("WARNING","NOT_RUN")) else "PASSED")
        return {"schema_version":1,"project_root":str(self.root),"status":overall,"duration_seconds":round(time.time()-started,3),"statistics":stats,"checks":checks,
                "limitations":["AST parsing proves syntax only, not runtime correctness.","A passing pytest run proves only the tests that were collected and executed; it does not prove every code path or every external integration works.","External Docker, browser, proxy, MCP, SAST, target reachability and credential-dependent acceptance require their respective enabled lab environments."]}

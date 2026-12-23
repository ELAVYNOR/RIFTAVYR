"""Install RIFTAVYR's declared runtime Python extras without modifying system Python."""
from __future__ import annotations

import os
import subprocess
import sys
import venv
from dataclasses import dataclass
from pathlib import Path

from .environment import riftavyr_data_dir
from .registry import PYTHON_EXTRAS


class PythonInstallError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PythonInstallResult:
    interpreter: Path
    environment: Path | None
    command: tuple[str, ...]
    used_managed_venv: bool


def find_project_root(start: Path | None = None) -> Path | None:
    current = (start or Path.cwd()).resolve()
    for candidate in (current, *current.parents):
        if (candidate / "pyproject.toml").is_file() and (candidate / "src" / "security_analyzer").is_dir():
            return candidate
    return None


def _run(argv: list[str], *, cwd: Path | None = None, timeout_sec: int = 2400) -> None:
    try:
        proc = subprocess.run(
            argv, cwd=str(cwd) if cwd else None, capture_output=True,
            text=True, check=False, timeout=timeout_sec, shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PythonInstallError(f"Python dependency command failed: {type(exc).__name__}: {exc}") from exc
    if proc.returncode:
        output = (proc.stderr or proc.stdout)[-12000:]
        raise PythonInstallError(f"Python dependency installation failed (exit {proc.returncode}): {output}")


class PythonRuntimeInstaller:
    def __init__(self, *, managed_root: Path | None = None) -> None:
        self.managed_root = managed_root or (riftavyr_data_dir() / "venv")

    def install(self, profile: str, *, project_root: Path | None = None) -> PythonInstallResult:
        if profile not in PYTHON_EXTRAS:
            raise ValueError(f"Unknown profile: {profile}")
        root = project_root or find_project_root()
        extras = list(PYTHON_EXTRAS[profile])
        extra_suffix = f"[{','.join(extras)}]" if extras else ""

        active_venv = sys.prefix != sys.base_prefix
        env_root = Path(sys.prefix) if active_venv else self.managed_root
        if active_venv:
            interpreter = Path(sys.executable)
        else:
            # Never pip-install into distro-managed Python (PEP 668).
            env_root.parent.mkdir(parents=True, exist_ok=True)
            interpreter = env_root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            if not interpreter.is_file():
                venv.EnvBuilder(with_pip=True, clear=False).create(env_root)

        self._ensure_pip(interpreter)
        target = f".{extra_suffix}" if root else f"riftavyr-scanner{extra_suffix}"
        argv = [str(interpreter), "-m", "pip", "install", "--upgrade", "--upgrade-strategy",
                "only-if-needed", *(["-e"] if root else []), target]
        _run(argv, cwd=root)
        if root:
            self._remove_source_tree_metadata(root)
        _run([str(interpreter), "-m", "pip", "check"], cwd=root)
        if not active_venv and os.name != "nt":
            self._install_cli_shim(env_root)
        return PythonInstallResult(interpreter, env_root, tuple(argv), not active_venv)

    @staticmethod
    def _remove_source_tree_metadata(root: Path) -> None:
        """Best effort: drop stale generated egg-info from the checkout; unrecognised content is never touched."""
        helper = Path(root) / "scripts" / "clean_generated_metadata.py"
        if not helper.is_file() or helper.is_symlink():
            return
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("_riftavyr_clean_generated_metadata", helper)
            module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
            spec.loader.exec_module(module)  # type: ignore[union-attr]
            result = module.clean(Path(root), apply=True, build_metadata=False)
            for message in result["refused"]:
                print(f"WARNING: source metadata cleanup skipped: {message}", file=sys.stderr)
        except (OSError, ImportError, ValueError, AttributeError) as exc:
            print(f"WARNING: source metadata cleanup failed: {type(exc).__name__}", file=sys.stderr)

    @staticmethod
    def _ensure_pip(interpreter: Path) -> None:
        # A manually created virtual environment may not have pip. Use the
        # interpreter's bundled ensurepip, not a remote bootstrap script.
        version = [str(interpreter), "-m", "pip", "--version"]
        try:
            _run(version, timeout_sec=60)
        except PythonInstallError:
            _run([str(interpreter), "-m", "ensurepip", "--upgrade"], timeout_sec=300)
            _run(version, timeout_sec=60)

    @staticmethod
    def _install_cli_shim(env_root: Path) -> None:
        bin_dir = Path.home() / ".local" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        target = env_root / "bin" / "riftavyr"
        if not target.exists():
            raise PythonInstallError("RIFTAVYR console entry point was not created in the managed environment.")
        link = bin_dir / "riftavyr"
        if link.exists() or link.is_symlink():
            if link.is_symlink() and link.resolve() == target.resolve():
                return
            raise PythonInstallError(
                f"Refusing to overwrite existing {link}; manually reconcile it with {target}."
            )
        link.symlink_to(target)

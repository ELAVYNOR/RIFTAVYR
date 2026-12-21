"""Provision RIFTAVYR's configured wordlist and Nuclei template assets."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


from .models import InstallResult, InstallStatus


NUCLEI_TEMPLATES_URL = "https://github.com/projectdiscovery/nuclei-templates.git"


class AssetInstallError(RuntimeError):
    pass


def _load_settings(project_root: Path) -> dict[str, Any]:
    import yaml

    path = project_root / "config" / "settings.yaml"
    if not path.is_file():
        return {}
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise AssetInstallError(f"Cannot read RIFTAVYR settings at {path}: {exc}") from exc
    return loaded if isinstance(loaded, dict) else {}


def _configured_path(raw: Any, *, project_root: Path, fallback: str) -> Path:
    value = str(raw or fallback).strip()
    path = Path(value).expanduser()
    return path if path.is_absolute() else (project_root / path)


def _has_symlink_component(path: Path) -> bool:
    current = path
    while True:
        if current.is_symlink():
            return True
        if current.parent == current:
            return False
        current = current.parent


def _usable_yaml_tree(path: Path) -> bool:
    if _has_symlink_component(path) or not path.is_dir():
        return False
    try:
        return any(
            item.is_file() and not item.is_symlink() and item.suffix.lower() in {".yaml", ".yml"}
            for item in path.rglob("*")
        )
    except OSError:
        return False


def _count_wordlist(path: Path) -> int:
    if _has_symlink_component(path) or not path.is_file():
        return 0
    try:
        return sum(
            1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    except OSError:
        return 0


class AssetProvisioner:
    def __init__(self, *, timeout_sec: int = 3600) -> None:
        self.timeout_sec = timeout_sec

    @staticmethod
    def _run(argv: list[str], *, cwd: Path, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                argv, cwd=str(cwd), env=env, capture_output=True, text=True,
                check=False, timeout=timeout_sec, shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AssetInstallError(f"{argv[0]} failed: {type(exc).__name__}: {exc}") from exc

    def install_wordlist(self, project_root: Path) -> InstallResult:
        settings = _load_settings(project_root)
        wordlists = settings.get("wordlists", {})
        configured = wordlists.get("directories") if isinstance(wordlists, dict) else None
        target = _configured_path(
            configured,
            project_root=project_root,
            fallback="config/wordlists/riftavyr-directories.txt",
        )
        default_target = project_root / "config" / "wordlists" / "riftavyr-directories.txt"

        if _has_symlink_component(target):
            return InstallResult("wordlist", InstallStatus.FAILED, f"Refusing to write through symlink: {target}")
        existing = _count_wordlist(target)
        if existing:
            return InstallResult(
                "wordlist", InstallStatus.SKIPPED,
                f"Configured wordlist already exists and contains {existing} entries.",
                str(target),
            )
        if target.exists():
            return InstallResult(
                "wordlist", InstallStatus.FAILED,
                f"Configured wordlist exists but is invalid; refusing to overwrite: {target}",
            )

        script = project_root / "scripts" / "ops.py"
        if _has_symlink_component(default_target):
            return InstallResult("wordlist", InstallStatus.FAILED, "Refusing to write through a symlinked wordlist path.")
        default_target.parent.mkdir(parents=True, exist_ok=True)
        if not _count_wordlist(default_target):
            if script.is_symlink() or not script.is_file():
                return InstallResult("wordlist", InstallStatus.FAILED, f"Provisioning script is missing or symlinked: {script}")
            env = os.environ.copy()
            env.setdefault("MAX_LINES", "10000")
            result = self._run(
                [sys.executable, str(script), "fetch-wordlists"], cwd=project_root, env=env,
                timeout_sec=self.timeout_sec,
            )
            if result.returncode or not _count_wordlist(default_target):
                detail = (result.stderr or result.stdout)[-4000:]
                return InstallResult(
                    "wordlist", InstallStatus.FAILED,
                    f"Wordlist generation failed or produced no usable entries: {detail}",
                    str(default_target),
                )

        if target.resolve() != default_target.resolve():
            target.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{target.name}.riftavyr-", dir=str(target.parent)
            )
            os.close(descriptor)
            temporary = Path(temporary_name)
            try:
                shutil.copyfile(default_target, temporary)
                os.replace(temporary, target)
            except OSError as exc:
                temporary.unlink(missing_ok=True)
                return InstallResult(
                    "wordlist", InstallStatus.FAILED,
                    f"Could not provision configured wordlist: {exc}",
                    str(target),
                )

        count = _count_wordlist(target)
        if not count:
            return InstallResult(
                "wordlist", InstallStatus.FAILED,
                "Configured wordlist failed final validation.",
                str(target),
            )
        return InstallResult(
            "wordlist", InstallStatus.SUCCESS,
            f"Generated and validated {count} directory entries.",
            str(target),
        )

    def install_nuclei_templates(self, project_root: Path) -> InstallResult:
        settings = _load_settings(project_root)
        nuclei = settings.get("nuclei", {})
        configured = nuclei.get("templates_dir") if isinstance(nuclei, dict) else None
        target = _configured_path(
            configured,
            project_root=project_root,
            fallback="config/nuclei-templates",
        )
        if _has_symlink_component(target):
            return InstallResult(
                "nuclei-templates", InstallStatus.FAILED,
                f"Refusing to follow a templates-directory symlink: {target}",
            )
        if _usable_yaml_tree(target):
            return InstallResult(
                "nuclei-templates", InstallStatus.SKIPPED,
                "Configured Nuclei templates directory already contains YAML templates.",
                str(target),
            )
        if target.exists():
            return InstallResult(
                "nuclei-templates", InstallStatus.FAILED,
                f"Templates path exists but is not a valid template tree; refusing to overwrite: {target}",
            )
        git = shutil.which("git")
        if not git:
            return InstallResult("nuclei-templates", InstallStatus.FAILED, "Git is required to clone Nuclei templates.")
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=".riftavyr-nuclei-templates-", dir=str(target.parent)))
        clone_target = temporary / "templates"
        try:
            result = self._run(
                [git, "clone", "--depth", "1", NUCLEI_TEMPLATES_URL, str(clone_target)],
                cwd=project_root, env=os.environ.copy(), timeout_sec=self.timeout_sec,
            )
            if result.returncode or not _usable_yaml_tree(clone_target):
                detail = (result.stderr or result.stdout)[-5000:]
                return InstallResult(
                    "nuclei-templates", InstallStatus.FAILED,
                    f"Nuclei templates clone failed or contained no YAML templates: {detail}",
                    str(target),
                )
            os.replace(clone_target, target)
            return InstallResult(
                "nuclei-templates", InstallStatus.SUCCESS,
                "Official Nuclei templates cloned and YAML content verified.",
                str(target),
            )
        finally:
            shutil.rmtree(temporary, ignore_errors=True)

    def install(self, project_root: Path, *, include_nuclei: bool) -> list[InstallResult]:
        results = [self.install_wordlist(project_root)]
        if include_nuclei:
            results.append(self.install_nuclei_templates(project_root))
        return results

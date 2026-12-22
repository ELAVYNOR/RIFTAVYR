"""Typed models shared by the native installer components."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class InstallStatus(StrEnum):
    SUCCESS = "success"
    SKIPPED = "skipped"
    FAILED = "failed"
    BLOCKED = "blocked"


@dataclass(frozen=True, slots=True)
class DependencySpec:
    name: str
    kind: str
    required_profiles: frozenset[str]
    description: str
    apt_packages: tuple[str, ...] = ()
    go_module: str | None = None
    version: str | None = None
    executable: str | None = None
    version_args: tuple[str, ...] = ("--version",)
    verify_identity: tuple[str, ...] = ()
    install_timeout_sec: int = 1200
    optional: bool = False


@dataclass(slots=True)
class InstallResult:
    name: str
    status: InstallStatus
    message: str
    path: str | None = None
    version: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class InstallPlan:
    profile: str
    platform: str
    architecture: str
    project_root: Path | None
    system: str = ""
    package_manager: str = ""
    apt_packages: list[str] = field(default_factory=list)
    python_extras: list[str] = field(default_factory=list)
    go_dependencies: list[DependencySpec] = field(default_factory=list)
    release_dependencies: list[DependencySpec] = field(default_factory=list)
    results: list[InstallResult] = field(default_factory=list)

    @property
    def failed(self) -> list[InstallResult]:
        return [item for item in self.results if item.status in {InstallStatus.FAILED, InstallStatus.BLOCKED}]

    @property
    def succeeded(self) -> list[InstallResult]:
        return [item for item in self.results if item.status == InstallStatus.SUCCESS]

    @property
    def skipped(self) -> list[InstallResult]:
        return [item for item in self.results if item.status == InstallStatus.SKIPPED]

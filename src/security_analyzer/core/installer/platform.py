"""Platform and package-manager detection for native installation."""
from __future__ import annotations

import platform as py_platform
import shutil
from dataclasses import dataclass
from pathlib import Path


class UnsupportedPlatformError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    system: str
    distribution: str
    version_id: str
    architecture: str
    package_manager: str
    package_manager_path: str

    @property
    def is_debian_family(self) -> bool:
        return self.distribution in {"debian", "ubuntu", "kali", "linuxmint", "pop"}


def _read_os_release() -> dict[str, str]:
    values: dict[str, str] = {}
    path = Path("/etc/os-release")
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" not in raw or raw.lstrip().startswith("#"):
            continue
        key, value = raw.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def normalize_architecture(value: str | None = None) -> str:
    raw = (value or py_platform.machine()).lower()
    mapping = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "x64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }
    try:
        return mapping[raw]
    except KeyError as exc:
        raise UnsupportedPlatformError(f"Unsupported CPU architecture: {raw}") from exc


def detect_platform() -> PlatformInfo:
    system = py_platform.system().lower()
    architecture = normalize_architecture()
    if system == "windows":
        winget = shutil.which("winget")
        return PlatformInfo(system, "windows", py_platform.release(), architecture,
                            "winget" if winget else "manual", winget or "")
    if system == "darwin":
        brew = shutil.which("brew")
        return PlatformInfo(system, "macos", py_platform.mac_ver()[0], architecture,
                            "brew" if brew else "manual", brew or "")
    if system != "linux":
        raise UnsupportedPlatformError(f"Unsupported native platform: {system}")
    release = _read_os_release()
    distro = release.get("ID", "").lower()
    like = release.get("ID_LIKE", "").lower().split()
    supported = {"debian", "ubuntu", "kali", "linuxmint", "pop"}
    apt = shutil.which("apt-get") if distro in supported or set(like) & {"debian", "ubuntu"} else None
    return PlatformInfo(system, distro or "linux", release.get("VERSION_ID", ""),
                        architecture, "apt" if apt else "manual", apt or "")

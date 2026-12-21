"""RIFTAVYR-owned native executable directory and persistent PATH setup."""
from __future__ import annotations

import os
import shlex
from pathlib import Path

_MARKER = "# RIFTAVYR_NATIVE_BIN_PATH"


def riftavyr_data_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "RIFTAVYR"
    return Path.home() / ".local" / "share" / "riftavyr"


def riftavyr_bin_dir() -> Path:
    path = riftavyr_data_dir() / "bin"
    path.mkdir(parents=True, exist_ok=True)
    return path


def ensure_path_configuration() -> dict[str, object]:
    """Persist the RIFTAVYR binary path without replacing existing shell configuration."""
    target = str(riftavyr_bin_dir())
    if os.name == "nt":
        activate_current_process_path()
        return {
            "directory": target,
            "updated_profiles": [],
            "current_process_updated": True,
            "activation": "The RIFTAVYR process uses its managed binary directory; activate the virtual environment.",
        }
    export_line = f'export PATH={shlex.quote(target)}:"$PATH"'
    legacy_export = f'export PATH="{target}:$PATH"'
    profiles = [Path.home() / ".profile"]
    bashrc = Path.home() / ".bashrc"
    zshrc = Path.home() / ".zshrc"
    if bashrc.exists():
        profiles.append(bashrc)
    if zshrc.exists():
        profiles.append(zshrc)
    updated: list[str] = []
    for profile in profiles:
        try:
            content = profile.read_text(encoding="utf-8") if profile.exists() else ""
            # Earlier versions wrote escaped newline text instead of actual
            # line breaks. Repair only their exact generated block.
            legacy_block = r"\n" + _MARKER + r"\n" + legacy_export + r"\n"
            block = f"\n{_MARKER}\n{export_line}\n"
            if legacy_block in content:
                # The old append path sometimes emitted an extra escaped newline.
                repaired = content.replace(r"\n" + legacy_block, block).replace(legacy_block, block)
                profile.write_text(repaired, encoding="utf-8")
            elif export_line in content.splitlines() or legacy_export in content.splitlines():
                continue
            elif _MARKER in content:
                raise RuntimeError(f"Existing RIFTAVYR PATH marker in {profile} requires manual reconciliation.")
            else:
                profile.parent.mkdir(parents=True, exist_ok=True)
                with profile.open("a", encoding="utf-8") as handle:
                    if content and not content.endswith("\n"):
                        handle.write("\n")
                    handle.write(block)
            updated.append(str(profile))
        except OSError as exc:
            raise RuntimeError(f"Could not update PATH in {profile}: {exc}") from exc
    return {
        "directory": target,
        "updated_profiles": updated,
        "current_process_updated": False,
        "activation": "Open a new terminal or run: source ~/.profile",
    }


def path_status() -> dict[str, str | bool]:
    target = str(riftavyr_data_dir() / "bin")
    entries = os.environ.get("PATH", "").split(os.pathsep)
    return {
        "directory": target,
        "present_in_current_path": target in entries,
        "shell_profile_action": ("Activate the virtual environment." if os.name == "nt" else "Open a new terminal or run: source ~/.profile"),
    }


def activate_current_process_path() -> None:
    """Expose RIFTAVYR-managed binaries to subprocesses launched by this RIFTAVYR process."""
    target = str(riftavyr_bin_dir())
    entries = os.environ.get("PATH", "").split(os.pathsep)
    if target not in entries:
        os.environ["PATH"] = os.pathsep.join([target, *[item for item in entries if item]])

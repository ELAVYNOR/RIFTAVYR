"""Fail early with actionable diagnostics for local scan prerequisites."""
from __future__ import annotations

import importlib.util
import logging
import os
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Problem:
    what: str
    fix: str


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _tiny_pcap(path: str) -> None:
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))


def selftest_tools() -> dict[str, dict[str, Any]]:
    """Run bounded, offline smoke checks for installed scanner binaries."""
    checks: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="riftavyr-selftest-") as directory:
        os.chmod(directory, 0o755)  # noqa: S103
        pcap_path = os.path.join(directory, "tiny.pcap")
        _tiny_pcap(pcap_path)
        os.chmod(pcap_path, 0o644)
        candidates = {
            "tshark": ("tshark", "-r", pcap_path),
            "whatweb": ("whatweb", "--version"),
            "httpx": ("httpx", "-version"),
            "nmap": ("nmap", "--version"),
            "naabu": ("naabu", "-version"),
        }
        for name, args in candidates.items():
            binary = shutil.which(args[0])
            if name == "httpx" and not binary:
                binary = shutil.which("httpx-toolkit")
            if not binary:
                checks[name] = {"ok": False, "detail": "binary not installed"}
                continue
            try:
                completed = subprocess.run(
                    [binary, *args[1:]], capture_output=True, text=True, timeout=8,
                    stdin=subprocess.DEVNULL, shell=False, check=False,
                )
                detail = (completed.stderr or completed.stdout or "").strip()[-160:]
                checks[name] = {"ok": completed.returncode == 0, "detail": detail}
            except (OSError, subprocess.SubprocessError) as exc:
                checks[name] = {"ok": False, "detail": type(exc).__name__}
    return checks


def _docker_daemon_check() -> str | None:
    """Return an error type when the configured Docker API is unreachable."""
    client = None
    try:
        from security_analyzer.agent_engine.runtime.docker_connection import connect_docker

        client = connect_docker(timeout_sec=3)
        return None
    except Exception as exc:  # noqa: BLE001
        return type(exc).__name__
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)


def check_environment(*, agents: str, config: dict[str, Any] | None = None) -> list[Problem]:
    problems: list[Problem] = []

    if agents == "on":
        if not _module_available("agents"):
            problems.append(Problem(
                "OpenAI Agents SDK is not installed",
                "Install RIFTAVYR with the [agent] extra (pip install -e '.[agent]').",
            ))
        # Docker is optional: with the default "auto" backend the AI stage falls back
        # to the local host sandbox. Only a forced `docker` backend needs it.
        from security_analyzer.runtime.runtime_mode import resolve_runtime_mode

        try:
            choice = resolve_runtime_mode()
        except ValueError as exc:
            problems.append(Problem(str(exc), "Use auto, docker or local."))
        else:
            if not choice.usable:
                problems.append(Problem(
                    f"No sandbox backend is usable ({choice.reason})",
                    "Set RIFTAVYR_AGENT_RUNTIME_BACKEND=local to run without Docker, or build the "
                    "image: docker build -t riftavyr-sandbox:py312 deploy/sandbox",
                ))
        ai = config.get("ai", {}) if isinstance(config, dict) else {}
        configured_key = ai.get("api_key") if isinstance(ai, dict) else None
        key_available = bool(configured_key or any(
            os.environ.get(name)
            for name in (
                "RIFTAVYR_LLM_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
                "OPENROUTER_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY", "META_API_KEY",
            )
        ))
        if not key_available:
            problems.append(Problem("No LLM API key found", "Set the configured provider key in riftavyr.yaml or its environment variable."))

    try:
        free_gb = shutil.disk_usage(Path.cwd()).free / 1_000_000_000
    except OSError:
        free_gb = None
    if free_gb is not None and free_gb < 2:
        problems.append(Problem(f"Only {free_gb:.1f} GB free disk", "Free space or configure output on a larger disk."))
    return problems


def format_problems(problems: list[Problem]) -> str:
    return "\n".join(f"- {problem.what}\n    fix: {problem.fix}" for problem in problems)

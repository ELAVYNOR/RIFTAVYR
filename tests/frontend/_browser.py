"""Finds a working headless Chromium-based browser and tells an unusable environment apart from a product failure."""

import os
import shutil
import subprocess

_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")


def _no_sandbox():
    return ["--no-sandbox"] if hasattr(os, "geteuid") and os.geteuid() == 0 else []


def probe():
    """Return (path, reason). path is None when no browser can render; reason then says exactly why."""
    candidates = [shutil.which(n) for n in _NAMES if shutil.which(n)]
    if not candidates:
        return None, "no Chromium-based browser was found on PATH"
    last = "unknown"
    for path in candidates:
        try:
            result = subprocess.run([path, "--headless=new", "--disable-gpu", *_no_sandbox(), "--dump-dom", "about:blank"], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            last = f"{path} could not be started: {exc}"
            continue
        if result.returncode == 0 and "<html" in result.stdout.lower():
            return path, ""
        last = f"{path} exited with {result.returncode} and rendered nothing: {result.stderr.strip()[-200:]}"
    return None, last


def dump_dom(path, url, size="1280,900", budget=5000):
    args = [path, "--headless=new", "--disable-gpu", *_no_sandbox(), f"--window-size={size}", f"--virtual-time-budget={budget}", "--dump-dom", url]
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    return result.returncode, result.stdout, result.stderr

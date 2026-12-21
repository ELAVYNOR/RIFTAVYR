"""Inspect names and staged blobs without printing secret values."""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = re.compile(
    r"(?i)(^|/)(?:\.env(?:\..+)?|secrets(?:\.enc[^/]*)?|output|QR upgradation|runtime_data|"
    r"Cookies(?:-journal)?|Login Data(?:-journal)?|Local State|src/browser/env|"
    r"config/auth_profiles\.yaml|src/riftavyr_evolution/(?:state|logs|workspaces|proposals|approvals|"
    r"candidates|artifacts|releases|rollback|queue|bin|reports))(?:/|$)|"
    r"(?:\.key|\.pem|\.p12|\.state|\.har|\.sqlite\d*|\.db|\.zip|(?:cookies|storage_state|session_storage)\.json)$"
)
SECRET = re.compile(
    rb"(?im)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{28,}|"
    rb"\bsk-[A-Za-z0-9_-]{25,}|^\s*[\w.-]*(?:api[_-]?key|passw(?:or)?d|secret|access_token|refresh_token)"
    rb"['\" ]*\s*[:=]\s*['\"]?(?!\$\{)[A-Za-z0-9+/_.=-]{12,}"
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


# Exact offline test literal and OAuth hook placeholder. Any edit requires a new review.
_REVIEWED = {
    "tests/test_qito_step5.py": "be985e8084c530f91cf8c4df8c8a3e6c72479ac1fca9532a9feb8d1bd00c7b02",
    "src/ai_agent/engine/agent_engine/config/codex.py": "15ebe531ebab9a615e62459957091c85175d163af6b41144bb742f71352109a9",
}


def violations():
    for item in git("ls-files", "--stage", "-z").split(b"\0"):
        if not item:
            continue
        header, path = item.split(b"\t", 1)
        name = path.decode(errors="replace")
        mode, blob, _ = header.decode().split()
        if PRIVATE.search(name) and not name.endswith("/.env.example") and name != ".env.example":
            yield name
        elif mode != "160000" and (name.startswith("config/") or name.endswith((".yaml", ".yml", ".toml", ".env.example", ".json", ".ini", ".cfg", ".py", ".js"))):
            data = git("cat-file", "blob", blob)
            if name.endswith((".py", ".js")):
                data = b"\n".join(line for line in data.splitlines() if
                    re.search(rb"""=\s*["'][A-Za-z0-9+/_=-]{20,}["']""", line) or
                    re.search(rb"gh[pousr]_[A-Za-z0-9]{28,}|\bsk-[A-Za-z0-9_-]{25,}", line))
            for line in data.splitlines():
                if SECRET.search(line) and hashlib.sha256(line.strip()).hexdigest() != _REVIEWED.get(name):
                    yield name
                    break


if __name__ == "__main__":
    found = sorted(set(violations()))
    for path in found:
        print("Review tracked file", path, file=sys.stderr)
    sys.exit(bool(found))

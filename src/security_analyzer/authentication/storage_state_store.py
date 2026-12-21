from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from security_analyzer.core.exceptions import ConfigurationError


class StorageStateStore:
    """Per-run encrypted authentication records. No writes during construction."""

    def __init__(self, project_root: Path | None = None, scan_id: str = "default") -> None:
        from security_analyzer.core.installer.environment import riftavyr_data_dir
        from riftavyr_local import private_path

        if project_root is None:
            from riftavyr_local import project_root as locate_checkout
            try:
                project_root = locate_checkout()
            except FileNotFoundError:
                project_root = Path.cwd()
        self.project_root = project_root.resolve()
        self._base = riftavyr_data_dir()
        self.secrets_root = private_path(self._base, "sessions")
        try:
            self.scan_secrets_dir = private_path(self.secrets_root, scan_id)
        except ValueError as exc:
            raise ConfigurationError("Invalid private session path") from exc

    def _cipher(self, create=False):
        from cryptography.fernet import Fernet
        from riftavyr_local import read_env

        value = os.environ.get("RIFTAVYR_STORAGE_KEY") or read_env(self.project_root).get("RIFTAVYR_STORAGE_KEY")
        if value:
            try:
                return Fernet(value.encode("ascii"))
            except (UnicodeError, ValueError) as error:
                raise ConfigurationError("Invalid private session key") from error
        base = self._base
        if base.resolve().is_relative_to(self.project_root) or base.is_symlink():
            raise ConfigurationError("Choose a private user data directory outside the repository")
        key = base / "session.key"
        if create:
            base.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not key.exists():
                fd, tmp = tempfile.mkstemp(dir=base)
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(Fernet.generate_key())
                        handle.flush()
                        os.fsync(handle.fileno())
                    try:
                        os.link(tmp, key)
                    except FileExistsError:
                        pass
                finally:
                    Path(tmp).unlink(missing_ok=True)
        if key.is_symlink() or not key.is_file() or key.stat().st_nlink != 1 or (os.name == "posix" and key.stat().st_mode & 0o077):
            raise ConfigurationError("Missing or unsafe private session key")
        return Fernet(key.read_bytes())

    def _resolve_secret_file(self, filename: str) -> Path:
        if not re.match(r"^[a-zA-Z0-9._-]+$", filename):
            raise ConfigurationError(f"Invalid secret filename: {filename!r}")
        candidate = self.scan_secrets_dir / filename
        if candidate.is_symlink():
            raise ConfigurationError("Linked session file")
        target = candidate.resolve()
        if target.parent != self.scan_secrets_dir:
            raise ConfigurationError(f"Secret file escaped scan secrets dir: {target}")
        return target

    def write_secret_json(self, filename: str, payload: dict[str, Any]) -> Path:
        from riftavyr_local import private_directory

        target = self._resolve_secret_file(filename)
        cipher = self._cipher(create=True)
        self._base.mkdir(mode=0o700, parents=True, exist_ok=True)
        private_directory(self._base, "sessions")
        private_directory(self.secrets_root, self.scan_secrets_dir.name)
        serialized = "QV1." + cipher.encrypt(json.dumps(payload, sort_keys=True).encode()).decode("ascii")

        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
            if os.name == "posix":
                os.chmod(target, 0o600)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        return target

    def save_storage_state(self, identity_id: str, storage_state: dict[str, Any]) -> Path:
        normalized = {
            "cookies": list(storage_state.get("cookies") or []),
            "origins": list(storage_state.get("origins") or []),
        }
        return self.write_secret_json(f"{identity_id}_storage_state.json", normalized)

    def load_storage_state(self, source_path: Path) -> dict[str, Any]:
        if not source_path.exists():
            raise ConfigurationError(f"Storage state file not found: {source_path}")
        if source_path.is_symlink():
            raise ConfigurationError("Linked session file")
        data = source_path.read_bytes()
        if data.startswith(b"QV1."):
            from cryptography.fernet import InvalidToken
            try:
                data = self._cipher().decrypt(data[4:])
            except InvalidToken as exc:
                raise ConfigurationError("Private session could not be decrypted") from exc
        elif source_path.resolve().is_relative_to(self.secrets_root):
            raise ConfigurationError("Expected encrypted private session")
        raw = json.loads(data)
        if not isinstance(raw, dict):
            raise ConfigurationError(f"Invalid storage state JSON in {source_path}")
        return {
            "cookies": list(raw.get("cookies") or []),
            "origins": list(raw.get("origins") or []),
        }

    @staticmethod
    def audit_cookie_security(cookies: list[dict[str, Any]], is_https: bool) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        session_name_re = re.compile(r"(?i)(sess|sid|auth|token|jwt|login|csrf|xsrf)")

        for c in cookies:
            name = str(c.get("name", "")).strip()
            if not name:
                continue
            looks_sensitive = bool(session_name_re.search(name))
            http_only = bool(c.get("httpOnly", False))
            secure = bool(c.get("secure", False))
            # Empty means the server sent no SameSite attribute (browser default Lax): not a finding.
            same_site = str(c.get("sameSite") or "")

            issues: list[str] = []
            if looks_sensitive and not http_only:
                issues.append("missing_httponly")
            if is_https and not secure:
                issues.append("missing_secure_flag_on_https")
            if same_site.lower() == "none" and not secure:
                issues.append("samesite_none_without_secure")

            if issues:
                findings.append(
                    {
                        "cookie_name": name,
                        "domain": str(c.get("domain", "")),
                        "path": str(c.get("path", "/")),
                        "issues": issues,
                    }
                )
        return findings

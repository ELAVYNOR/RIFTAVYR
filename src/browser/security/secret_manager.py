import contextlib
import json
import os
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken
from pydantic import SecretStr

from browser.config.settings import BrowserSettings
from browser.contracts.errors import SecretStoreError
from browser.security.permissions import ensure_owner_only

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

SERVICE = "riftavyr-browser"


@dataclass(frozen=True, slots=True)
class TokenSet:
    access_token: SecretStr = field(repr=False)
    refresh_token: SecretStr | None = field(default=None, repr=False)
    expires_at: datetime | None = None
    scopes: tuple[str, ...] = ()
    token_type: str = "bearer"  # noqa: S105
    id_token: SecretStr | None = field(default=None, repr=False)

    def to_json(self) -> str:
        return json.dumps(
            {
                "access_token": self.access_token.get_secret_value(),
                "refresh_token": self.refresh_token.get_secret_value()
                if self.refresh_token
                else None,
                "expires_at": self.expires_at.isoformat() if self.expires_at else None,
                "scopes": list(self.scopes),
                "token_type": self.token_type,
                "id_token": self.id_token.get_secret_value() if self.id_token else None,
            }
        )

    @classmethod
    def from_json(cls, raw: str) -> "TokenSet":
        try:
            data = json.loads(raw)
            access = data["access_token"]
            if not isinstance(access, str) or not access:
                raise ValueError("empty access token")
            expires_at = datetime.fromisoformat(data["expires_at"]) if data["expires_at"] else None
            if expires_at is not None and expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            id_token = data.get("id_token")
            if id_token is not None and (not isinstance(id_token, str) or not id_token):
                raise ValueError("invalid ID token")
            scopes = data.get("scopes", [])
            if not isinstance(scopes, list):
                raise ValueError("invalid scopes")
            return cls(
                access_token=SecretStr(access),
                refresh_token=SecretStr(data["refresh_token"]) if data["refresh_token"] else None,
                expires_at=expires_at,
                scopes=tuple(str(item) for item in scopes),
                token_type=str(data.get("token_type", "bearer")),
                id_token=SecretStr(id_token) if id_token else None,
            )
        except (ValueError, KeyError, TypeError):
            raise SecretStoreError("Stored token record is malformed") from None


class SecretBackend(Protocol):
    def get(self, service: str, name: str) -> str | None: ...

    def set(self, service: str, name: str, value: str) -> None: ...

    def delete(self, service: str, name: str) -> None: ...


class KeyringBackend:
    @staticmethod
    def _module() -> tuple[ModuleType, type[Exception], type[Exception]]:
        try:
            import keyring
            from keyring.errors import KeyringError, PasswordDeleteError
        except ImportError:
            raise SecretStoreError("OS keyring package unavailable") from None
        return keyring, KeyringError, PasswordDeleteError

    def get(self, service: str, name: str) -> str | None:
        keyring, keyring_error, _ = self._module()
        try:
            value = keyring.get_password(service, name)
            if value is not None and not isinstance(value, str):
                raise SecretStoreError("OS keyring returned an invalid secret")
            return value
        except keyring_error:
            raise SecretStoreError("OS keyring unavailable") from None

    def set(self, service: str, name: str, value: str) -> None:
        keyring, keyring_error, _ = self._module()
        try:
            keyring.set_password(service, name, value)
        except keyring_error:
            raise SecretStoreError("OS keyring unavailable") from None

    def delete(self, service: str, name: str) -> None:
        keyring, keyring_error, password_delete_error = self._module()
        try:
            keyring.delete_password(service, name)
        except password_delete_error:
            return
        except keyring_error:
            raise SecretStoreError("OS keyring unavailable") from None


class EncryptedFileBackend:
    def __init__(self, path: Path, key: SecretStr) -> None:
        self.path = path
        self._lock = threading.RLock()
        try:
            self._fernet = Fernet(key.get_secret_value().encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError):
            raise SecretStoreError("Encrypted-store key is invalid") from None

    def _read(self) -> dict[str, str]:
        if self.path.is_symlink():
            raise SecretStoreError("Linked private store")
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self._fernet.decrypt(self.path.read_bytes()))
        except (InvalidToken, ValueError, OSError):
            raise SecretStoreError("Encrypted store could not be decrypted") from None
        if not isinstance(data, dict):
            raise SecretStoreError("Encrypted store is malformed")
        return data

    def _write(self, items: dict[str, str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_owner_only(self.path.parent, directory=True)
        temp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            payload = memoryview(self._fernet.encrypt(json.dumps(items).encode()))
            while payload:
                count = os.write(descriptor, payload)
                if not count:
                    raise OSError("Incomplete private store write")
                payload = payload[count:]
            os.fsync(descriptor)
        except BaseException:
            os.close(descriptor)
            temp.unlink(missing_ok=True)
            raise
        os.close(descriptor)
        os.replace(temp, self.path)
        ensure_owner_only(self.path)

    @contextlib.contextmanager
    def _exclusive(self) -> Iterator[None]:
        """Serializes read-modify-write operations across threads and processes."""
        with self._lock:
            if fcntl is None:  # pragma: no cover
                yield
                return
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(f"{self.path}.lock", flags, 0o600)
            try:
                if os.fstat(descriptor).st_nlink != 1:
                    raise SecretStoreError("Linked private lock")
                ensure_owner_only(Path(f"{self.path}.lock"))
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                yield
            finally:
                os.close(descriptor)

    def get(self, service: str, name: str) -> str | None:
        with self._exclusive():
            return self._read().get(f"{service}/{name}")

    def set(self, service: str, name: str, value: str) -> None:
        with self._exclusive():
            items = self._read()
            items[f"{service}/{name}"] = value
            self._write(items)

    def delete(self, service: str, name: str) -> None:
        with self._exclusive():
            items = self._read()
            if items.pop(f"{service}/{name}", None) is not None:
                self._write(items)


class SecretManager:
    def __init__(
        self, primary: SecretBackend | None = None, fallback: SecretBackend | None = None
    ) -> None:
        self._primary = primary
        self._fallback = fallback

    @classmethod
    def from_settings(cls, settings: BrowserSettings) -> "SecretManager":
        fallback = None
        if settings.browser_secret_store_key is not None:
            fallback = EncryptedFileBackend(
                settings.state_dir / "secrets.enc", settings.browser_secret_store_key
            )
        return cls(KeyringBackend(), fallback)

    @staticmethod
    def _name(provider: str) -> str:
        return f"{provider.strip().lower()}:oauth_tokens"

    def save_tokens(self, provider: str, tokens: TokenSet) -> None:
        name, value = self._name(provider), tokens.to_json()
        self._write_first(lambda b: b.set(SERVICE, name, value))

    def load_tokens(self, provider: str) -> TokenSet | None:
        name = self._name(provider)
        raw = self._read_first(lambda b: b.get(SERVICE, name))
        return TokenSet.from_json(raw) if raw else None

    def save_record(self, name: str, record: dict[str, str]) -> None:
        value = json.dumps(record)
        self._write_first(lambda b: b.set(SERVICE, name, value))

    def load_record(self, name: str) -> dict[str, str]:
        raw = self._read_first(lambda b: b.get(SERVICE, name))
        if not raw:
            return {}
        try:
            return dict(json.loads(raw))
        except (ValueError, TypeError):
            raise SecretStoreError("Stored record is malformed") from None

    def delete_tokens(self, provider: str) -> None:
        self.delete_record(self._name(provider))

    def delete_record(self, name: str) -> None:
        reached = False
        for backend in (self._primary, self._fallback):
            if backend is None:
                continue
            try:
                backend.delete(SERVICE, name)
                reached = True
            except SecretStoreError:
                continue
        if not reached:
            raise SecretStoreError(self._unavailable())

    def _read_first(self, op: Callable[[SecretBackend], str | None]) -> str | None:
        reached = False
        for backend in (self._primary, self._fallback):
            if backend is None:
                continue
            try:
                value = op(backend)
            except SecretStoreError:
                if backend is self._fallback:
                    raise
                continue
            reached = True
            if value is not None:
                return value
        if not reached:
            raise SecretStoreError(self._unavailable())
        return None

    def _write_first(self, op: Callable[[SecretBackend], None]) -> None:
        for backend in (self._primary, self._fallback):
            if backend is None:
                continue
            try:
                op(backend)
                return
            except SecretStoreError:
                continue
        raise SecretStoreError(self._unavailable())

    @staticmethod
    def _unavailable() -> str:
        return (
            "No secret store available: OS keyring unavailable and BROWSER_SECRET_STORE_KEY not set"
        )

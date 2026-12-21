from collections.abc import Callable

from cryptography.fernet import Fernet, InvalidToken

from browser.contracts.errors import SecretStoreError
from browser.security.secret_manager import SecretManager

PREFIX = "enc:v1:"
KEY_RECORD = "storage:field_key"
RETAINED_KEYS = 5


class FieldCipher:
    """Field encryption. Previous keys remain readable through a completed rotation."""

    def __init__(
        self,
        load_key: Callable[[], str],
        load_previous: Callable[[], str | None] | None = None,
        save_keys: Callable[[str, str], None] | None = None,
    ) -> None:
        self._load_key = load_key
        self._load_previous = load_previous
        self._save_keys = save_keys
        self._fernet: Fernet | None = None

    @classmethod
    def from_secrets(cls, secrets: SecretManager) -> "FieldCipher":
        def load() -> str:
            record = secrets.load_record(KEY_RECORD)
            if "key" not in record:
                secrets.save_record(KEY_RECORD, {"key": Fernet.generate_key().decode()})
                record = secrets.load_record(KEY_RECORD)
            return record["key"]

        def previous() -> str | None:
            return secrets.load_record(KEY_RECORD).get("previous")

        def save(current: str, old: str) -> None:
            earlier = secrets.load_record(KEY_RECORD).get("previous", "").split()
            retained = " ".join([old, *earlier][:RETAINED_KEYS])
            secrets.save_record(KEY_RECORD, {"key": current, "previous": retained})

        return cls(load, previous, save)

    @property
    def available(self) -> bool:
        try:
            self._cipher()
        except SecretStoreError:
            return False
        return True

    def encrypt(self, text: str) -> str:
        return PREFIX + self._cipher().encrypt(text.encode()).decode()

    def decrypt(self, value: str) -> str:
        if not value.startswith(PREFIX):
            return value
        token = value[len(PREFIX) :].encode()
        try:
            return self._cipher().decrypt(token).decode()
        except InvalidToken:
            pass
        self._fernet = None
        try:
            return self._cipher().decrypt(token).decode()
        except InvalidToken:
            older = self._load_previous() if self._load_previous else None
            for old in (older or "").split():
                try:
                    return self._build(old).decrypt(token).decode()
                except InvalidToken:
                    continue
            raise SecretStoreError("Stored data could not be decrypted") from None

    def rotate(self) -> None:
        """Makes a new current key while retaining old keys for crash recovery."""
        if self._save_keys is None:
            raise SecretStoreError("This cipher does not support key rotation")
        self._fernet = None
        current = self._load_key()
        self._save_keys(Fernet.generate_key().decode(), current)
        self._fernet = None

    @staticmethod
    def _build(key: str) -> Fernet:
        try:
            return Fernet(key.encode("ascii"))
        except ValueError:
            raise SecretStoreError("Storage encryption key is invalid") from None

    def _cipher(self) -> Fernet:
        if self._fernet is None:
            try:
                self._fernet = self._build(self._load_key())
            except (KeyError, ValueError):
                raise SecretStoreError("Storage encryption key is invalid") from None
        return self._fernet

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime

from browser.contracts.errors import ConversationIsolationError, SecretStoreError
from browser.contracts.requests import BrowserMessage, BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.conversation_manager.conversation_mapping import load_mappings, save_mapping
from browser.security.field_cipher import FieldCipher
from browser.storage.database import Database


@dataclass(frozen=True, slots=True)
class StoredMessage:
    sequence: int
    request_id: str
    provider: str
    message: BrowserMessage
    created_at: datetime


@dataclass(frozen=True, slots=True)
class ConversationRecord:
    conversation_id: str
    messages: tuple[StoredMessage, ...]
    provider_conversation_ids: dict[str, str]
    provider: str | None
    account_id: str | None
    created_at: datetime
    updated_at: datetime


class ConversationStore:
    def __init__(self, database: Database, cipher: FieldCipher | None = None) -> None:
        self._database = database
        self._cipher = cipher

    @property
    def writable(self) -> bool:
        return self._cipher is None or self._cipher.available

    def seal(self, text: str) -> str | None:
        if self._cipher is None:
            return text
        return self._cipher.encrypt(text) if self._cipher.available else None

    def reveal(self, value: str) -> str:
        return value if self._cipher is None else self._cipher.decrypt(value)

    async def rotate_key(self) -> int:
        """Rotates the field key and re-encrypts all stored sensitive columns atomically."""
        cipher = self._cipher
        if cipher is None:
            raise SecretStoreError("Encryption is not configured")

        def work(db: sqlite3.Connection) -> int:
            plain: list[tuple[str, str, int, str]] = []
            for table, column in (
                ("requests", "response"),
                ("requests", "request_payload"),
                ("messages", "content"),
                ("background_jobs", "payload"),
            ):
                rows = db.execute(
                    f"SELECT rowid, {column} FROM {table} WHERE {column} IS NOT NULL"  # nosec B608  # noqa: S608
                ).fetchall()
                plain.extend((table, column, rowid, cipher.decrypt(value)) for rowid, value in rows)
            cipher.rotate()
            for table, column, rowid, value in plain:
                db.execute(
                    f"UPDATE {table} SET {column} = ? WHERE rowid = ?",  # nosec B608  # noqa: S608
                    (cipher.encrypt(value), rowid),
                )
            return len(plain)

        return await self._database.run(work)

    async def get(
        self, conversation_id: str, provider: str, account_id: str
    ) -> ConversationRecord | None:
        def work(db: sqlite3.Connection) -> ConversationRecord | None:
            head = db.execute(
                "SELECT created_at, updated_at, provider, account_id FROM conversations "
                "WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            if head is None:
                return None
            stored_provider, stored_account = head[2], head[3]
            if stored_provider is None:
                if stored_account is not None:
                    raise ConversationIsolationError(
                        "Conversation has incomplete provider/account ownership metadata"
                    )
                count = db.execute(
                    "SELECT COUNT(*) FROM messages WHERE conversation_id = ?",
                    (conversation_id,),
                ).fetchone()[0]
                if count:
                    raise ConversationIsolationError(
                        "Legacy conversation has no provider/account ownership metadata"
                    )
            elif stored_provider != provider or stored_account != account_id:
                raise ConversationIsolationError(
                    "Conversation belongs to a different provider/account"
                )
            rows = db.execute(
                "SELECT sequence, request_id, provider, role, content, created_at "
                "FROM messages WHERE conversation_id = ? AND provider = ? ORDER BY sequence",
                (conversation_id, provider),
            )
            messages = tuple(
                StoredMessage(
                    seq,
                    request_id,
                    provider,
                    BrowserMessage(role=role, content=self.reveal(content)),
                    datetime.fromisoformat(created),
                )
                for seq, request_id, provider, role, content, created in rows
            )
            return ConversationRecord(
                conversation_id,
                messages,
                load_mappings(db, conversation_id, account_id),
                stored_provider,
                stored_account,
                datetime.fromisoformat(head[0]),
                datetime.fromisoformat(head[1]),
            )

        return await self._database.run(work)

    def _sealed(self, text: str) -> str:
        sealed = self.seal(text)
        if sealed is None:
            raise SecretStoreError("Cannot store conversation: no encryption key available")
        return sealed

    def append(
        self, db: sqlite3.Connection, request: BrowserRequest, response: BrowserResponse
    ) -> None:
        """Stores one completed turn inside the caller's transaction."""
        conversation_id = request.conversation_id
        if conversation_id is None:
            return
        now = datetime.now(UTC).isoformat()
        existing = db.execute(
            "SELECT provider, account_id FROM conversations WHERE conversation_id = ?",
            (conversation_id,),
        ).fetchone()
        if existing is not None:
            stored_provider, stored_account = existing
            if stored_provider is None:
                count = db.execute(
                    "SELECT COUNT(*) FROM messages WHERE conversation_id = ?",
                    (conversation_id,),
                ).fetchone()[0]
                if count or stored_account is not None:
                    raise ConversationIsolationError(
                        "Legacy conversation has no provider/account ownership metadata"
                    )
            elif stored_provider != request.provider or stored_account != request.account_id:
                raise ConversationIsolationError(
                    "Conversation belongs to a different provider/account"
                )
        db.execute(
            "INSERT INTO conversations "
            "(conversation_id, created_at, updated_at, provider, account_id) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(conversation_id) DO UPDATE SET "
            "updated_at = excluded.updated_at, "
            "provider = COALESCE(conversations.provider, excluded.provider), "
            "account_id = COALESCE(conversations.account_id, excluded.account_id)",
            (conversation_id, now, now, request.provider, request.account_id),
        )
        sequence = db.execute(
            "SELECT COALESCE(MAX(sequence), 0) FROM messages WHERE conversation_id = ?",
            (conversation_id,),
        ).fetchone()[0]
        turns = [(m.role, m.content) for m in request.messages]
        turns.append(("assistant", response.text))
        db.executemany(
            "INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    conversation_id,
                    number,
                    request.request_id,
                    response.provider,
                    role,
                    self._sealed(text),
                    now,
                )
                for number, (role, text) in enumerate(turns, start=sequence + 1)
            ],
        )
        remote = response.metadata.get("provider_conversation_id")
        if isinstance(remote, str) and remote:
            save_mapping(
                db,
                conversation_id,
                response.provider,
                request.account_id,
                remote,
            )

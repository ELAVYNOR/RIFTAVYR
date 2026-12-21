from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from browser.contracts.errors import StorageError
from browser.storage.database import Database

if TYPE_CHECKING:
    from browser.browser_methods.input_delivery import BrowserSubmissionReceipt


@dataclass(frozen=True, slots=True)
class StoredSubmission:
    receipt: BrowserSubmissionReceipt
    conversation_key: str
    provider_conversation_id: str | None
    state: str
    response_sha256: str | None
    response_character_count: int | None
    completed_at: datetime | None


class SubmissionStore:
    def __init__(self, database: Database) -> None:
        self._database = database

    async def save(
        self,
        receipt: BrowserSubmissionReceipt,
        *,
        conversation_key: str,
        provider_conversation_id: str | None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        attachment_names = json.dumps(receipt.attachment_names)
        submitted_at = receipt.submitted_at.isoformat()

        def work(db: sqlite3.Connection) -> None:
            row = db.execute(
                """
                SELECT correlation_id, account_id, conversation_key,
                       provider_conversation_id, prompt_sha256, attachment_names,
                       submitted_at, user_message_count_before, submitted,
                       provider_user_message_id
                FROM browser_submission_receipts WHERE request_id = ?
                """,
                (receipt.request_id,),
            ).fetchone()
            identity = (
                receipt.correlation_id,
                receipt.account_id,
                conversation_key,
                provider_conversation_id,
                receipt.prompt_sha256,
                attachment_names,
                submitted_at,
                receipt.user_message_count_before,
                int(receipt.submitted),
                receipt.provider_user_message_id,
            )
            if row is not None:
                if tuple(row) != identity:
                    raise StorageError(
                        "request_id is already associated with a different browser task"
                    )
                return
            db.execute(
                """
                INSERT INTO browser_submission_receipts (
                    request_id, correlation_id, account_id, conversation_key,
                    provider_conversation_id, prompt_sha256, attachment_names,
                    submitted_at, user_message_count_before, submitted, state,
                    updated_at, provider_user_message_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'submitted', ?, ?)
                """,
                (
                    receipt.request_id,
                    receipt.correlation_id,
                    receipt.account_id,
                    conversation_key,
                    provider_conversation_id,
                    receipt.prompt_sha256,
                    attachment_names,
                    submitted_at,
                    receipt.user_message_count_before,
                    int(receipt.submitted),
                    now,
                    receipt.provider_user_message_id,
                ),
            )

        await self._database.run(work)

    async def get(self, request_id: str) -> StoredSubmission | None:
        def work(db: sqlite3.Connection) -> tuple[Any, ...] | None:
            row = db.execute(
                """
                SELECT request_id, correlation_id, account_id, prompt_sha256,
                       attachment_names, submitted_at, user_message_count_before,
                       submitted, conversation_key, provider_conversation_id, state,
                       response_sha256, response_character_count, completed_at,
                       provider_user_message_id
                FROM browser_submission_receipts WHERE request_id = ?
                """,
                (request_id,),
            ).fetchone()
            return tuple(row) if row is not None else None

        row = await self._database.run(work)
        if row is None:
            return None
        from browser.browser_methods.input_delivery import BrowserSubmissionReceipt

        try:
            attachment_names = json.loads(row[4])
        except (json.JSONDecodeError, TypeError) as exc:
            raise StorageError("Stored browser submission receipt is malformed") from exc
        if not isinstance(attachment_names, list) or not all(
            isinstance(name, str) for name in attachment_names
        ):
            raise StorageError("Stored browser submission receipt is malformed")

        receipt = BrowserSubmissionReceipt(
            request_id=row[0],
            correlation_id=row[1],
            account_id=row[2],
            prompt_sha256=row[3],
            attachment_names=tuple(attachment_names),
            submitted_at=datetime.fromisoformat(row[5]),
            user_message_count_before=row[6],
            submitted=bool(row[7]),
            provider_user_message_id=row[14],
        )
        return StoredSubmission(
            receipt=receipt,
            conversation_key=row[8],
            provider_conversation_id=row[9],
            state=row[10],
            response_sha256=row[11],
            response_character_count=row[12],
            completed_at=datetime.fromisoformat(row[13]) if row[13] else None,
        )

    async def mark_completed(
        self,
        request_id: str,
        *,
        response_sha256: str,
        response_character_count: int,
    ) -> None:
        if (
            len(response_sha256) != 64
            or any(character not in "0123456789abcdef" for character in response_sha256)
            or type(response_character_count) is not int
            or response_character_count < 0
        ):
            raise StorageError("Completed browser response metadata is malformed")

        now = datetime.now(UTC).isoformat()

        def work(db: sqlite3.Connection) -> None:
            row = db.execute(
                """
                SELECT state, response_sha256, response_character_count, submitted
                FROM browser_submission_receipts WHERE request_id = ?
                """,
                (request_id,),
            ).fetchone()
            if row is None or not row[3]:
                raise StorageError(
                    "Cannot complete a browser task without a confirmed submission receipt"
                )
            if row[0] == "completed":
                if row[1] == response_sha256 and row[2] == response_character_count:
                    return
                raise StorageError("Completed browser response does not match stored receipt")
            cursor = db.execute(
                """
                UPDATE browser_submission_receipts
                SET state = 'completed', response_sha256 = ?,
                    response_character_count = ?, completed_at = ?, updated_at = ?
                WHERE request_id = ? AND submitted = 1 AND state = 'submitted'
                """,
                (
                    response_sha256,
                    response_character_count,
                    now,
                    now,
                    request_id,
                ),
            )
            if cursor.rowcount != 1:
                raise StorageError(
                    "Cannot complete a browser task without a confirmed submission receipt"
                )

        await self._database.run(work)

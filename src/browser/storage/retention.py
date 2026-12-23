import sqlite3
from datetime import UTC, datetime, timedelta

from browser.storage.database import Database

_CHILDREN = (
    "messages",
    "provider_conversations_scoped",
    "provider_conversations",
    "conversations",
)
_FINISHED_JOBS = "('completed', 'failed', 'uncertain')"


class RetentionManager:
    def __init__(self, database: Database) -> None:
        self._database = database

    async def purge_expired(self, days: int) -> int:
        if days <= 0:
            return 0
        cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()

        def work(db: sqlite3.Connection) -> int:
            expired = db.execute(
                "SELECT conversation_id FROM conversations WHERE updated_at < ?", (cutoff,)
            ).fetchall()
            for (conversation_id,) in expired:
                self._delete(db, conversation_id)
            db.execute("UPDATE requests SET response = NULL WHERE updated_at < ?", (cutoff,))
            db.execute(
                "DELETE FROM checkpoints WHERE created_at < ? AND request_id IN "
                "(SELECT request_id FROM requests WHERE status = 'completed')",
                (cutoff,),
            )
            db.execute(
                "DELETE FROM background_jobs WHERE updated_at < ? "
                "AND status IN ('completed', 'failed')",
                (cutoff,),
            )
            db.execute(
                "DELETE FROM checkpoints WHERE created_at < ? AND request_id NOT IN "
                "(SELECT request_id FROM requests)",
                (cutoff,),
            )
            db.execute(
                "DELETE FROM provider_cooldowns WHERE until_utc < ?",
                (datetime.now(UTC).isoformat(),),
            )
            return len(expired)

        return await self._database.run(work)

    async def delete_conversation(self, conversation_id: str) -> bool:
        def work(db: sqlite3.Connection) -> bool:
            return self._delete(db, conversation_id)

        return await self._database.run(work)

    @staticmethod
    def _delete(db: sqlite3.Connection, conversation_id: str) -> bool:
        db.execute(
            "DELETE FROM background_jobs WHERE status IN "  # noqa: S608
            f"{_FINISHED_JOBS} AND request_id IN "
            "(SELECT request_id FROM requests WHERE conversation_id = ?)",
            (conversation_id,),
        )
        db.execute(
            "UPDATE requests SET response = NULL WHERE conversation_id = ?", (conversation_id,)
        )
        removed = 0
        for table in _CHILDREN:
            query = f"DELETE FROM {table} WHERE conversation_id = ?"  # nosec B608  # noqa: S608
            removed = db.execute(query, (conversation_id,)).rowcount
        return removed > 0

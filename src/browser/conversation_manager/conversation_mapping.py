import sqlite3


def save_mapping(
    db: sqlite3.Connection,
    conversation_id: str,
    provider: str,
    account_id: str,
    provider_conversation_id: str,
) -> None:
    db.execute(
        """
        INSERT INTO provider_conversations_scoped
            (conversation_id, provider, account_id, provider_conversation_id)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(conversation_id, provider, account_id)
        DO UPDATE SET provider_conversation_id = excluded.provider_conversation_id
        """,
        (conversation_id, provider, account_id, provider_conversation_id),
    )


def load_mappings(db: sqlite3.Connection, conversation_id: str, account_id: str) -> dict[str, str]:
    rows = db.execute(
        """
        SELECT provider, provider_conversation_id
        FROM provider_conversations_scoped
        WHERE conversation_id = ? AND account_id = ?
        """,
        (conversation_id, account_id),
    )
    return {provider: remote for provider, remote in rows}

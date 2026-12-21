MIGRATIONS: tuple[str, ...] = (
    """
    CREATE TABLE requests (
        request_id TEXT PRIMARY KEY,
        correlation_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        conversation_id TEXT,
        fingerprint TEXT NOT NULL,
        status TEXT NOT NULL,
        response TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE conversations (
        conversation_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE messages (
        conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
        sequence INTEGER NOT NULL,
        request_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        role TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (conversation_id, sequence)
    );
    CREATE TABLE provider_conversations (
        conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
        provider TEXT NOT NULL,
        provider_conversation_id TEXT NOT NULL,
        PRIMARY KEY (conversation_id, provider)
    );
    """,
    """
    ALTER TABLE requests ADD COLUMN owner TEXT;
    CREATE TABLE checkpoints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX checkpoints_request ON checkpoints (request_id);
    """,
    """
    ALTER TABLE conversations ADD COLUMN provider TEXT;
    ALTER TABLE conversations ADD COLUMN account_id TEXT;
    CREATE INDEX conversations_owner ON conversations (provider, account_id);
    """,
    """
    CREATE TABLE background_jobs (
        request_id TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        account_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        payload TEXT NOT NULL,
        status TEXT NOT NULL,
        owner TEXT,
        attempts INTEGER NOT NULL DEFAULT 0,
        available_at TEXT NOT NULL,
        error_code TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX background_jobs_ready
        ON background_jobs (status, available_at, created_at);
    CREATE INDEX background_jobs_provider
        ON background_jobs (provider, account_id, status);
    CREATE TABLE provider_cooldowns (
        provider TEXT PRIMARY KEY,
        until_utc TEXT NOT NULL,
        reason TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE provider_conversations_scoped (
        conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
        provider TEXT NOT NULL,
        account_id TEXT NOT NULL,
        provider_conversation_id TEXT NOT NULL,
        PRIMARY KEY (conversation_id, provider, account_id)
    );
    INSERT OR IGNORE INTO provider_conversations_scoped
        (conversation_id, provider, account_id, provider_conversation_id)
    SELECT
        pc.conversation_id,
        pc.provider,
        COALESCE(c.account_id, 'default'),
        pc.provider_conversation_id
    FROM provider_conversations AS pc
    INNER JOIN conversations AS c
        ON c.conversation_id = pc.conversation_id;
    CREATE INDEX provider_conversations_account
        ON provider_conversations_scoped (provider, account_id);
    """,
    """
    ALTER TABLE requests ADD COLUMN request_payload TEXT;
    """,
    """
    CREATE TABLE browser_submission_receipts (
        request_id TEXT PRIMARY KEY,
        correlation_id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        conversation_key TEXT NOT NULL,
        provider_conversation_id TEXT,
        prompt_sha256 TEXT NOT NULL,
        attachment_names TEXT NOT NULL,
        submitted_at TEXT NOT NULL,
        user_message_count_before INTEGER NOT NULL,
        submitted INTEGER NOT NULL CHECK (submitted IN (0, 1)),
        state TEXT NOT NULL DEFAULT 'submitted',
        response_sha256 TEXT,
        response_character_count INTEGER,
        completed_at TEXT,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX browser_submission_receipts_account_conversation
        ON browser_submission_receipts (account_id, conversation_key, submitted_at);
    CREATE INDEX browser_submission_receipts_correlation
        ON browser_submission_receipts (correlation_id);
    """,
    """
    ALTER TABLE browser_submission_receipts ADD COLUMN provider_user_message_id TEXT;
    """,
)

import os
import sqlite3
from collections.abc import Container
from datetime import UTC, datetime

from browser.contracts.states import ExecutionStatus


def record(db: sqlite3.Connection, request_id: str, status: ExecutionStatus) -> None:
    db.execute(
        "INSERT INTO checkpoints (request_id, status, created_at) VALUES (?, ?, ?)",
        (request_id, status.value, datetime.now(UTC).isoformat()),
    )


def trail(db: sqlite3.Connection, request_id: str) -> tuple[ExecutionStatus, ...]:
    rows = db.execute(
        "SELECT status FROM checkpoints WHERE request_id = ? ORDER BY id", (request_id,)
    )
    return tuple(ExecutionStatus(row[0]) for row in rows)


def verify(db: sqlite3.Connection, request_id: str, status: ExecutionStatus) -> bool:
    """Rows written before checkpoints existed have no trail and are accepted."""
    history = trail(db, request_id)
    return not history or history[-1] is status


def owner_alive(owner: str, live_in_this_process: Container[str]) -> bool:
    pid_text = owner.partition(":")[0]
    if not pid_text.isdigit():
        return False
    pid = int(pid_text)
    if pid == os.getpid():
        return owner in live_in_this_process
    if os.name != "posix":
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True

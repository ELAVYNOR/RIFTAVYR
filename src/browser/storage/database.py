import asyncio
import os
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from browser.contracts.errors import StorageError
from browser.security.permissions import ensure_owner_only
from browser.storage.migrations import MIGRATIONS

T = TypeVar("T")


class Database:
    """SQLite access. Every call is one transaction on a worker thread; fails closed."""

    def __init__(self, path: Path) -> None:
        self.path = path

    async def initialize(self) -> None:
        await asyncio.to_thread(self._migrate)

    async def run(self, work: Callable[[sqlite3.Connection], T]) -> T:
        return await asyncio.to_thread(self._run, work)

    async def backup(self, destination: Path) -> None:
        await asyncio.to_thread(self._backup, destination)

    async def restore(self, source: Path) -> None:
        """Replaces the database from a verified backup. Stop the gateway first."""
        await asyncio.to_thread(self._restore, source)

    async def check_integrity(self) -> bool:
        try:
            return await self.run(lambda db: db.execute("PRAGMA quick_check").fetchone()[0] == "ok")
        except StorageError:
            return False

    def _restore(self, source: Path) -> None:
        if source.is_symlink() or not source.is_file() or self.path.is_symlink():
            raise StorageError("Backup source is not a regular file")
        try:
            origin = sqlite3.connect(f"{source.resolve().as_uri()}?mode=ro", uri=True)
            try:
                if origin.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise StorageError("Backup is corrupted")
                if origin.execute("PRAGMA user_version").fetchone()[0] > len(MIGRATIONS):
                    raise StorageError("Backup was written by a newer version")
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                target = sqlite3.connect(self.path, timeout=10.0)
                try:
                    origin.backup(target)
                finally:
                    target.close()
            finally:
                origin.close()
            ensure_owner_only(self.path)
        except (OSError, sqlite3.Error):
            raise StorageError("Restore failed") from None
        self._migrate()

    def _backup(self, destination: Path) -> None:
        if destination.exists() or destination.is_symlink():
            raise StorageError("Backup destination already exists")
        try:
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.close(os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            source = sqlite3.connect(self.path, timeout=10.0)
            try:
                target = sqlite3.connect(destination)
                try:
                    source.backup(target)
                finally:
                    target.close()
            finally:
                source.close()
            ensure_owner_only(destination)
        except (OSError, sqlite3.Error):
            raise StorageError("Backup failed") from None

    def _run(self, work: Callable[[sqlite3.Connection], T]) -> T:
        try:
            connection = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
            try:
                connection.execute("PRAGMA foreign_keys = ON")
                connection.execute("PRAGMA secure_delete = ON")
                connection.execute("BEGIN IMMEDIATE")
                try:
                    result = work(connection)
                except BaseException:
                    connection.execute("ROLLBACK")
                    raise
                connection.execute("COMMIT")
                return result
            finally:
                connection.close()
        except sqlite3.Error:
            raise StorageError("Local database unavailable") from None

    def _migrate(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            ensure_owner_only(self.path.parent, directory=True)
            if self.path.is_symlink():
                raise StorageError("Database path must not be a symbolic link")
            self.path.touch(exist_ok=True)
            ensure_owner_only(self.path)
            connection = sqlite3.connect(self.path, timeout=10.0)
            try:
                if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise StorageError("Local database is corrupted; restore a backup")
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version > len(MIGRATIONS):
                    raise StorageError("Local database was written by a newer version")
                for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
                    connection.executescript(
                        f"BEGIN; {script} PRAGMA user_version = {number}; COMMIT;"
                    )
            finally:
                connection.close()
        except (OSError, sqlite3.Error):
            raise StorageError("Local database could not be initialized") from None

import hashlib
import os
import re
import shutil
import stat
from pathlib import Path
from uuid import uuid4

from browser.contracts.errors import ProfileLocked
from browser.security.profile_isolation import assert_isolated


class ProfileManager:
    def __init__(self, data_dir: Path) -> None:
        self.root = data_dir.expanduser().resolve() / "profiles"

    def profile_path(self, application_id: str, account_id: str = "default") -> Path:
        app = self._safe_component(application_id)
        account = self._safe_component(account_id)
        return self.root / app / account

    def prepare(self, application_id: str, account_id: str = "default") -> Path:
        path = self.profile_path(application_id, account_id)
        assert_isolated(self.root, path)
        for directory in (self.root, path.parent, path):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._restrict_permissions(directory)
        return path

    @property
    def temporary_root(self) -> Path:
        return self.root / "_temporary"

    def create_temporary(self) -> Path:
        """Creates a disk profile that is removed when its lifecycle ends."""
        for directory in (self.root, self.temporary_root):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._restrict_permissions(directory)
        path = self.temporary_root / f"{os.getpid()}-{uuid4().hex}"
        path.mkdir(mode=0o700)
        self._restrict_permissions(path)
        assert_isolated(self.root, path)
        return path

    def remove_temporary(self, path: Path) -> None:
        if path.parent != self.temporary_root or path.is_symlink():
            raise ValueError("Not a temporary profile")
        shutil.rmtree(path, ignore_errors=True)

    def sweep_orphaned_temporary(self) -> int:
        """Removes temporary profiles whose owning process no longer exists."""
        removed = 0
        if not self.temporary_root.is_dir() or self.temporary_root.is_symlink():
            return 0
        for entry in self.temporary_root.iterdir():
            owner = entry.name.split("-", 1)[0]
            if entry.is_symlink() or not owner.isdigit():
                continue
            if int(owner) == os.getpid() or self._pid_alive(int(owner)):
                continue
            shutil.rmtree(entry, ignore_errors=True)
            removed += 1
        return removed

    def delete_account(self, application_id: str, account_id: str = "default") -> bool:
        """Deletes all persistent browser state of one account."""
        path = self.profile_path(application_id, account_id)
        assert_isolated(self.root, path)
        if not path.exists():
            return False
        lock = self.lock_path(application_id, account_id)
        if lock.exists() and not self._is_stale(lock):
            raise ProfileLocked(f"Profile is in use: {path}")
        shutil.rmtree(path)
        return True

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def lock_path(self, application_id: str, account_id: str = "default") -> Path:
        return self.profile_path(application_id, account_id) / ".browser-profile.lock"

    def acquire_lock(self, application_id: str, account_id: str = "default") -> int:
        path = self.prepare(application_id, account_id)
        lock = path / ".browser-profile.lock"
        for attempt in range(2):
            try:
                descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError as exc:
                if attempt == 0 and self._is_stale(lock):
                    lock.unlink(missing_ok=True)
                    continue
                raise ProfileLocked(f"Profile is already locked: {path}") from exc
            os.write(descriptor, str(os.getpid()).encode("ascii"))
            return descriptor
        raise ProfileLocked(f"Profile is already locked: {path}")

    def release_lock(
        self, application_id: str, account_id: str = "default", fd: int | None = None
    ) -> None:
        if fd is None:
            return
        lock = self.lock_path(application_id, account_id)
        owns_lock = False
        try:
            opened = os.fstat(fd)
            current = lock.stat(follow_symlinks=False)
            owns_lock = not lock.is_symlink() and (opened.st_dev, opened.st_ino) == (
                current.st_dev,
                current.st_ino,
            )
        except OSError:
            owns_lock = False
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        if owns_lock:
            lock.unlink(missing_ok=True)

    @staticmethod
    def _is_stale(lock: Path) -> bool:
        try:
            pid = int(lock.read_text().strip())
        except (OSError, ValueError):
            return True
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        return False

    @staticmethod
    def _safe_component(value: str) -> str:
        original = value.strip()
        if not original or original in {".", ".."} or set(original) == {"."}:
            raise ValueError("Invalid profile path component")
        if re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", original):
            return original

        slug = re.sub(r"[^a-zA-Z0-9_.-]", "_", original)[:80].strip("._-") or "profile"
        digest = hashlib.sha256(original.encode("utf-8")).hexdigest()[:16]
        return f"{slug}-{digest}"

    @staticmethod
    def _restrict_permissions(path: Path) -> None:
        if os.name == "posix":
            path.chmod(stat.S_IRWXU)

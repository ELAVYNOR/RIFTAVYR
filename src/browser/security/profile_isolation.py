from pathlib import Path

from browser.contracts.errors import BrowserContextError


def assert_isolated(profiles_root: Path, profile: Path) -> None:
    try:
        parts = profile.relative_to(profiles_root).parts
    except ValueError:
        raise BrowserContextError("Profile path is outside the profiles directory") from None
    if len(parts) != 2 or ".." in parts:
        raise BrowserContextError("Profile path must be <application>/<account>")
    current = profiles_root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise BrowserContextError("Profile path must not contain symbolic links")

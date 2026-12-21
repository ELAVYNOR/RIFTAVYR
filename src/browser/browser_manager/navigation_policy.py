from collections.abc import Collection
from urllib.parse import urlsplit

from playwright.async_api import Route

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _origin(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if host is None or parts.username is not None or parts.password is not None:
        return None
    if parts.scheme != "https" and not (parts.scheme == "http" and host in _LOOPBACK):
        return None
    default = 443 if parts.scheme == "https" else 80
    return f"{parts.scheme}://{host}:{port or default}"


class NavigationPolicy:
    """Default deny. Only fixed origins are reachable."""

    def __init__(self, allowed_origins: Collection[str] = ()) -> None:
        self._origins = frozenset(o for o in map(_origin, allowed_origins) if o)

    def allows(self, url: str) -> bool:
        return url == "about:blank" or _origin(url) in self._origins

    async def guard(self, route: Route) -> None:
        request = route.request
        if request.is_navigation_request() and not self.allows(request.url):
            await route.abort()
        else:
            await route.continue_()

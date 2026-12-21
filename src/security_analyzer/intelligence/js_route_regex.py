"""Completion-driven extraction of likely API paths from JavaScript source text."""
from __future__ import annotations

import re

_PATTERNS = (
    re.compile(r"""(?:fetch|axios(?:\.\w+)?|\.get|\.post|\.put|\.patch|\.delete|request)\(\s*[`'\"]((?:/|https?://)[^`'\"\s]+)[`'\"]"""),
    re.compile(r"""[`'\"](/(?:api|v\d|graphql|auth|oauth|admin|account|user|users|orders|events|session|login|logout|token)[A-Za-z0-9_\-./{}$:]*)[`'\"]"""),
    re.compile(r"""baseURL\s*:\s*[`'\"]([^`'\"]+)[`'\"]"""),
    re.compile(r"""path\s*:\s*[`'\"](/[A-Za-z0-9_\-./:*]*)[`'\"]"""),
)
_STATIC_SUFFIX = (".png", ".svg", ".css", ".woff", ".woff2", ".jpg", ".ico")


def extract_routes(js_text: str) -> list[str]:
    if not isinstance(js_text, str):
        return []
    output: list[str] = []
    seen: set[str] = set()
    for pattern in _PATTERNS:
        for match in pattern.finditer(js_text):
            raw_route = match.group(1).split("#", 1)[0]
            path, separator, query = raw_route.partition("?")
            path = path.rstrip("/") or "/"
            route = path + (separator + query if separator else "")
            if path.lower().endswith(_STATIC_SUFFIX):
                continue
            if route not in seen:
                seen.add(route)
                output.append(route)
    return output

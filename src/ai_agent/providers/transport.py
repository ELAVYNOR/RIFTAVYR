"""The only place in RIFTAVYR that puts model traffic on the wire."""
from __future__ import annotations

import urllib.request
from typing import Any

import requests

__all__ = ["acompletion", "completion_cost", "http_post", "urlopen"]


async def acompletion(**kwargs: Any) -> Any:
    import litellm

    return await litellm.acompletion(**kwargs)


def completion_cost(response: Any) -> Any:
    import litellm

    return litellm.completion_cost(completion_response=response)


def http_post(url: str, **kwargs: Any) -> Any:
    return requests.post(url, **kwargs)  # noqa: S113


def urlopen(request: Any, *, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 - callers validate the scheme

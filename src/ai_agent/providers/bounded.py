"""Size-capped JSON reading shared by every canonical HTTP provider."""
from __future__ import annotations

import json
from typing import Any

__all__ = ["read_json_bounded"]


def read_json_bounded(response: Any, limit: int, label: str = "AI response") -> Any:
    too_big = f"{label} exceeds {limit // 1024} KiB"
    if hasattr(response, "iter_content"):
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=16384):
            if not chunk:
                continue
            total += len(chunk)
            if total > limit:
                response.close()
                raise ValueError(too_big)
            chunks.append(chunk)
        return json.loads(b"".join(chunks).decode("utf-8"))
    content = getattr(response, "content", None)
    if isinstance(content, bytes):
        if len(content) > limit:
            raise ValueError(too_big)
        return json.loads(content.decode("utf-8"))
    return response.json()

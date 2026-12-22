"""Embedding model calls."""
from __future__ import annotations

import asyncio
import json
import math
import urllib.request

from ai_agent.core.errors import ProviderError
from ai_agent.providers import transport
from qito import NativeCall, NativeUsage, dispatch_native_sync
from qito.compression.integrity import redact_secrets

__all__ = ["ollama_embed"]


def ollama_embed(base_url: str, model: str, text: str, *, timeout: float) -> list[float]:
    if not base_url.startswith(("http://", "https://")):
        raise ValueError("embedding base_url must use http or https")
    request = urllib.request.Request(  # noqa: S310
        base_url.rstrip("/") + "/api/embeddings",
        data=json.dumps({"model": model, "prompt": redact_secrets(text)}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    def post() -> dict:
        with transport.urlopen(request, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if not isinstance(data, dict):
            raise ProviderError("embedding response is not a JSON object")
        return data

    async def call() -> dict:
        return await asyncio.to_thread(post)

    body = dispatch_native_sync(
        NativeCall(application="riftavyr_evolution", provider="ollama", model=model,
                   task_type="embedding", local=True),
        call,
        lambda data: NativeUsage(data.get("prompt_eval_count"), None, 0.0),
    )
    vector = body.get("embedding") if isinstance(body, dict) else None
    if not isinstance(vector, list) or not vector:
        raise ProviderError("embedding response contains no vector")
    try:
        values = [float(v) for v in vector]
    except (TypeError, ValueError) as exc:
        raise ProviderError("embedding response contains a non-numeric value") from exc
    if not all(math.isfinite(v) for v in values):
        raise ProviderError("embedding response contains a non-finite value")
    return values

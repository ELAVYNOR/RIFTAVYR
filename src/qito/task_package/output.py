"""Canonical, transport-neutral response contract and validation."""
from __future__ import annotations

import hashlib
import math
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class NormalizedResponse:
    schema_version: str
    request_id: str
    conversation_id: str
    correlation_id: str
    status: str
    text: str
    format: str
    provider: str
    model: str | None
    transport: str
    content_hash: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    finish_reason: str | None = None
    provider_metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        text = value.pop("text")
        value.pop("format")
        value["response"] = {"text": text, "format": self.format}
        value["metadata"] = {
            "provider": self.provider,
            "model": self.model,
            "transport": self.transport,
            "content_hash": self.content_hash,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": self.cost_usd,
            "finish_reason": self.finish_reason,
            "provider_metadata": dict(self.provider_metadata),
        }
        for key in ("provider", "model", "transport", "content_hash", "input_tokens", "output_tokens", "cost_usd", "finish_reason", "provider_metadata"):
            value.pop(key, None)
        return value


def _optional_nonnegative(name: str, value: int | float | None) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a non-negative finite number or null")


def normalize_output(
    *, text: str, request_id: str, conversation_id: str, correlation_id: str,
    provider: str, model: str | None, transport: str,
    input_tokens: int | None = None, output_tokens: int | None = None,
    cost_usd: float | None = None, finish_reason: str | None = None,
    provider_metadata: Mapping[str, Any] | None = None, format: str = "text",
) -> NormalizedResponse:
    """Validate a completed transport result and calculate its authoritative SHA-256."""
    for name, value, maximum in (
        ("request_id", request_id, 256),
        ("conversation_id", conversation_id, 200),
        ("correlation_id", correlation_id, 256),
        ("provider", provider, 100),
        ("transport", transport, 32),
    ):
        if not isinstance(value, str) or not value.strip() or len(value) > maximum:
            raise ValueError(f"{name} must be a non-empty string of at most {maximum} characters")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("completed response text must be a non-empty string")
    if model is not None and (not isinstance(model, str) or not model.strip()):
        raise ValueError("model must be null or a non-empty string")
    _optional_nonnegative("input_tokens", input_tokens)
    _optional_nonnegative("output_tokens", output_tokens)
    _optional_nonnegative("cost_usd", cost_usd)
    if provider_metadata is not None and not isinstance(provider_metadata, Mapping):
        raise ValueError("provider_metadata must be a mapping")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return NormalizedResponse(
        schema_version="1.0", request_id=request_id, conversation_id=conversation_id,
        correlation_id=correlation_id, status="completed", text=text, format=format,
        provider=provider, model=model, transport=transport, content_hash=digest,
        input_tokens=input_tokens, output_tokens=output_tokens, cost_usd=cost_usd,
        finish_reason=finish_reason or None, provider_metadata=dict(provider_metadata or {}),
    )


def validate_structured_output(value: Any, schema: Mapping[str, Any], path: str = "$") -> None:
    """Validate the response constraints used by the existing AI Agent contract."""
    types = {"object": dict, "array": list, "string": str, "boolean": bool,
             "integer": int, "number": (int, float), "null": type(None)}
    if not isinstance(schema, Mapping):
        raise ValueError(f"{path}: expected a schema object")
    expected = schema.get("type")
    names = [expected] if isinstance(expected, str) else list(expected or ())
    if names:
        def matches(name: str) -> bool:
            if name not in types:
                return False
            if name in ("integer", "number") and isinstance(value, bool):
                return False
            return isinstance(value, types[name])
        if not any(matches(name) for name in names):
            raise ValueError(f"{path}: response type differs from expected schema")
    if "const" in schema and value != schema["const"]:
        raise ValueError(f"{path}: response differs from required value")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{path}: response is not an expected value")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for name in schema.get("required", ()):
            if name not in value:
                raise ValueError(f"{path}.{name}: required response field missing")
        for name, item in value.items():
            if name in properties:
                validate_structured_output(item, properties[name], f"{path}.{name}")
            elif schema.get("additionalProperties") is False:
                raise ValueError(f"{path}.{name}: unexpected response field")
    elif isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise ValueError(f"{path}: too few response items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise ValueError(f"{path}: too many response items")
        items = schema.get("items")
        if isinstance(items, Mapping):
            for index, item in enumerate(value):
                validate_structured_output(item, items, f"{path}[{index}]")
    elif isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise ValueError(f"{path}: response string is too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise ValueError(f"{path}: response string is too long")
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(value):
            raise ValueError(f"{path}: response number is not finite")
        if "minimum" in schema and value < schema["minimum"]:
            raise ValueError(f"{path}: response number below expected minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise ValueError(f"{path}: response number above expected maximum")

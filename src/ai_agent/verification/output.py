"""Model output parsing and JSON-schema-subset validation."""
from __future__ import annotations

import json
import math
import re
from typing import Any, Mapping

from ai_agent.core.errors import InvalidModelOutputError

__all__ = ["parse_json_object", "loads_strict", "validate_schema", "OutputVerifier"]

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$")
_TYPES: dict[str, Any] = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
_SUPPORTED_TYPES = frozenset(_TYPES) | {"number", "integer"}


class _StrictJSONError(ValueError):
    """Valid-looking JSON that is ambiguous or non-standard (duplicate key, NaN, Infinity)."""


def _reject_constant(name: str) -> Any:
    raise _StrictJSONError(f"non-standard JSON constant {name}")


def _parse_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise _StrictJSONError("non-finite JSON number")
    return value


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise _StrictJSONError(f"duplicate JSON key {key!r}")
        out[key] = val
    return out


def loads_strict(text: str) -> Any:
    """json.loads that rejects duplicate keys, NaN/Infinity and overflowing numbers."""
    return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant, parse_float=_parse_float)


def _object_segments(text: str) -> list[str]:
    """Top-level balanced ``{...}`` segments; braces inside JSON strings are ignored."""
    segments: list[str] = []
    depth, start, in_str, escaped = 0, 0, False, False
    for i, ch in enumerate(text):
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"' and depth:
            in_str = True
        elif ch == "{":
            if not depth:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if not depth:
                segments.append(text[start:i + 1])
    return segments


def parse_json_object(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise InvalidModelOutputError("model output is not text")
    cleaned = _FENCE.sub("", text.strip())
    if cleaned.startswith("[") and cleaned.endswith("]"):
        try:
            envelope = loads_strict(cleaned)
        except ValueError:
            pass
        else:
            if isinstance(envelope, list):
                raise InvalidModelOutputError("model output is an array, expected an object")
    segments = _object_segments(cleaned)
    if not segments:
        raise InvalidModelOutputError("model output contains no JSON object")
    found: list[dict[str, Any]] = []
    for segment in segments:
        try:
            value = loads_strict(segment)
        except _StrictJSONError as exc:
            raise InvalidModelOutputError(f"model output is ambiguous or non-standard JSON: {exc}") from exc
        except ValueError:
            continue
        if isinstance(value, dict):
            found.append(value)
    if not found:
        raise InvalidModelOutputError("model output is not valid JSON")
    if len(found) > 1:
        raise InvalidModelOutputError("model output contains multiple JSON objects")
    return found[0]


def _type_ok(value: Any, name: str) -> bool:
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "boolean":
        return isinstance(value, bool)
    return isinstance(value, _TYPES[name])


def _same_json(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_same_json(v, right[k]) for k, v in left.items())
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_same_json(a, b) for a, b in zip(left, right, strict=False))
    return left == right


def validate_schema(value: Any, schema: Mapping[str, Any], path: str = "$") -> list[str]:
    if not isinstance(schema, Mapping):
        return [f"{path}: schema must be an object"]
    errors: list[str] = []
    expected = schema.get("type")
    if "type" in schema and (not isinstance(expected, (str, list, tuple)) or not expected):
        return [f"{path}: invalid schema type declaration"]
    names = [expected] if isinstance(expected, str) else list(expected or [])
    unsupported = [n for n in names if not isinstance(n, str) or n not in _SUPPORTED_TYPES]
    if unsupported:
        return [f"{path}: unsupported schema type {unsupported[0]!r}"]
    if names and not any(_type_ok(value, n) for n in names):
        return [f"{path}: expected {'|'.join(names)}"]
    if "const" in schema and not _same_json(value, schema["const"]):
        errors.append(f"{path}: differs from const")
    if "enum" in schema:
        choices = schema["enum"]
        if not isinstance(choices, (list, tuple)):
            return [f"{path}: invalid enum declaration"]
        if not any(_same_json(value, choice) for choice in choices):
            errors.append(f"{path}: not in enum")
    for key in ("minimum", "maximum"):
        if key in schema and (type(schema[key]) not in (int, float)
                              or (type(schema[key]) is float and not math.isfinite(schema[key]))):
            return [f"{path}: invalid {key} declaration"]
    for key in ("minLength", "maxLength", "minItems", "maxItems"):
        if key in schema and (type(schema[key]) is not int or schema[key] < 0):
            return [f"{path}: invalid {key} declaration"]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: above maximum")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: too long")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        required = schema.get("required", ())
        if not isinstance(props, Mapping) or not all(isinstance(k, str) for k in props):
            return [f"{path}: invalid properties declaration"]
        if not isinstance(required, (list, tuple)) or not all(isinstance(k, str) for k in required):
            return [f"{path}: invalid required declaration"]
        errors += [f"{path}.{k}: required" for k in required if k not in value]
        if schema.get("additionalProperties") is False:
            errors += [f"{path}.{k}: unexpected property" for k in value if k not in props]
        for key, sub in props.items():
            if key in value:
                errors += validate_schema(value[key], sub, f"{path}.{key}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: too few items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: too many items")
        if isinstance(schema.get("items"), Mapping):
            for i, item in enumerate(value):
                errors += validate_schema(item, schema["items"], f"{path}[{i}]")
    return errors


class OutputVerifier:
    def verify(self, text: str, schema: Mapping[str, Any] | None) -> dict[str, Any] | None:
        if schema is None:
            return None
        parsed = parse_json_object(text)
        errors = validate_schema(parsed, schema)
        if errors:
            raise InvalidModelOutputError("model output violates schema", details={"errors": errors[:10]})
        return parsed

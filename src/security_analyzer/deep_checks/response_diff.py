from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

VOLATILE_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
VOLATILE_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
RESOURCE_ID_KEY_RE = re.compile(r"(?i)(?:^|[._-])(?:id|uuid|resource_id|object_id|record_id)$")
OWNERSHIP_KEY_RE = re.compile(r"(?i)(?:owner|user_id|tenant_id|account_id|org_id|organization_id|customer_id|created_by)")
STATE_KEY_RE = re.compile(r"(?i)(?:status|state|role|permission|approved|verified|active|balance|amount|paid)")
SENSITIVE_FIELD_RE = re.compile(r"(?i)(?:password|passwd|secret|token|api[_-]?key|ssn|social_security|email|phone|credit_card|authorization|cookie)")
SENSITIVE_QUERY_RE = re.compile(r"(?i)(token|secret|password|passwd|api[-_]?key|auth|jwt|session|cookie|code)")


def _redact_url(url: str) -> str:
    parsed = urlsplit(url)
    query = [
        (key, "[REDACTED]" if SENSITIVE_QUERY_RE.search(key) else value[:64])
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))


def _semantic_json_fields(obj: Any) -> dict[str, Any]:
    """Extract only key names and hashes of selected JSON values; never retain raw values."""
    resource_ids: dict[str, str] = {}
    ownership: dict[str, str] = {}
    states: dict[str, str] = {}
    sensitive: set[str] = set()

    def visit(value: Any, prefix: str = "", depth: int = 0) -> None:
        if depth > 5:
            return
        if isinstance(value, dict):
            for key, child in list(value.items())[:512]:
                path = f"{prefix}.{key}" if prefix else str(key)
                key_text = str(key)
                if SENSITIVE_FIELD_RE.search(key_text):
                    sensitive.add(path[:256])
                if RESOURCE_ID_KEY_RE.search(key_text) or key_text.lower() in {"id", "uuid"}:
                    resource_ids[path[:256]] = hashlib.sha256(
                        json.dumps(child, sort_keys=True, default=str, separators=(",", ":")).encode()
                    ).hexdigest()
                if OWNERSHIP_KEY_RE.search(key_text):
                    ownership[path[:256]] = hashlib.sha256(
                        json.dumps(child, sort_keys=True, default=str, separators=(",", ":")).encode()
                    ).hexdigest()
                if STATE_KEY_RE.search(key_text):
                    states[path[:256]] = hashlib.sha256(
                        json.dumps(child, sort_keys=True, default=str, separators=(",", ":")).encode()
                    ).hexdigest()
                visit(child, path, depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value[:32]):
                visit(child, f"{prefix}[{index}]", depth + 1)

    visit(obj)
    return {
        "resource_id_hashes": resource_ids,
        "ownership_value_hashes": ownership,
        "state_value_hashes": states,
        "sensitive_fields": sorted(sensitive)[:256],
    }


def _extract_json_shape(obj: Any, prefix: str = "", depth: int = 0) -> list[str]:
    if depth > 4:
        return [f"{prefix}:<max_depth>"] if prefix else []
    keys: list[str] = []
    if isinstance(obj, dict):
        for k in sorted(obj.keys()):
            child_prefix = f"{prefix}.{k}" if prefix else str(k)
            keys.append(child_prefix)
            keys.extend(_extract_json_shape(obj[k], child_prefix, depth + 1))
    elif isinstance(obj, list):
        list_prefix = f"{prefix}[]" if prefix else "[]"
        keys.append(list_prefix)
        if obj:
            keys.extend(_extract_json_shape(obj[0], list_prefix, depth + 1))
    return sorted(set(keys))


@dataclass(frozen=True)
class ResponseFingerprint:
    identity_id: str
    url: str
    method: str
    status_code: int
    content_type: str
    content_length: int
    redirect_location: str
    normalized_body_sha256: str
    json_keys: list[str] = field(default_factory=list)
    is_json: bool = False
    looks_like_login_page: bool = False
    resource_id_hashes: dict[str, str] = field(default_factory=dict)
    ownership_value_hashes: dict[str, str] = field(default_factory=dict)
    state_value_hashes: dict[str, str] = field(default_factory=dict)
    sensitive_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_response(
        cls,
        *,
        identity_id: str,
        url: str,
        method: str,
        response: requests.Response,
    ) -> ResponseFingerprint:
        ctype = response.headers.get("Content-Type", "")
        raw_bytes = response.content or b""
        text_sample = response.text[:65536] if raw_bytes else ""

        json_keys: list[str] = []
        semantic_fields: dict[str, Any] = {}
        is_json = False
        try:
            parsed = response.json()
            is_json = True
            json_keys = _extract_json_shape(parsed)
            semantic_fields = _semantic_json_fields(parsed)
        except (ValueError, TypeError):
            is_json = False

        scrubbed = VOLATILE_TIMESTAMP_RE.sub("<TS>", text_sample)
        scrubbed = VOLATILE_UUID_RE.sub("<UUID>", scrubbed)
        scrubbed = re.sub(r"\s+", " ", scrubbed).strip()
        norm_hash = hashlib.sha256(scrubbed.encode("utf-8", errors="replace")).hexdigest()

        location = _redact_url(response.headers.get("Location", "").strip())
        lower_sample = text_sample[:4096].lower()
        login_page = (
            response.status_code in {301, 302, 303, 307, 308}
            and any(tok in location.lower() for tok in ("login", "signin", "auth"))
        ) or (
            "html" in ctype.lower()
            and ("type=\"password\"" in lower_sample or "type='password'" in lower_sample)
        )

        return cls(
            identity_id=identity_id,
            url=url,
            method=method.upper(),
            status_code=int(response.status_code),
            content_type=ctype,
            content_length=len(raw_bytes),
            redirect_location=location,
            normalized_body_sha256=norm_hash,
            json_keys=json_keys,
            is_json=is_json,
            looks_like_login_page=login_page,
            **semantic_fields,
        )


def json_shape_similarity(fp_a: ResponseFingerprint, fp_b: ResponseFingerprint) -> float:
    if not fp_a.json_keys and not fp_b.json_keys:
        return 1.0 if fp_a.normalized_body_sha256 == fp_b.normalized_body_sha256 else 0.0
    set_a = set(fp_a.json_keys)
    set_b = set(fp_b.json_keys)
    union = set_a | set_b
    if not union:
        return 0.0
    return round(len(set_a & set_b) / len(union), 3)


def is_substantive_success(fp: ResponseFingerprint) -> bool:
    if fp.status_code not in {200, 201, 206}:
        return False
    if fp.looks_like_login_page:
        return False
    if fp.content_length == 0:
        return False
    return True



@dataclass(frozen=True)
class ResponseDifferential:
    """Deterministic comparison of two identity/state response fingerprints."""

    left_identity: str
    right_identity: str
    status_changed: bool
    content_type_changed: bool
    redirect_changed: bool
    body_hash_equal: bool
    json_shape_similarity: float
    added_json_keys: list[str] = field(default_factory=list)
    removed_json_keys: list[str] = field(default_factory=list)
    substantive_success_left: bool = False
    substantive_success_right: bool = False
    same_successful_representation: bool = False
    changed_resource_id_fields: list[str] = field(default_factory=list)
    changed_ownership_fields: list[str] = field(default_factory=list)
    changed_state_fields: list[str] = field(default_factory=list)
    newly_exposed_sensitive_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compare_response_fingerprints(
    left: ResponseFingerprint,
    right: ResponseFingerprint,
) -> ResponseDifferential:
    """Compare responses without treating a difference as proof of a vulnerability."""
    left_keys = set(left.json_keys)
    right_keys = set(right.json_keys)
    body_equal = left.normalized_body_sha256 == right.normalized_body_sha256
    left_success = is_substantive_success(left)
    right_success = is_substantive_success(right)
    same_representation = (
        left_success
        and right_success
        and left.content_type.split(";", 1)[0].strip().lower()
        == right.content_type.split(";", 1)[0].strip().lower()
        and body_equal
    )
    def changed_hash_fields(a: dict[str, str], b: dict[str, str]) -> list[str]:
        return sorted(key for key in set(a) | set(b) if a.get(key) != b.get(key))[:256]

    return ResponseDifferential(
        left_identity=left.identity_id,
        right_identity=right.identity_id,
        status_changed=left.status_code != right.status_code,
        content_type_changed=(
            left.content_type.split(";", 1)[0].strip().lower()
            != right.content_type.split(";", 1)[0].strip().lower()
        ),
        redirect_changed=left.redirect_location != right.redirect_location,
        body_hash_equal=body_equal,
        json_shape_similarity=json_shape_similarity(left, right),
        added_json_keys=sorted(right_keys - left_keys)[:256],
        removed_json_keys=sorted(left_keys - right_keys)[:256],
        substantive_success_left=left_success,
        substantive_success_right=right_success,
        same_successful_representation=same_representation,
        changed_resource_id_fields=changed_hash_fields(left.resource_id_hashes, right.resource_id_hashes),
        changed_ownership_fields=changed_hash_fields(left.ownership_value_hashes, right.ownership_value_hashes),
        changed_state_fields=changed_hash_fields(left.state_value_hashes, right.state_value_hashes),
        newly_exposed_sensitive_fields=sorted(set(right.sensitive_fields) - set(left.sensitive_fields))[:256],
    )

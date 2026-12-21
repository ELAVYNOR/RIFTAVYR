"""Canonical JSON and readable TXT serializers for QITO task packages."""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import replace
from typing import Any, Mapping

from .models import TaskAttachment, TaskExecution, TaskPackage
from .validator import validate_task_package


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def build_task_package(
    *, request_id: str, conversation_id: str, instruction: str,
    messages: tuple[Mapping[str, Any], ...] | list[Mapping[str, Any]],
    transport: str, provider: str, model: str | None = None,
    context: tuple[Mapping[str, Any], ...] | list[Mapping[str, Any]] = (),
    attachments: tuple[TaskAttachment, ...] | list[TaskAttachment] = (),
    metadata: Mapping[str, Any] | None = None,
) -> TaskPackage:
    package = TaskPackage(
        schema_version="1.0", request_id=request_id, conversation_id=conversation_id,
        instruction=instruction, messages=tuple(dict(m) for m in messages),
        context=tuple(dict(item) for item in context),
        execution=TaskExecution(transport=transport, provider=provider, model=model),
        attachments=tuple(attachments), metadata=dict(metadata or {}),
    )
    validate_task_package(package, require_hash=False)
    digest = hashlib.sha256(_canonical(package.to_dict(include_hash=False))).hexdigest()
    package = replace(package, content_hash=digest)
    validate_task_package(package)
    return package


def serialize_json(package: TaskPackage) -> bytes:
    validate_task_package(package)
    return _canonical(package.to_dict()) + b"\n"


def serialize_txt(package: TaskPackage) -> bytes:
    """Serialize a deterministic text envelope; JSON metadata remains machine-readable."""
    validate_task_package(package)
    header = {
        "schema_version": package.schema_version,
        "request_id": package.request_id,
        "conversation_id": package.conversation_id,
        "execution": package.execution.to_dict(),
        "attachments": [item.to_dict() for item in package.attachments],
        "created_at": package.created_at,
        "content_hash": package.content_hash,
    }
    lines = ["RIFTAVYR-QITO-TASK/1", "[METADATA]", json.dumps(header, ensure_ascii=False, sort_keys=True),
             "[INSTRUCTION]", package.instruction, "[MESSAGES]"]
    for message in package.messages:
        lines.extend((f"<{message['role']}>", str(message["content"])))
    if package.context:
        lines.append("[CONTEXT]")
        lines.extend(json.dumps(dict(item), ensure_ascii=False, sort_keys=True) for item in package.context)
    metadata = dict(package.metadata)
    intake = metadata.pop("intake", None)
    if isinstance(intake, Mapping):
        lines.extend(("[TASK_TYPE]", str(intake.get("task_type", ""))))
        lines.extend(("[CONSTRAINTS]", *[str(c) for c in intake.get("constraints", ())]))
        lines.extend(("[EXPECTED_OUTPUT]", json.dumps(intake.get("expected_output", {}), ensure_ascii=False, sort_keys=True)))
    if metadata:
        lines.extend(("[APPLICATION_METADATA]", json.dumps(metadata, ensure_ascii=False, sort_keys=True)))
    return ("\n".join(lines) + "\n").encode("utf-8")


def deserialize_json(data: bytes | str) -> TaskPackage:
    try:
        raw = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
        raise ValueError("invalid task-package JSON") from exc
    if not isinstance(raw, dict):
        raise ValueError("task-package JSON root must be an object")
    package = TaskPackage.from_mapping(raw)
    validate_task_package(package)
    expected = hashlib.sha256(_canonical(package.to_dict(include_hash=False))).hexdigest()
    if not hmac.compare_digest(package.content_hash, expected):
        raise ValueError("task-package content hash mismatch")
    return package

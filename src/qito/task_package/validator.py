"""Strict validation for QITO task packages."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from .models import TaskPackage

_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_ALLOWED_TRANSPORTS = {"api", "browser", "local"}
_ALLOWED_ROLES = {"system", "user", "assistant", "tool"}


def validate_task_package(package: TaskPackage, *, require_hash: bool = True) -> None:
    if package.schema_version != "1.0":
        raise ValueError("unsupported task-package schema_version")
    for name, value, maximum in (
        ("request_id", package.request_id, 256),
        ("conversation_id", package.conversation_id, 200),
    ):
        if not isinstance(value, str) or not value.strip() or len(value) > maximum:
            raise ValueError(f"{name} must be a non-empty string of at most {maximum} characters")
    if not isinstance(package.instruction, str) or not package.instruction.strip():
        raise ValueError("task instruction must be a non-empty string")
    if not package.messages:
        raise ValueError("task messages must not be empty")
    for index, message in enumerate(package.messages):
        if not isinstance(message, dict) and not hasattr(message, "get"):
            raise ValueError(f"message {index} must be an object")
        if message.get("role") not in _ALLOWED_ROLES:
            raise ValueError(f"message {index} has an unsupported role")
        if not isinstance(message.get("content"), str):
            raise ValueError(f"message {index} content must be text")
    if package.execution.transport not in _ALLOWED_TRANSPORTS:
        raise ValueError("execution.transport must be api, browser, or local")
    if not package.execution.provider.strip():
        raise ValueError("execution.provider is required")
    if package.execution.model is not None and not package.execution.model.strip():
        raise ValueError("execution.model must be null or a non-empty string")
    try:
        datetime.fromisoformat(package.created_at)
    except (TypeError, ValueError) as exc:
        raise ValueError("created_at must be an ISO-8601 timestamp") from exc
    for index, attachment in enumerate(package.attachments):
        if not attachment.name.strip() or not attachment.media_type.strip() or not attachment.content_ref.strip():
            raise ValueError(f"attachment {index} is missing required metadata")
        if not _SHA256.fullmatch(attachment.sha256):
            raise ValueError(f"attachment {index} has an invalid SHA-256 digest")
        if isinstance(attachment.size_bytes, bool) or attachment.size_bytes < 0:
            raise ValueError(f"attachment {index} has an invalid size")
    if require_hash and not _SHA256.fullmatch(package.content_hash):
        raise ValueError("content_hash must be a lowercase SHA-256 digest")

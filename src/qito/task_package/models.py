"""Transport-neutral, validated task-package contracts owned by QITO."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class TaskAttachment:
    """Reference to an attachment; bytes and credentials are never embedded."""

    name: str
    media_type: str
    content_ref: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TaskExecution:
    """Final route selected by QITO, never by the calling AI Agent."""

    transport: str
    provider: str
    model: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TaskPackage:
    schema_version: str
    request_id: str
    conversation_id: str
    instruction: str
    messages: tuple[Mapping[str, Any], ...]
    context: tuple[Mapping[str, Any], ...] = ()
    execution: TaskExecution = field(default_factory=lambda: TaskExecution("", "", None))
    attachments: tuple[TaskAttachment, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    content_hash: str = ""

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": self.schema_version,
            "request_id": self.request_id,
            "conversation_id": self.conversation_id,
            "task": {
                "instruction": self.instruction,
                "messages": [dict(item) for item in self.messages],
                "context": [dict(item) for item in self.context],
            },
            "execution": self.execution.to_dict(),
            "attachments": [item.to_dict() for item in self.attachments],
            "metadata": dict(self.metadata),
            "created_at": self.created_at,
        }
        if include_hash:
            result["content_hash"] = self.content_hash
        return result

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "TaskPackage":
        task = value.get("task")
        execution = value.get("execution")
        if not isinstance(task, Mapping) or not isinstance(execution, Mapping):
            raise ValueError("task and execution must be objects")
        attachments = tuple(TaskAttachment(**dict(item)) for item in value.get("attachments", ()))
        return cls(
            schema_version=str(value.get("schema_version", "")),
            request_id=str(value.get("request_id", "")),
            conversation_id=str(value.get("conversation_id", "")),
            instruction=str(task.get("instruction", "")),
            messages=tuple(dict(item) for item in task.get("messages", ())),
            context=tuple(dict(item) for item in task.get("context", ())),
            execution=TaskExecution(**dict(execution)),
            attachments=attachments,
            metadata=dict(value.get("metadata", {})),
            created_at=str(value.get("created_at", "")),
            content_hash=str(value.get("content_hash", "")),
        )

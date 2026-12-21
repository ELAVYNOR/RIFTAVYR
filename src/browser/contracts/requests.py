from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class BrowserMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1)


class BrowserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    request_id: str = Field(default_factory=lambda: str(uuid4()))
    correlation_id: str = Field(default_factory=lambda: str(uuid4()))
    provider: str = Field(min_length=1, max_length=100)
    model: str | None = None
    conversation_id: str | None = Field(default=None, min_length=1, max_length=200)
    account_id: str = Field(default="default", min_length=1, max_length=200)
    messages: tuple[BrowserMessage, ...] = Field(min_length=1)
    attachments: tuple[str, ...] = ()
    output_requirements: dict[str, Any] | None = None
    timeout_seconds: float = Field(default=120.0, gt=0)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("attachments")
    @classmethod
    def validate_attachments(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("Attachment paths must be non-empty strings")
            normalized.append(item.strip())
        return tuple(normalized)

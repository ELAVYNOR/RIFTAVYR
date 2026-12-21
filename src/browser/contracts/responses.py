from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from browser.contracts.states import ExecutionStatus


class BrowserResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    request_id: str
    correlation_id: str
    provider: str
    text: str
    status: ExecutionStatus
    finish_reason: str | None = None
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    cost_usd: float | None = Field(default=None, ge=0)
    started_at: datetime | None = None
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)

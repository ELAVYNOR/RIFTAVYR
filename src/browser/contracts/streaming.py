from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from browser.contracts.responses import BrowserResponse


class BrowserStreamEvent(BaseModel):
    """A provider-neutral event emitted while generating a response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: Literal["text.delta", "response.completed"]
    delta: str | None = None
    response: BrowserResponse | None = None

    @model_validator(mode="after")
    def validate_event(self) -> "BrowserStreamEvent":
        if self.type == "text.delta":
            if self.delta is None or not self.delta:
                raise ValueError("text.delta requires a non-empty delta")
            if self.response is not None:
                raise ValueError("text.delta cannot contain a response")
        elif self.response is None:
            raise ValueError("response.completed requires a complete response")
        elif self.delta is not None:
            raise ValueError("response.completed cannot contain a delta")
        return self

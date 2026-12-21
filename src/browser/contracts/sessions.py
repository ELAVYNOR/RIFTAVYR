from dataclasses import dataclass
from datetime import datetime

from browser.contracts.states import SessionStatus


@dataclass(frozen=True, slots=True)
class SessionDescriptor:
    session_id: str
    application_id: str
    profile_path: str
    status: SessionStatus
    created_at: datetime

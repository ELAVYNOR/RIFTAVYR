from security_analyzer.authentication import run_auth_session_lifecycle
from security_analyzer.tools.adapters.base import StageAdapter


class AuthSessionAdapter(StageAdapter):
    stage_id = "auth_session_lifecycle"
    count_keys = {"analysis/auth_sessions.json": "records"}

    def __init__(self):
        super().__init__(run_auth_session_lifecycle)

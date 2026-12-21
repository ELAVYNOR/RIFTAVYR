from security_analyzer.core.stages.credential_audit import run_credential_security_audit
from security_analyzer.tools.adapters.base import StageAdapter


class CredentialAuditAdapter(StageAdapter):
    stage_id = "credential_security_audit"

    def __init__(self):
        super().__init__(run_credential_security_audit)

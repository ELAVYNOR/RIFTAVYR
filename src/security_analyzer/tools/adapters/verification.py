from security_analyzer.tools.adapters.base import StageAdapter
from security_analyzer.verification import run_evidence_verification


class EvidenceVerificationAdapter(StageAdapter):
    stage_id = "evidence_verification"
    count_keys = {"verification/verified_findings.json": "findings"}

    def __init__(self):
        super().__init__(run_evidence_verification)

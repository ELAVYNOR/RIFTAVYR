from security_analyzer.scanners import run_nuclei_assessment
from security_analyzer.tools.adapters.base import StageAdapter


class NucleiAdapter(StageAdapter):
    stage_id = "nuclei_assessment"
    count_keys = {"analysis/nuclei_findings.json": "findings"}

    def __init__(self):
        super().__init__(run_nuclei_assessment)

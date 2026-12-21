from security_analyzer.core.stages.packet_analysis import run_network_packet_analysis
from security_analyzer.tools.adapters.base import StageAdapter


class PacketAnalysisAdapter(StageAdapter):
    stage_id = "network_packet_analysis"

    def __init__(self):
        super().__init__(run_network_packet_analysis)

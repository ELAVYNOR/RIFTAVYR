"""Adapters connecting RIFTAVYR tools to validated scanner outputs and pipeline execution."""

from security_analyzer.tools.adapters.api import ApiJsAdapter
from security_analyzer.tools.adapters.authentication import AuthSessionAdapter
from security_analyzer.tools.adapters.base import AdapterSummary, StageAdapter
from security_analyzer.tools.adapters.browser import BrowserCaptureAdapter
from security_analyzer.tools.adapters.credential_audit import CredentialAuditAdapter
from security_analyzer.tools.adapters.discovery import DirectoryDiscoveryAdapter, DomainEnumerationAdapter
from security_analyzer.tools.adapters.inventory import build_inventory_tool
from security_analyzer.tools.adapters.metasploit import MetasploitAdapter
from security_analyzer.tools.adapters.nuclei import NucleiAdapter
from security_analyzer.tools.adapters.packet_analysis import PacketAnalysisAdapter
from security_analyzer.tools.adapters.pipeline_stage import build_pipeline_stage_tools
from security_analyzer.tools.adapters.sqlmap import SqlmapAdapter
from security_analyzer.tools.adapters.stage_artifacts import build_stage_artifact_tools
from security_analyzer.tools.adapters.verification import EvidenceVerificationAdapter
from security_analyzer.tools.adapters.zap import ZapAssessmentAdapter

__all__ = [
    "build_inventory_tool",
    "build_pipeline_stage_tools",
    "build_stage_artifact_tools",
    "AdapterSummary", "StageAdapter", "ApiJsAdapter", "AuthSessionAdapter",
    "BrowserCaptureAdapter", "DirectoryDiscoveryAdapter", "DomainEnumerationAdapter",
    "NucleiAdapter", "SqlmapAdapter", "ZapAssessmentAdapter", "MetasploitAdapter", "EvidenceVerificationAdapter",
    "PacketAnalysisAdapter", "CredentialAuditAdapter",
]

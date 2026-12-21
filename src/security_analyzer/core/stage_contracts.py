"""Shared contracts for logical pipeline stages.

Keep cross-cutting execution policy keyed to stable registered stage IDs rather
than duplicating partial stage lists in individual governors and adapters.
"""
from __future__ import annotations

# Stages 01–21 use completion-driven inventory accounting. These stages must
# not be stopped by cumulative request/tool-call/output-record quotas. Resource
# admission (concurrency, per-operation timeout, cancellation, backpressure),
# scope, authorization, and egress checks remain independently enforced.
COMPLETION_DRIVEN_STAGE_IDS = frozenset({
    "assessment_preflight",
    "domain_enumeration",
    "dns_intelligence_validation",
    "network_service_mapping",
    "http_probing",
    "source_intake_analysis",
    "auth_session_lifecycle",
    "browser_capture",
    "directory_discovery",
    "network_packet_analysis",
    "redirect_analysis",
    "api_js_intelligence",
    "security_review",
    "online_security_checks",
    "threat_model_planning",
    "sqlmap_assessment",
    "zap_assessment",
    "nuclei_assessment",
    "metasploit_validation",
    "authorization_idor",
    "business_logic_checks",
})

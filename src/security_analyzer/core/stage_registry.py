from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from security_analyzer.core.exceptions import ArtifactValidationError
from security_analyzer.core.workspace import WorkspaceManager


class StageStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


STAGE_STATUS_RULES: dict[str, str] = {
    StageStatus.SUCCESS.value: "Required checks completed and declared artifacts passed schema validation.",
    StageStatus.PARTIAL.value: "Valid artifacts were produced, but coverage or optional capabilities were incomplete.",
    StageStatus.FAILED.value: "Required execution failed, crashed, or produced missing/invalid required artifacts.",
    StageStatus.SKIPPED.value: "The stage was deliberately bypassed because a prerequisite or optional capability was unavailable.",
}


def compute_overall_status(statuses) -> StageStatus:
    """Compute the single authoritative overall status used by scans and reports."""
    values = {
        status.value if isinstance(status, StageStatus) else str(status)
        for status in statuses
    }
    if StageStatus.FAILED.value in values:
        return StageStatus.FAILED
    if values & {
        StageStatus.PARTIAL.value,
        StageStatus.SKIPPED.value,
        StageStatus.PENDING.value,
        StageStatus.RUNNING.value,
    }:
        return StageStatus.PARTIAL
    return StageStatus.SUCCESS


@dataclass(frozen=True)
class ScanProfile:
    name: str
    skill: str
    requires_baseline: bool = False


SCAN_PROFILES: dict[str, ScanProfile] = {
    name: ScanProfile(name, f"scan_modes/{name}", requires_baseline=name == "diff")
    for name in ("quick", "standard", "deep", "diff")
}


def get_scan_profile(name: str) -> ScanProfile:
    try:
        return SCAN_PROFILES[name]
    except KeyError:
        raise ValueError(f"scan_mode must be one of: {', '.join(SCAN_PROFILES)}") from None


@dataclass(frozen=True)
class ArtifactSpec:
    relative_path: str
    required_keys: tuple[str, ...] = ("schema_version", "scan_id", "stage_id")
    # Used only for shared artifacts whose latest writer may be another declared stage.
    allowed_stage_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class StageDefinition:
    stage_id: str
    title: str
    phase: str
    dependencies: tuple[str, ...] = ()
    optional_dependencies: tuple[str, ...] = ()
    artifacts: tuple[ArtifactSpec, ...] = ()
    allow_partial_dependencies: bool = True
    logical_order: int = 0
    final_output_dir: str = ""


@dataclass
class StageResult:
    stage_id: str
    status: StageStatus
    summary: str = ""
    artifacts: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    reusable_partial: bool = False


STAGE_DEFINITIONS: tuple[StageDefinition, ...] = (
    StageDefinition(
        "assessment_preflight", "Assessment Preflight", "discovery",
        artifacts=(ArtifactSpec(
            "analysis/preflight.json",
            ("schema_version", "scan_id", "stage_id", "target_fingerprint",
             "enabled_stages", "config_hashes", "health"),
        ),),
    ),
    StageDefinition(
        "domain_enumeration", "Domain & Subdomain Enumeration", "discovery",
        dependencies=("assessment_preflight",),
        artifacts=(
            ArtifactSpec("discovery/subdomains.json", ("schema_version", "scan_id", "stage_id", "hosts")),
            ArtifactSpec("inventory/contributions/domain_enumeration.json", ("schema_version", "scan_id", "stage_id", "endpoints")),
        ),
    ),
    StageDefinition(
        "auth_session_lifecycle", "Authentication & Isolated Session Lifecycle", "discovery",
        dependencies=("domain_enumeration",),
        artifacts=(ArtifactSpec("analysis/auth_sessions.json", ("schema_version", "scan_id", "stage_id", "records")),),
    ),
    StageDefinition(
        "source_intake_analysis", "Source Intake & Static Analysis", "analysis",
        dependencies=("assessment_preflight",),
        artifacts=(ArtifactSpec(
            "analysis/source_intake.json",
            ("schema_version", "scan_id", "stage_id", "scanners", "findings", "routes", "sink_map"),
        ),),
    ),
    StageDefinition(
        "browser_capture", "Playwright Application & SPA Capture", "discovery",
        dependencies=("domain_enumeration",),
        artifacts=(
            ArtifactSpec("browser/input_manifest.json", ("schema_version", "scan_id", "stage_id", "source_stage", "eligible_urls", "excluded_origins")),
            ArtifactSpec("browser/crawl_routes.json", ("schema_version", "scan_id", "stage_id", "endpoints")),
            ArtifactSpec("browser/out_of_scope_observed.json", ("schema_version", "scan_id", "stage_id", "count", "hosts", "items")),
            ArtifactSpec("inventory/contributions/browser_capture.json", ("schema_version", "scan_id", "stage_id", "endpoints")),
            ArtifactSpec("browser/proxy_history_summary.json", ("schema_version", "scan_id", "stage_id", "proxy_enabled", "requests_seen")),
        ),
    ),
    StageDefinition(
        "directory_discovery", "Directory & Content Discovery", "discovery",
        dependencies=("domain_enumeration",),
        artifacts=(
            ArtifactSpec("discovery/directories.json", ("schema_version", "scan_id", "stage_id", "paths")),
            ArtifactSpec("inventory/contributions/directory_discovery.json", ("schema_version", "scan_id", "stage_id", "endpoints")),
        ),
    ),
    StageDefinition(
        "http_probing", "HTTP Service Probing", "discovery",
        dependencies=("domain_enumeration", "directory_discovery", "browser_capture"),
        optional_dependencies=("browser_capture",),
        artifacts=(
            ArtifactSpec("discovery/http_probes.json", ("schema_version", "scan_id", "stage_id", "probes")),
            ArtifactSpec("inventory/contributions/http_probing.json", ("schema_version", "scan_id", "stage_id", "endpoints")),
        ),
    ),
    StageDefinition(
        "redirect_analysis", "Redirect Chain & Boundary Analysis", "discovery",
        dependencies=("http_probing",),
        artifacts=(
            ArtifactSpec("discovery/redirects.json", ("schema_version", "scan_id", "stage_id", "chains")),
            ArtifactSpec(
                "inventory/contributions/redirect_analysis.json",
                ("schema_version", "scan_id", "stage_id", "endpoints"),
            ),
        ),
    ),
    StageDefinition(
        "security_review", "Configuration & Exposure Review", "analysis",
        dependencies=("redirect_analysis",),
        artifacts=(ArtifactSpec("analysis/security_headers.json", ("schema_version", "scan_id", "stage_id", "findings")),),
    ),
    StageDefinition(
        "online_security_checks", "TLS & Transport Security Posture", "analysis",
        dependencies=("redirect_analysis",),
        artifacts=(ArtifactSpec("analysis/tls_posture.json", ("schema_version", "scan_id", "stage_id", "results")),),
    ),
    StageDefinition(
        "server_dns_checks", "DNS & Infrastructure Posture Checks", "analysis",
        dependencies=("domain_enumeration",),
        artifacts=(
            ArtifactSpec("analysis/dns_infrastructure.json", ("schema_version", "scan_id", "stage_id", "records")),
            ArtifactSpec("analysis/cloud_assessment.json", ("schema_version", "scan_id", "stage_id", "assessment_status", "providers", "assets", "findings")),
        ),
    ),
    StageDefinition(
        "api_js_intelligence", "API Schema & JavaScript Intelligence", "analysis",
        dependencies=("redirect_analysis", "browser_capture"),
        optional_dependencies=("browser_capture",),
        artifacts=(
            ArtifactSpec("analysis/api_catalog.json", ("schema_version", "scan_id", "stage_id", "operations")),
            ArtifactSpec("analysis/javascript_intel.json", ("schema_version", "scan_id", "stage_id", "bundles")),
            ArtifactSpec(
                "inventory/contributions/api_js_intelligence.json",
                ("schema_version", "scan_id", "stage_id", "endpoints"),
            ),
        ),
    ),
    StageDefinition(
        "threat_model_planning", "Threat Model & Test Planning", "analysis",
        dependencies=("api_js_intelligence", "security_review", "server_dns_checks"),
        optional_dependencies=("server_dns_checks",),
        artifacts=(
            ArtifactSpec("analysis/threat_model.json",
                         ("schema_version", "scan_id", "stage_id", "status", "hypotheses")),
            ArtifactSpec("analysis/agent_plan.json",
                         ("schema_version", "scan_id", "stage_id", "tasks")),
            ArtifactSpec("analysis/threat_model_coverage.json",
                         ("schema_version", "scan_id", "stage_id", "status",
                          "endpoints_seen", "endpoints_eligible", "hypotheses_generated",
                          "planned_agent_tasks", "task_ledger")),
        ),
    ),
    StageDefinition(
        "zap_assessment", "OWASP ZAP Independent Security Assessment", "analysis",
        dependencies=("browser_capture", "api_js_intelligence", "sqlmap_assessment"),
        optional_dependencies=("browser_capture", "api_js_intelligence", "sqlmap_assessment"),
        artifacts=(
            ArtifactSpec("analysis/zap_assessment.json",
                         ("schema_version", "scan_id", "stage_id", "status", "candidates",
                          "executions", "raw_alerts", "findings", "correlations", "summary")),
            ArtifactSpec("analysis/zap_findings.json",
                         ("schema_version", "scan_id", "stage_id", "findings")),
        ),
    ),
    StageDefinition(
        "nuclei_assessment", "Nuclei Template Vulnerability Scan", "analysis",
        dependencies=("redirect_analysis", "auth_session_lifecycle", "api_js_intelligence", "threat_model_planning"),
        optional_dependencies=("api_js_intelligence", "threat_model_planning"),
        artifacts=(ArtifactSpec("analysis/nuclei_findings.json", ("schema_version", "scan_id", "stage_id", "findings")),),
    ),
    StageDefinition(
        "authorization_idor", "Multi-Identity Authorization & IDOR Analysis", "deep_checks",
        dependencies=("auth_session_lifecycle", "api_js_intelligence", "threat_model_planning"),
        optional_dependencies=("threat_model_planning",),
        artifacts=(ArtifactSpec("analysis/authorization_matrix.json", ("schema_version", "scan_id", "stage_id", "tests")),),
    ),
    StageDefinition(
        "business_logic_checks", "Stateful Workflow & Business Logic Analysis", "deep_checks",
        dependencies=("auth_session_lifecycle", "api_js_intelligence", "threat_model_planning"),
        optional_dependencies=("threat_model_planning",),
        artifacts=(ArtifactSpec("analysis/business_logic.json", ("schema_version", "scan_id", "stage_id", "workflows")),),
    ),
    StageDefinition(
        "source_runtime_correlation", "Source-to-Runtime Correlation", "analysis",
        dependencies=("source_intake_analysis", "api_js_intelligence"),
        optional_dependencies=("api_js_intelligence",),
        artifacts=(ArtifactSpec(
            "analysis/source_runtime_correlation.json",
            ("schema_version", "scan_id", "stage_id", "correlations"),
        ),),
    ),
    StageDefinition(
        "evidence_verification", "Deterministic Replay & Evidence Verification", "verification",
        dependencies=(
            "security_review", "online_security_checks", "server_dns_checks",
            "api_js_intelligence", "sqlmap_assessment", "nuclei_assessment", "authorization_idor", "business_logic_checks",
        ),
        optional_dependencies=(
            "online_security_checks", "sqlmap_assessment", "nuclei_assessment", "server_dns_checks",
            "authorization_idor",
        ),
        artifacts=(ArtifactSpec("verification/verified_findings.json", ("schema_version", "scan_id", "stage_id", "findings")),),
    ),
    StageDefinition(
        "ai_agent_investigation", "AI Agent Investigation", "verification",
        dependencies=(
            "evidence_verification",
            "threat_model_planning",
            "nuclei_assessment",
            "authorization_idor",
            "business_logic_checks",
        ),
        optional_dependencies=(
            "threat_model_planning",
            "nuclei_assessment",
            "authorization_idor",
            "business_logic_checks",
        ),
        artifacts=(
            ArtifactSpec(
                "analysis/agent_investigation.json",
                ("schema_version", "scan_id", "stage_id", "candidates", "tasks"),
            ),
            ArtifactSpec(
                "analysis/agent_engine_findings.json",
                ("schema_version", "scan_id", "stage_id", "findings"),
            ),
            ArtifactSpec(
                "analysis/adaptive_investigation.json",
                ("schema_version", "scan_id", "stage_id", "tasks", "summary"),
            ),
            ArtifactSpec(
                "analysis/agent_memory_summary.json",
                (
                    "schema_version", "scan_id", "stage_id", "record_count", "by_kind",
                    "by_visibility", "unverified_memory_records",
                ),
            ),
            ArtifactSpec(
                "inventory/unified_endpoints.json",
                ("schema_version", "scan_id", "stage_id", "endpoints"),
            ),
            ArtifactSpec(
                "inventory/contributions/ai_agent_investigation.json",
                ("schema_version", "scan_id", "stage_id", "endpoints"),
            ),
        ),
    ),
    StageDefinition(
        "ai_triage", "AI-Triage", "verification",
        dependencies=("evidence_verification",),
        artifacts=(ArtifactSpec(
            "analysis/ai_triage_decision.json",
            ("schema_version", "scan_id", "stage_id", "status", "findings_reviewed",
             "verdicts", "rerun_requests"),
        ),),
    ),
    StageDefinition(
        "remediation", "Safe Patch Staging & Fix Verification", "remediation",
        dependencies=("evidence_verification",),
        artifacts=(ArtifactSpec(
            "remediation/remediation.json",
            ("schema_version", "scan_id", "stage_id", "status", "findings", "summary"),
        ),),
    ),
    StageDefinition(
        "ai_final_review", "Final AI Evidence Review", "verification",
        dependencies=("ai_triage",),
        artifacts=(ArtifactSpec(
            "analysis/ai_final_review.json",
            ("schema_version", "scan_id", "stage_id", "status",
             "digest_path", "final_digest_sha256", "findings",
             "root_cause_groups", "rerun_requests", "rejected_requests",
             "summary"),
        ),),
    ),
    StageDefinition(
        "consolidated_reporting", "Consolidated Assessment Reporting", "reporting",
        dependencies=("evidence_verification",),
        artifacts=(ArtifactSpec("reports/security_report.json", ("schema_version", "scan_id", "stage_id", "summary")),),
    ),
    StageDefinition(
        "report_export_history", "Report Export & Run History", "reporting",
        dependencies=("consolidated_reporting",),
        artifacts=(ArtifactSpec("reports/export_manifest.json",
                                ("schema_version", "scan_id", "stage_id", "exports")),),
    ),
)


# Step 3 logical ordering. Keep stable stage IDs where their responsibilities
# remain intact; the former combined DNS/network stage is split explicitly.
_LOGICAL_STAGE_LAYOUT: dict[str, tuple[int, str, tuple[str, ...], tuple[str, ...]]] = {
    "assessment_preflight": (1, "stages/01_assessment_preflight", (), ()),
    "domain_enumeration": (2, "stages/02_domain_osint", ("assessment_preflight",), ()),
    "dns_intelligence_validation": (3, "stages/03_dns_intelligence_validation", ("domain_enumeration",), ()),
    "network_service_mapping": (4, "stages/04_network_service_mapping", ("domain_enumeration", "dns_intelligence_validation"), ()),
    "http_probing": (5, "stages/05_http_service_discovery", ("domain_enumeration", "network_service_mapping"), ()),
    "source_intake_analysis": (6, "stages/06_source_mobile_analysis", ("assessment_preflight",), ()),
    "auth_session_lifecycle": (7, "stages/07_authentication_security", ("assessment_preflight", "http_probing"), ()),
    "browser_capture": (8, "stages/08_browser_spa_capture", ("domain_enumeration", "http_probing"), ()),
    "directory_discovery": (9, "stages/09_directory_content_discovery", ("domain_enumeration", "http_probing", "browser_capture"), ("browser_capture",)),
    "network_packet_analysis": (10, "stages/10_network_packet_analysis", ("network_service_mapping", "browser_capture"), ("network_service_mapping", "browser_capture")),
    "redirect_analysis": (11, "stages/11_redirect_boundary_analysis", ("http_probing", "browser_capture", "directory_discovery"), ("browser_capture",)),
    "api_js_intelligence": (12, "stages/12_api_javascript_intelligence", ("browser_capture", "directory_discovery", "redirect_analysis"), ("browser_capture",)),
    "security_review": (13, "stages/13_server_cms_security", ("http_probing", "directory_discovery", "redirect_analysis"), ()),
    "online_security_checks": (14, "stages/14_tls_transport_security", ("http_probing", "redirect_analysis"), ()),
    "threat_model_planning": (15, "stages/15_threat_model_planning", ("dns_intelligence_validation", "network_service_mapping", "http_probing", "auth_session_lifecycle", "browser_capture", "directory_discovery", "redirect_analysis", "api_js_intelligence", "security_review", "online_security_checks", "source_intake_analysis"), ("browser_capture", "online_security_checks", "source_intake_analysis")),
    "sqlmap_assessment": (16, "stages/16_sqlmap_assessment", ("browser_capture", "api_js_intelligence", "threat_model_planning"), ()),
    "zap_assessment": (17, "stages/17_zap_assessment", ("browser_capture", "api_js_intelligence", "sqlmap_assessment"), ("browser_capture", "api_js_intelligence", "sqlmap_assessment")),
    "nuclei_assessment": (18, "stages/18_nuclei_assessment", ("http_probing", "auth_session_lifecycle", "api_js_intelligence", "threat_model_planning"), ()),
    "metasploit_validation": (19, "stages/19_metasploit_validation", ("sqlmap_assessment", "zap_assessment", "nuclei_assessment", "network_service_mapping", "http_probing", "auth_session_lifecycle", "browser_capture"), ("sqlmap_assessment", "zap_assessment", "nuclei_assessment", "network_service_mapping", "http_probing", "auth_session_lifecycle", "browser_capture")),
    "authorization_idor": (20, "stages/19_authorization_idor", ("auth_session_lifecycle", "api_js_intelligence", "threat_model_planning"), ()),
    "business_logic_checks": (21, "stages/20_business_logic", ("auth_session_lifecycle", "api_js_intelligence", "threat_model_planning"), ()),
    "source_runtime_correlation": (22, "stages/21_source_runtime_correlation", ("source_intake_analysis", "api_js_intelligence"), ()),
    "credential_security_audit": (23, "stages/22_credential_security_audit", ("assessment_preflight", "source_intake_analysis"), ("source_intake_analysis",)),
    "evidence_verification": (24, "stages/23_evidence_verification", ("network_packet_analysis", "security_review", "online_security_checks", "sqlmap_assessment", "zap_assessment", "nuclei_assessment", "metasploit_validation", "authorization_idor", "business_logic_checks", "source_runtime_correlation", "credential_security_audit"), ("network_packet_analysis", "online_security_checks", "sqlmap_assessment", "zap_assessment", "nuclei_assessment", "metasploit_validation", "authorization_idor", "source_runtime_correlation", "credential_security_audit")),
    "ai_agent_investigation": (25, "stages/24_ai_agent_investigation", ("threat_model_planning", "evidence_verification"), ()),
    "ai_triage": (26, "stages/25_ai_triage", ("evidence_verification", "ai_agent_investigation"), ("ai_agent_investigation",)),
    "remediation": (27, "stages/26_remediation", ("evidence_verification", "ai_triage"), ()),
    "ai_final_review": (28, "stages/27_final_review_reporting_export", ("ai_triage", "remediation"), ("remediation",)),
    "consolidated_reporting": (29, "stages/27_final_review_reporting_export", ("evidence_verification", "ai_final_review"), ("ai_final_review",)),
    "report_export_history": (30, "stages/27_final_review_reporting_export", ("consolidated_reporting",), ()),
}

_existing_definitions = {item.stage_id: item for item in STAGE_DEFINITIONS}
_existing_definitions.pop("server_dns_checks", None)
_existing_definitions["dns_intelligence_validation"] = StageDefinition(
    "dns_intelligence_validation", "DNS Intelligence & Validation", "dns",
    artifacts=(ArtifactSpec("analysis/dns_infrastructure.json",
                            ("schema_version", "scan_id", "stage_id", "records")),),
)
_existing_definitions["network_service_mapping"] = StageDefinition(
    "network_service_mapping", "Network Service Mapping", "network",
    artifacts=(
        ArtifactSpec("analysis/network_service_map.json", ("schema_version", "scan_id", "stage_id", "services")),
        ArtifactSpec("analysis/cloud_assessment.json", ("schema_version", "scan_id", "stage_id", "assessment_status", "providers", "assets", "findings")),
    ),
)
_existing_definitions["network_packet_analysis"] = StageDefinition(
    "network_packet_analysis", "Network Packet Analysis", "network",
    artifacts=(ArtifactSpec("analysis/network_packet_analysis.json",
                            ("schema_version", "scan_id", "stage_id", "status", "tools")),),
)
_existing_definitions["sqlmap_assessment"] = StageDefinition(
    "sqlmap_assessment", "SQL Injection Assessment (SQLMap)", "assessment",
    dependencies=("browser_capture", "api_js_intelligence", "threat_model_planning"),
    artifacts=(
        ArtifactSpec("analysis/sqlmap_assessment.json",
                     ("schema_version", "scan_id", "stage_id", "status", "candidates",
                      "unsupported_candidates", "executions", "findings", "duplicates", "correlations", "summary")),
        ArtifactSpec("analysis/sqlmap_findings.json",
                     ("schema_version", "scan_id", "stage_id", "findings")),
    ),
)
_existing_definitions["metasploit_validation"] = StageDefinition(
    "metasploit_validation", "Metasploit Exploitation Validation", "assessment",
    dependencies=(
        "sqlmap_assessment", "zap_assessment", "nuclei_assessment",
        "network_service_mapping", "http_probing", "auth_session_lifecycle", "browser_capture",
    ),
    optional_dependencies=(
        "sqlmap_assessment", "zap_assessment", "nuclei_assessment",
        "network_service_mapping", "http_probing", "auth_session_lifecycle", "browser_capture",
    ),
    artifacts=(
        ArtifactSpec(
            "analysis/metasploit_validation.json",
            ("schema_version", "scan_id", "stage_id", "status", "candidate_inventory",
             "module_candidates", "executions", "validations", "correlations", "summary"),
        ),
    ),
)
_existing_definitions["credential_security_audit"] = StageDefinition(
    "credential_security_audit", "Credential Security Audit", "assessment",
    dependencies=("assessment_preflight",),
    artifacts=(ArtifactSpec("analysis/credential_security_audit.json",
                            ("schema_version", "scan_id", "stage_id", "status", "tools")),),
)
_security_review_definition = _existing_definitions["security_review"]
_existing_definitions["security_review"] = replace(
    _security_review_definition,
    artifacts=(*_security_review_definition.artifacts, ArtifactSpec(
        "analysis/cms_server_scan.json", ("schema_version", "scan_id", "stage_id", "status", "tools")
    )),
)
_auth_session_definition = _existing_definitions["auth_session_lifecycle"]
_existing_definitions["auth_session_lifecycle"] = replace(
    _auth_session_definition,
    artifacts=(*_auth_session_definition.artifacts, ArtifactSpec(
        "analysis/auth_brute_force_audit.json", ("schema_version", "scan_id", "stage_id", "status")
    )),
)

_stage_order = {"ai_final_review": 0, "consolidated_reporting": 1, "report_export_history": 2}
STAGE_DEFINITIONS = tuple(
    replace(
        definition,
        dependencies=_LOGICAL_STAGE_LAYOUT[definition.stage_id][2],
        optional_dependencies=_LOGICAL_STAGE_LAYOUT[definition.stage_id][3],
        logical_order=_LOGICAL_STAGE_LAYOUT[definition.stage_id][0],
        final_output_dir=_LOGICAL_STAGE_LAYOUT[definition.stage_id][1],
    )
    for definition in sorted(
        _existing_definitions.values(),
        key=lambda item: (_LOGICAL_STAGE_LAYOUT[item.stage_id][0], _stage_order.get(item.stage_id, 0)),
    )
)


SOURCE_STAGE_IDS: frozenset[str] = frozenset(
    {"source_intake_analysis", "source_runtime_correlation"}
)
AGENT_STAGE_IDS: frozenset[str] = frozenset({"ai_agent_investigation"})


def source_enabled(config: dict[str, Any] | None) -> bool:
    if not isinstance(config, dict):
        return False
    source = config.get("source")
    return (isinstance(source, dict) and bool(source.get("path"))) or bool(config.get("apk_path"))


def agents_enabled(config: dict[str, Any] | None) -> bool:
    if not isinstance(config, dict):
        return False
    agents = config.get("agents")
    return isinstance(agents, dict) and bool(agents.get("enabled"))


def ai_triage_stage_enabled(config: dict[str, Any] | None) -> bool:
    ai = config.get("ai_triage") if isinstance(config, dict) else None
    return (isinstance(ai, dict) and ai.get("enabled") is True
            and ai.get("decision_stage", True) is True)


def definitions_for_config(config: dict[str, Any] | None) -> tuple[StageDefinition, ...]:
    """Return enabled definitions with optional AI/remediation dependencies wired."""
    drop: set[str] = set()
    if not source_enabled(config):
        drop.update(SOURCE_STAGE_IDS)
    # Keep optional-input stages registered: their runners emit a SKIPPED
    # result and the orchestrator still publishes the required final contract.
    if not agents_enabled(config):
        drop.update(AGENT_STAGE_IDS)
    if not ai_triage_stage_enabled(config):
        drop.update({"ai_triage", "ai_final_review"})
    remediation = config.get("remediation") if isinstance(config, dict) else None
    # main.py's settings builder enables remediation by default; bare configs stay minimal.
    if not isinstance(remediation, dict) or remediation.get("enabled") is not True:
        drop.add("remediation")
    selected = [
        definition
        for definition in STAGE_DEFINITIONS
        if definition.stage_id not in drop
    ]
    selected_ids = {definition.stage_id for definition in selected}
    rewritten: list[StageDefinition] = []

    for definition in selected:
        optional_dependencies = [dep for dep in definition.optional_dependencies if dep in selected_ids]
        dependencies = [dep for dep in definition.dependencies if dep in selected_ids]

        if (
            definition.stage_id == "ai_triage"
            and "ai_agent_investigation" in selected_ids
        ):
            dependencies.append("ai_agent_investigation")
            optional_dependencies.append("ai_agent_investigation")

        if (
            definition.stage_id == "ai_final_review"
        ):
            optional_dependencies.append("ai_triage")
            if "remediation" in selected_ids:
                dependencies.append("remediation")
                optional_dependencies.append("remediation")

        if (
            definition.stage_id == "consolidated_reporting"
            and "ai_final_review" in selected_ids
        ):
            dependencies.append("ai_final_review")
            optional_dependencies.append("ai_final_review")

        rewritten.append(
            replace(
                definition,
                dependencies=tuple(dict.fromkeys(dependencies)),
                optional_dependencies=tuple(dict.fromkeys(optional_dependencies)),
            )
        )

    return tuple(rewritten)


_STAGE_BY_ID = {definition.stage_id: definition for definition in STAGE_DEFINITIONS}


def definition_by_id(stage_id: str) -> StageDefinition:
    """Return a canonical stage definition by ID."""
    try:
        return _STAGE_BY_ID[stage_id]
    except KeyError:
        raise KeyError(f"Unknown stage_id: {stage_id!r}") from None


def cross_stage_deps(stage_def: StageDefinition, *, optional: bool = False) -> tuple[str, ...]:
    """Return dependencies whose final-output contract lives in another directory."""
    dependencies = stage_def.optional_dependencies if optional else stage_def.dependencies
    return tuple(
        dependency for dependency in dependencies
        if dependency in _STAGE_BY_ID
        and _STAGE_BY_ID[dependency].final_output_dir != stage_def.final_output_dir
    )


DEFAULT_STAGE_DEFINITIONS: tuple[StageDefinition, ...] = definitions_for_config({})


def active_stage_ids(config: dict[str, Any] | None) -> list[str]:
    return [d.stage_id for d in definitions_for_config(config)]


def validate_stage_artifacts(
    workspace: WorkspaceManager,
    stage_def: StageDefinition,
    *,
    require_producer_state: bool = False,
) -> dict[str, dict[str, Any]]:
    """Validate declared JSON artifact envelopes, scan identity and permitted writer."""
    loaded: dict[str, dict[str, Any]] = {}
    for spec in stage_def.artifacts:
        envelope = {"schema_version", "scan_id", "stage_id"}
        if not envelope.issubset(spec.required_keys):
            raise ArtifactValidationError(
                f"Artifact schema for {spec.relative_path!r} must require {sorted(envelope)}"
            )
        path = workspace.resolve_path(spec.relative_path)
        if not path.is_file() or path.stat().st_size == 0:
            raise ArtifactValidationError(
                f"Stage {stage_def.stage_id!r} missing or empty required artifact: {spec.relative_path}"
            )
        try:
            payload = workspace.read_json(spec.relative_path)
        except Exception as exc:
            raise ArtifactValidationError(
                f"Stage {stage_def.stage_id!r} produced invalid JSON in {spec.relative_path}: {exc}"
            ) from exc
        missing = [key for key in spec.required_keys if key not in payload]
        if missing:
            raise ArtifactValidationError(
                f"Artifact {spec.relative_path} missing required keys: {missing}"
            )
        if payload.get("scan_id") != workspace.scan_id:
            raise ArtifactValidationError(
                f"Artifact {spec.relative_path} scan_id mismatch: expected {workspace.scan_id!r}, got {payload.get('scan_id')!r}"
            )
        allowed = set(spec.allowed_stage_ids) if spec.allowed_stage_ids else {stage_def.stage_id}
        actual_writer = str(payload.get("stage_id", ""))
        if actual_writer not in allowed:
            raise ArtifactValidationError(
                f"Artifact {spec.relative_path} stage_id mismatch: expected one of {sorted(allowed)}, got {actual_writer!r}"
            )
        if require_producer_state:
            state_file = getattr(workspace, "state_file", None) or workspace.resolve_path("scan_state.json")
            if not Path(state_file).is_file():
                raise ArtifactValidationError("scan_state.json is required for provenance validation")
            try:
                state = workspace.read_json("scan_state.json")
                if state.get("scan_id") != workspace.scan_id:
                    raise ArtifactValidationError("scan_state.json belongs to a different scan")
                writer_state = (state.get("stages") or {}).get(actual_writer, {})
            except Exception as exc:
                raise ArtifactValidationError(f"Cannot validate artifact producer state: {exc}") from exc
            if writer_state.get("status") not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}:
                raise ArtifactValidationError(
                    f"Artifact {spec.relative_path} writer {actual_writer!r} is not complete"
                )
            recorded = writer_state.get("artifacts")
            if not isinstance(recorded, list) or spec.relative_path not in recorded:
                raise ArtifactValidationError(
                    f"Artifact {spec.relative_path} is not recorded by writer {actual_writer!r}"
                )
            if "provenance" in payload:
                provenance = payload.get("provenance")
                if not isinstance(provenance, dict):
                    raise ArtifactValidationError(
                        f"Artifact {spec.relative_path} has invalid provenance"
                    )
                if (
                    provenance.get("scan_id") != workspace.scan_id
                    or provenance.get("stage_id") != actual_writer
                    or provenance.get("input_fingerprint") != writer_state.get("fingerprint")
                ):
                    raise ArtifactValidationError(
                        f"Artifact {spec.relative_path} is stale: producer provenance does not match"
                    )
                if (
                    provenance.get("producer_status")
                    not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}
                    or provenance.get("producer_status") != writer_state.get("status")
                ):
                    raise ArtifactValidationError(
                        f"Artifact {spec.relative_path} has an incomplete producer"
                    )
        loaded[spec.relative_path] = payload
    return loaded


def load_validated_stage_artifact(
    workspace: WorkspaceManager,
    producer_stage_id: str,
    relative_path: str,
    *,
    required_keys: tuple[str, ...] = ("schema_version", "scan_id", "stage_id"),
    allowed_stage_ids: tuple[str, ...] = (),
) -> dict[str, Any] | None:
    """Load an artifact only when its actual writer completed successfully in this scan."""
    state_file = getattr(workspace, "state_file", None) or workspace.resolve_path("scan_state.json")
    if not Path(state_file).is_file():
        return None
    try:
        state = workspace.read_json("scan_state.json")
        if state.get("scan_id") != workspace.scan_id:
            return None
        stages = state.get("stages")
        if not isinstance(stages, dict):
            return None
        path = workspace.resolve_path(relative_path)
        if not path.is_file() or path.stat().st_size == 0:
            return None
        payload = workspace.read_json(relative_path)
        if any(key not in payload for key in required_keys):
            return None
        if payload.get("scan_id") != workspace.scan_id:
            return None
        allowed = set(allowed_stage_ids) if allowed_stage_ids else {producer_stage_id}
        actual_writer = str(payload.get("stage_id", ""))
        if actual_writer not in allowed:
            return None
        writer_state = stages.get(actual_writer)
        if not isinstance(writer_state, dict):
            return None
        if writer_state.get("status") not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}:
            return None
        recorded = writer_state.get("artifacts")
        if not isinstance(recorded, list) or relative_path not in recorded:
            return None
        if "provenance" in payload:
            provenance = payload.get("provenance")
            if not isinstance(provenance, dict):
                return None
            if (
                provenance.get("scan_id") != workspace.scan_id
                or provenance.get("stage_id") != actual_writer
                or provenance.get("input_fingerprint") != writer_state.get("fingerprint")
                or provenance.get("producer_status") != writer_state.get("status")
                or provenance.get("producer_status") not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}
            ):
                return None
        # The requested producer must also be a completed stage, except when it is
        # the same stage as the actual writer (shared artifacts are checked above).
        requested_state = stages.get(producer_stage_id)
        if not isinstance(requested_state, dict):
            return None
        if requested_state.get("status") not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}:
            return None
        requested_recorded = requested_state.get("artifacts")
        if not isinstance(requested_recorded, list) or relative_path not in requested_recorded:
            return None
        return payload
    except Exception:  # noqa: BLE001
        return None

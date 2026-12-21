from __future__ import annotations

SCHEMA_VERSION = "1.0"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {s: 5 - i for i, s in enumerate(SEVERITIES)}
SEVERITY_ALIASES = {
    "critical": "CRITICAL", "crit": "CRITICAL", "severe": "CRITICAL", "p0": "CRITICAL",
    "high": "HIGH", "important": "HIGH", "error": "HIGH", "p1": "HIGH",
    "medium": "MEDIUM", "moderate": "MEDIUM", "warning": "MEDIUM", "warn": "MEDIUM", "p2": "MEDIUM",
    "low": "LOW", "minor": "LOW", "note": "LOW", "p3": "LOW",
    "info": "INFO", "informational": "INFO", "information": "INFO", "none": "INFO", "unknown": "INFO",
}
CATEGORY_ALIASES = {
    "sqli": "sql_injection", "sql_injection": "sql_injection", "sqlinjection": "sql_injection",
    "xss": "cross_site_scripting", "cross_site_scripting": "cross_site_scripting",
    "reflected_xss": "cross_site_scripting", "stored_xss": "cross_site_scripting", "dom_xss": "cross_site_scripting",
    "ssrf": "server_side_request_forgery", "server_side_request_forgery": "server_side_request_forgery",
    "idor": "broken_access_control", "bola": "broken_access_control",
    "path_traversal": "path_traversal", "lfi": "path_traversal", "directory_traversal": "path_traversal",
    "rce": "command_injection", "os_command_injection": "command_injection",
}
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"})
OBSERVATION_STATUSES = ("accepted", "rejected", "merged", "inconclusive")
SOURCE_ARTIFACT_SKIP = frozenset({"analysis/threat_model.json", "analysis/agent_plan.json"})
OUTPUT_DIR = "reconciliation"
OUTPUT_FILES = {
    "observations": f"{OUTPUT_DIR}/observations.jsonl",
    "normalized": f"{OUTPUT_DIR}/normalized_findings.json",
    "rejected": f"{OUTPUT_DIR}/rejected_observations.json",
    "duplicates": f"{OUTPUT_DIR}/duplicate_groups.json",
    "reconciled": f"{OUTPUT_DIR}/reconciled_findings.json",
    "manifest": f"{OUTPUT_DIR}/reconciliation_manifest.json",
    "summary": f"{OUTPUT_DIR}/reconciliation_summary.json",
    "queue": f"{OUTPUT_DIR}/validated_finding_queue.json",
}
# Severity conflict policy (documented): highest normalized severity wins; every original value is kept.
SEVERITY_POLICY = "max_severity_preserve_originals"
# Status ordering for evidence-gated verdict: never upgraded without evidence.

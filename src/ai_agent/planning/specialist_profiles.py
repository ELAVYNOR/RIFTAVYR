"""Deterministic specialist profile catalog for RIFTAVYR's agent orchestrator.

Profiles map investigation domains to existing packaged skills.  The catalog
contains no execution permissions: scope, approvals and independent evidence verification
remain authoritative.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable


@dataclass(frozen=True, slots=True)
class SpecialistProfile:
    profile_id: str
    name: str
    description: str
    categories: tuple[str, ...]
    skills: tuple[str, ...]
    technology_hints: tuple[str, ...] = ()
    signals: tuple[str, ...] = ()
    max_turns: int = 16
    max_children: int = 2

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", self.profile_id):
            raise ValueError("profile_id must be a canonical lowercase identifier")
        if not self.name.strip() or not self.description.strip():
            raise ValueError("profile name and description are required")
        if not 1 <= self.max_turns <= 80 or not 0 <= self.max_children <= 4:
            raise ValueError("profile limits are outside the supported range")


_PROFILES = (
    SpecialistProfile("sql_injection", "SQL Injection Specialist",
        "Investigate SQL injection signals and database query boundaries.",
        ("sql_injection", "sqli"), ("vulnerabilities/sql_injection",),
        ("postgresql", "mysql", "mariadb", "mssql", "oracle", "sqlite"),
        ("sql", "database", "query", "filter", "search")),
    SpecialistProfile("xss", "Cross-Site Scripting Specialist",
        "Investigate reflected, stored and DOM-based script injection.",
        ("xss", "cross_site_scripting"), ("vulnerabilities/xss",),
        ("react", "angular", "vue", "javascript"), ("html", "dom", "script", "render")),
    SpecialistProfile("ssrf", "SSRF / API Specialist",
        "Investigate server-side URL fetching and callback destinations.",
        ("ssrf", "server_side_request_forgery"), ("vulnerabilities/ssrf",),
        ("webhook", "cloud"), ("url", "uri", "callback", "webhook", "fetch")),
    SpecialistProfile("ssti", "Template Injection Specialist",
        "Investigate server-side template rendering and expression evaluation.",
        ("ssti", "template_injection"), ("vulnerabilities/ssti",),
        ("jinja", "twig", "freemarker", "velocity", "handlebars"),
        ("template", "render", "expression")),
    SpecialistProfile("xxe", "XML External Entity Specialist",
        "Investigate XML parser behavior and external entity handling.",
        ("xxe", "xml_external_entity"), ("vulnerabilities/xxe",),
        ("xml", "soap", "saml"), ("xml", "doctype", "entity", "soap")),
    SpecialistProfile("command_injection", "Command Injection Specialist",
        "Investigate command and argument injection boundaries using non-destructive validation.",
        ("command_injection", "rce", "argument_injection"),
        ("vulnerabilities/rce", "vulnerabilities/argument_injection"),
        ("linux", "shell", "process"), ("command", "shell", "exec", "process")),
    SpecialistProfile("path_traversal", "Path Traversal Specialist",
        "Investigate path traversal and local/remote file inclusion behavior.",
        ("path_traversal", "lfi", "rfi"), ("vulnerabilities/path_traversal_lfi_rfi",),
        ("filesystem", "file"), ("file", "path", "download", "read")),
    SpecialistProfile("authentication", "Authentication and Session Specialist",
        "Investigate login, account recovery, session lifecycle and authentication controls.",
        ("authentication", "session", "session_management"),
        ("vulnerabilities/weak_password_detection",),
        ("saml", "session"), ("login", "password", "session", "account recovery")),
    SpecialistProfile("jwt_oauth", "JWT and OAuth Specialist",
        "Investigate JWT validation, OAuth/OIDC flows, token lifecycle and identity boundaries.",
        ("jwt", "oauth", "openid", "oidc", "oauth2"),
        ("vulnerabilities/authentication_jwt", "protocols/oauth"),
        ("oauth", "openid", "jwt", "oidc", "saml"),
        ("token", "bearer", "authorization_code", "pkce", "jwks", "issuer")),
    SpecialistProfile("authorization_idor", "Authorization and IDOR Specialist",
        "Investigate object-level and function-level authorization boundaries.",
        ("idor", "authorization", "bola", "bfla"),
        ("vulnerabilities/idor", "vulnerabilities/broken_function_level_authorization"),
        ("multi_tenant", "rest", "graphql"), ("id", "user", "tenant", "account", "admin", "role")),
    SpecialistProfile("business_logic", "Business Logic Specialist",
        "Investigate workflow invariants, state transitions and business-rule enforcement.",
        ("business_logic", "workflow_abuse"), ("vulnerabilities/business_logic",),
        ("commerce", "payments", "subscription"), ("checkout", "payment", "order", "coupon", "refund")),
    SpecialistProfile("api_security", "REST and GraphQL API Security Specialist",
        "Investigate REST and GraphQL contracts, resolvers, input handling, access control and exposure.",
        ("api_security", "rest_api", "graphql"), ("custom/api_security", "protocols/graphql"),
        ("rest", "openapi", "swagger", "graphql", "apollo"),
        ("api", "endpoint", "openapi", "swagger", "graphql", "resolver", "introspection")),
    SpecialistProfile("file_upload", "File Upload Security Specialist",
        "Investigate upload validation, storage, content handling and retrieval.",
        ("file_upload", "insecure_file_uploads"),
        ("vulnerabilities/insecure_file_uploads",),
        ("s3", "object_storage"), ("upload", "attachment", "multipart", "file")),
    SpecialistProfile("deserialization", "Deserialization Specialist",
        "Investigate unsafe object deserialization and serialization boundaries.",
        ("deserialization", "insecure_deserialization"),
        ("vulnerabilities/insecure_deserialization",),
        ("java", "php", "python", "dotnet"), ("deserialize", "pickle", "serialized", "object")),
    SpecialistProfile("csrf_cors", "CSRF and CORS Specialist",
        "Investigate cross-origin request protections and browser trust boundaries.",
        ("csrf", "cors", "cross_origin"), ("vulnerabilities/csrf",),
        ("browser", "spa"), ("cors", "origin", "csrf", "cross-site")),
    SpecialistProfile("http_protocol", "HTTP Protocol and Cache Specialist",
        "Investigate request smuggling, cache poisoning and HTTP parsing differences.",
        ("http_request_smuggling", "request_smuggling", "web_cache"),
        ("vulnerabilities/http_request_smuggling",),
        ("http1", "http2", "proxy", "cdn"), ("cache", "smuggling", "transfer-encoding", "content-length")),
    SpecialistProfile("cloud_infrastructure", "Cloud and Infrastructure Specialist",
        "Investigate cloud exposure, infrastructure configuration and trust boundaries.",
        ("cloud", "cloud_security", "infrastructure"),
        ("cloud/aws", "cloud/azure", "cloud/gcp", "cloud/kubernetes", "vulnerabilities/information_disclosure"),
        ("aws", "azure", "gcp", "kubernetes", "docker"), ("metadata", "bucket", "cloud", "iam", "kubernetes")),
    SpecialistProfile("reconnaissance", "Reconnaissance Specialist",
        "Analyze in-scope assets, subdomains, DNS, exposed services and discovery coverage.",
        ("reconnaissance", "asset_discovery", "domain_enumeration", "subdomain_enumeration", "dns_discovery"),
        ("reconnaissance/asset_discovery", "reconnaissance/infrastructure_lifecycle",
         "tooling/subfinder", "tooling/httpx", "tooling/nmap"),
        ("subdomain", "dns", "certificate", "internet_asset"),
        ("subdomain", "dns", "hostname", "port", "service", "asset")),
    SpecialistProfile("browser_application", "Browser and SPA Specialist",
        "Investigate authenticated browser workflows, SPA state, DOM behavior and observed network activity.",
        ("browser", "browser_application", "spa", "dom_analysis", "browser_intelligence"),
        ("tooling/agent_browser", "vulnerabilities/browser_security",
         "custom/web_security", "tooling/katana"),
        ("playwright", "react", "angular", "vue", "nextjs"),
        ("dom", "route", "navigation", "browser", "form", "client-side")),
    SpecialistProfile("source_code", "Source Code Security Specialist",
        "Analyze source code, security-sensitive data flows and source-to-runtime relationships.",
        ("source_code", "sast", "source_analysis", "taint_analysis", "whitebox"),
        ("custom/source_analysis", "custom/source_aware_sast", "tooling/opengrep"),
        ("python", "java", "javascript", "typescript", "php", "go"),
        ("source", "sink", "taint", "repository", "code_location", "dependency")),
    SpecialistProfile("exploit_research", "Safe Exploit Research Specialist",
        "Research bounded, non-destructive reproduction strategies for existing vulnerability hypotheses.",
        ("exploit_research", "poc_research", "vulnerability_chaining", "safe_reproduction"),
        ("tooling/python", "custom/web_security", "vulnerabilities/argument_injection"),
        ("http", "api", "web_application"),
        ("reproduction", "proof of concept", "poc", "chain", "counterexample"),
        max_turns=12, max_children=1),
    SpecialistProfile("verification", "Independent Verification Specialist",
        "Assess reproducibility, counter-evidence and severity without treating agent claims as proof.",
        ("verification", "evidence_verification", "finding_validation", "counterevidence"),
        ("custom/web_security", "custom/api_security", "tooling/hurl"),
        ("http", "api", "web_application"),
        ("evidence", "reproduce", "verify", "counterevidence", "false positive"),
        max_turns=12, max_children=0),
    SpecialistProfile("reporting", "Security Reporting Specialist",
        "Correlate evidence-backed findings and produce accurate, actionable security summaries.",
        ("reporting", "finding_correlation", "report_generation"),
        ("custom/web_security", "custom/api_security"),
        (),
        ("finding", "severity", "duplicate", "report", "remediation"),
        max_turns=10, max_children=0),
    SpecialistProfile("vulnerability_investigation", "General Vulnerability Investigation Specialist",
        "Investigate security hypotheses that do not yet map to a narrower specialist profile.",
        ("vulnerability_investigation", "general_vulnerability", "security_testing"),
        ("custom/web_security", "tooling/hypothesis"),
        ("web", "api", "http"),
        ("vulnerability", "security weakness", "attack surface", "investigation")),
)

PROFILE_BY_ID = {profile.profile_id: profile for profile in _PROFILES}
_PROFILE_ALIASES = {"graphql": "api_security", "rest": "api_security"}
_PROFILE_BY_CATEGORY = {
    category: profile
    for profile in _PROFILES
    for category in profile.categories
}


def normalize_label(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def get_specialist_profile(profile_id: str) -> SpecialistProfile | None:
    normalized = normalize_label(profile_id)
    return PROFILE_BY_ID.get(_PROFILE_ALIASES.get(normalized, normalized))


def resolve_specialist_profile(
    category: str = "",
    *,
    profile_id: str = "",
    technology: str = "",
    signal: str = "",
) -> SpecialistProfile | None:
    """Resolve by explicit profile, canonical category, then bounded signal hints."""
    if profile_id:
        return get_specialist_profile(profile_id)
    normalized = normalize_label(category)
    direct = _PROFILE_BY_CATEGORY.get(normalized) or PROFILE_BY_ID.get(normalized)
    if direct:
        return direct
    haystack = f"{technology} {signal}".lower()
    scored = []
    for profile in _PROFILES:
        score = sum(2 for hint in profile.technology_hints if hint in haystack)
        score += sum(1 for hint in profile.signals if hint in haystack)
        if score:
            scored.append((score, profile.profile_id, profile))
    return sorted(scored, key=lambda row: (-row[0], row[1]))[0][2] if scored else None


def specialist_profiles() -> tuple[SpecialistProfile, ...]:
    return _PROFILES


def profile_skills(profile: SpecialistProfile, *, available: Iterable[str] | None = None,
                   max_skills: int = 5) -> list[str]:
    """Return unique profile skills, optionally intersected with installed skills."""
    if isinstance(max_skills, bool) or not 1 <= max_skills <= 5:
        raise ValueError("max_skills must be between 1 and 5")
    allowed = set(available) if available is not None else None
    return [skill for skill in profile.skills if (allowed is None or skill in allowed)][:max_skills]


def infer_specialist_profile(*, name: str = "", task: str = "", skills: Iterable[str] = ()) -> SpecialistProfile | None:
    """Infer a profile from explicit skill names first, then task/name signals."""
    skill_set = {normalize_label(item.split("/")[-1]) for item in skills}
    for profile in _PROFILES:
        if any(normalize_label(skill.split("/")[-1]) in skill_set for skill in profile.skills):
            return profile
    return resolve_specialist_profile(technology="", signal=f"{name} {task}")

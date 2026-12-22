from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import re
import shutil
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.core.finding_classifier import classify_all
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.models.asset import make_asset_id
from security_analyzer.models.finding import FindingRecord, Severity, Verdict
from security_analyzer.runtime.result_merge import make_item

_DOMAIN_RE = re.compile(
    r"(?i)^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\.?$"
)

_WHOIS_REGISTRAR_RE = re.compile(r"(?im)^\s*Registrar:\s*(.+?)\s*$")
_WHOIS_CREATED_RE = re.compile(
    r"(?im)^\s*(?:Creation Date|Created On|Registered on|Registration Time):\s*(.+?)\s*$"
)
_WHOIS_EXPIRY_RE = re.compile(
    r"(?im)^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiry Date|Expiration Date|Expires on):\s*(.+?)\s*$"
)
_WHOIS_UPDATED_RE = re.compile(
    r"(?im)^\s*(?:Updated Date|Last Updated On|Last Modified):\s*(.+?)\s*$"
)
_WHOIS_NS_RE = re.compile(r"(?im)^\s*Name Server:\s*([A-Za-z0-9.-]+)\s*$")
_WHOIS_DNSSEC_RE = re.compile(r"(?im)^\s*DNSSEC:\s*(.+?)\s*$")

_TAKEOVER_PROVIDER_SUFFIXES: tuple[tuple[str, str], ...] = (
    (".s3.amazonaws.com", "AWS S3"),
    (".s3-website-", "AWS S3 Website"),
    (".s3-website.", "AWS S3 Website"),
    (".github.io", "GitHub Pages"),
    (".herokuapp.com", "Heroku"),
    (".herokudns.com", "Heroku"),
    (".azurewebsites.net", "Microsoft Azure App Service"),
    (".cloudapp.azure.com", "Microsoft Azure CloudApp"),
    (".cloudapp.net", "Microsoft Azure CloudApp"),
    (".trafficmanager.net", "Microsoft Azure Traffic Manager"),
    (".blob.core.windows.net", "Microsoft Azure Blob Storage"),
    (".vercel.app", "Vercel"),
    (".cname.vercel-dns.com", "Vercel"),
    (".netlify.app", "Netlify"),
    (".netlify.com", "Netlify"),
    (".fastly.net", "Fastly"),
    (".fastlylb.net", "Fastly"),
    (".myshopify.com", "Shopify"),
    (".shops.myshopify.com", "Shopify"),
    (".ghost.io", "Ghost"),
    (".pantheonsite.io", "Pantheon"),
    (".zendesk.com", "Zendesk"),
    (".surge.sh", "Surge.sh"),
    (".bitbucket.io", "Bitbucket Pages"),
    (".readthedocshosted.com", "Read the Docs"),
    (".statuspage.io", "Atlassian Statuspage"),
)

_TAKEOVER_BODY_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("NoSuchBucket", "AWS S3"),
    ("There isn't a GitHub Pages site here.", "GitHub Pages"),
    ("No such app", "Heroku"),
    ("herokucdn.com/error-pages/no-such-app.html", "Heroku"),
    ("Fastly error: unknown domain:", "Fastly"),
    ("The specified bucket does not exist", "Cloud Object Storage"),
    ("Sorry, this shop is currently unavailable.", "Shopify"),
    ("Repository not found", "Bitbucket Pages"),
    ("Project doesnt exist... yet!", "Surge.sh"),
)


_CLOUD_STORAGE_PROVIDERS = {"aws s3", "aws s3 website", "microsoft azure blob storage"}


def _banner_matches_cname(banner_provider: str, cname_provider: str) -> bool:
    """A page-text signature only counts if it is consistent with the CNAME's provider."""
    if not banner_provider:
        return False
    if not cname_provider:
        return False
    b, c = banner_provider.lower(), cname_provider.lower()
    if b == c or b in c or c in b:
        return True
    if b == "cloud object storage" and c in _CLOUD_STORAGE_PROVIDERS:
        return True
    return bool(set(b.split()) & set(c.split()) - {"microsoft", "azure", "aws", "pages", "app", "service"})


def _scope_url_for_host(hostname: str, scope_engine) -> str:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or not _DOMAIN_RE.fullmatch(host):
        raise ValueError("Invalid DNS hostname")

    allowed_schemes = scope_engine.policy.allowed_schemes
    allowed_ports = scope_engine.policy.allowed_ports
    scheme = "https" if "https" in allowed_schemes else "http"
    default_port = 443 if scheme == "https" else 80
    port = default_port if default_port in allowed_ports else (
        allowed_ports[0] if allowed_ports else default_port
    )
    if port not in allowed_ports and allowed_ports:
        raise ValueError("No permitted port available for DNS scope validation")
    authority = f"{host}:{port}" if port != default_port else host
    return f"{scheme}://{authority}/"


def _classify_dns_error(source: str, reason: str) -> dict[str, Any] | None:
    """Preserve DNS failure provenance and whether a later retry can help."""
    message = str(reason or "").strip()
    if not message:
        return None
    lowered = message.lower()
    if "outside" in lowered or "scope" in lowered or "blocked by" in lowered:
        category, recoverable = "policy_excluded", False
    elif "not installed" in lowered or "unavailable" in lowered:
        category, recoverable = "dependency_unavailable", False
    elif "cancelled" in lowered:
        category, recoverable = "cancelled", False
    elif "timed out" in lowered or "timeout" in lowered:
        category, recoverable = "transient_timeout", True
    elif "resource budget exhausted" in lowered or "resource-constrained" in lowered:
        category, recoverable = "resource_backpressure", True
    elif "process-output limit" in lowered or "output truncated" in lowered:
        category, recoverable = "resource_output_limit", True
    elif "exited with code" in lowered or "execution failed" in lowered:
        category, recoverable = "resolver_failure", True
    else:
        category, recoverable = "lookup_error", False
    return {
        "source": source,
        "category": category,
        "recoverable": recoverable,
        "reason": message[:512],
    }


def _resolve_scoped_host(hostname: str, scope_engine=None) -> tuple[list[str], str]:
    """Resolve DNS metadata without treating a discovered name as an active scan target.

    This function performs DNS lookups only. It does not connect to the returned
    addresses or authorize HTTP, port, vulnerability, or exploitation activity.
    Active network operations continue to use ScopeEngine at their own gateways.
    """
    del scope_engine
    clean_host = (hostname or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.fullmatch(clean_host):
        return [], "invalid DNS hostname"

    try:
        import dns.resolver
    except ImportError:
        return [], "dnspython resolver is unavailable"

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 8.0
    addresses: set[str] = set()
    errors: list[str] = []
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(
                clean_host, record_type, lifetime=resolver.lifetime,
                raise_on_no_answer=False,
            )
            if answer.rrset:
                for record in answer:
                    try:
                        addresses.add(str(ipaddress.ip_address(record.to_text())))
                    except ValueError:
                        continue
        except dns.resolver.NoAnswer:
            continue
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{record_type}: {type(exc).__name__}")

    if addresses:
        return sorted(addresses), ""
    return [], "; ".join(errors) if errors else "DNS lookup returned no A/AAAA records"


def _query_txt_records(
    domain: str,
    governor=None,
    *,
    scope_engine=None,
    timeout_sec: float = 8.0,
) -> tuple[list[str], str]:
    """Run a bounded TXT query only after validating the queried DNS name."""
    dig_bin = shutil.which("dig")
    if not dig_bin:
        return [], "dig binary is not installed"
    if governor is None:
        return [], "shared ResourceGovernor unavailable; unbounded dig execution forbidden"
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.fullmatch(clean_domain):
        if clean_domain.startswith("_dmarc."):
            parent_domain = clean_domain[len("_dmarc."):]
            if not _DOMAIN_RE.fullmatch(parent_domain):
                return [], "invalid DMARC query name"
        else:
            return [], "invalid DNS query name"
    else:
        parent_domain = clean_domain

    try:
        result = governor.run_process(
            [dig_bin, f"+time={max(1, math.ceil(timeout_sec))}", "+tries=2", "+short", "TXT", clean_domain],
            timeout_sec=timeout_sec,
        )
    except ResourceLimitExceeded as exc:
        return [], f"resource budget exhausted: {exc}"
    except OSError as exc:
        return [], f"dig execution failed: {type(exc).__name__}"

    if result.timed_out:
        return [], "dig timed out"
    if result.output_truncated:
        return [], "dig output exceeded configured process-output limit"
    if result.returncode != 0:
        return [], f"dig exited with code {result.returncode}"

    records = [
        line.strip().strip('"')
        for line in (result.stdout or "").splitlines()
        if line.strip()
    ]
    return records, ""


def _query_cname_records(
    hostname: str,
    governor=None,
    *,
    scope_engine=None,
    timeout_sec: float = 8.0,
) -> tuple[list[str], str]:
    """Run a bounded CNAME query for an in-scope hostname to detect dangling cloud aliases."""
    dig_bin = shutil.which("dig")
    if not dig_bin:
        return [], "dig binary is not installed"
    if governor is None:
        return [], "shared ResourceGovernor unavailable; unbounded dig execution forbidden"
    clean_host = (hostname or "").strip().lower().rstrip(".")
    if not clean_host or clean_host == "localhost" or "." not in clean_host:
        return [], "non-public hostname"
    try:
        ipaddress.ip_address(clean_host)
        return [], "IP literals are skipped for CNAME lookup"
    except ValueError:
        pass
    if not _DOMAIN_RE.fullmatch(clean_host):
        return [], "invalid CNAME hostname"

    try:
        result = governor.run_process(
            [dig_bin, f"+time={max(1, math.ceil(timeout_sec))}", "+tries=2", "+short", "CNAME", clean_host],
            timeout_sec=timeout_sec,
        )
    except ResourceLimitExceeded as exc:
        return [], f"resource budget exhausted: {exc}"
    except OSError as exc:
        return [], f"dig CNAME execution failed: {type(exc).__name__}"

    if result.timed_out:
        return [], "dig CNAME timed out"
    if result.output_truncated:
        return [], "dig CNAME output exceeded configured process-output limit"
    if result.returncode != 0:
        return [], f"dig CNAME exited with code {result.returncode}"

    cnames = [
        line.strip().rstrip(".").lower()
        for line in (result.stdout or "").splitlines()
        if line.strip() and _DOMAIN_RE.fullmatch(line.strip())
    ]
    return cnames, ""


def _match_takeover_provider(cname_target: str) -> str:
    target = cname_target.strip().lower().rstrip(".")
    for suffix, provider in _TAKEOVER_PROVIDER_SUFFIXES:
        if suffix in target or target.endswith(suffix):
            return provider
    return ""


def _load_http_probe_snippets(workspace) -> dict[str, str]:
    """Read optional discovery/http_probes.json snippets per host without sending traffic."""
    snippets: dict[str, str] = {}
    probe_path = workspace.resolve_path("discovery/http_probes.json")
    if not probe_path.is_file() or probe_path.stat().st_size == 0:
        return snippets
    try:
        payload = workspace.read_json("discovery/http_probes.json")
    except Exception:  # noqa: BLE001
        return snippets
    for entry in payload.get("probes") or []:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "")
        if "://" not in url:
            continue
        host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
        combined = " ".join(
            str(entry.get(k) or "")
            for k in ("title", "body_preview", "server", "error")
        )
        if combined.strip():
            snippets[host] = f"{snippets.get(host, '')} {combined}".strip()
    return snippets


def _parse_whois_output(raw_text: str) -> dict[str, Any]:
    registrar_m = _WHOIS_REGISTRAR_RE.search(raw_text)
    created_m = _WHOIS_CREATED_RE.search(raw_text)
    expiry_m = _WHOIS_EXPIRY_RE.search(raw_text)
    updated_m = _WHOIS_UPDATED_RE.search(raw_text)
    dnssec_m = _WHOIS_DNSSEC_RE.search(raw_text)
    nameservers = sorted({
        match.group(1).strip().lower().rstrip(".")
        for match in _WHOIS_NS_RE.finditer(raw_text)
        if match.group(1).strip()
    })

    return {
        "registrar": (registrar_m.group(1)[:200] if registrar_m else ""),
        "creation_date": (created_m.group(1)[:64] if created_m else ""),
        "expiry_date": (expiry_m.group(1)[:64] if expiry_m else ""),
        "updated_date": (updated_m.group(1)[:64] if updated_m else ""),
        "dnssec": (dnssec_m.group(1)[:64] if dnssec_m else ""),
        "name_servers": nameservers,
    }


def _query_whois_record(
    domain: str,
    governor=None,
    *,
    scope_engine=None,
    timeout_sec: float = 10.0,
) -> tuple[dict[str, Any], str]:
    """Run a bounded WHOIS lookup for a domain validated by the active scope."""
    whois_bin = shutil.which("whois")
    if not whois_bin:
        return {}, "whois binary is not installed"
    if governor is None:
        return {}, "shared ResourceGovernor unavailable; bounded WHOIS execution required"
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not clean_domain or clean_domain == "localhost" or "." not in clean_domain:
        return {}, "invalid or non-public WHOIS domain"
    try:
        ipaddress.ip_address(clean_domain)
        return {}, "IP literals are skipped for domain WHOIS"
    except ValueError:
        pass
    if not _DOMAIN_RE.fullmatch(clean_domain):
        return {}, "invalid WHOIS domain name"

    try:
        result = governor.run_process(
            [whois_bin, clean_domain],
            timeout_sec=timeout_sec,
        )
    except ResourceLimitExceeded as exc:
        return {}, f"resource budget exhausted: {exc}"
    except OSError as exc:
        return {}, f"whois execution failed: {type(exc).__name__}"

    if result.timed_out:
        return {}, "whois timed out"
    if getattr(result, "output_truncated", False):
        return {}, "whois output exceeded configured process-output limit"
    if result.returncode != 0 and not (result.stdout or "").strip():
        stderr = (result.stderr or "").strip()[:240]
        suffix = f": {stderr}" if stderr else ""
        return {}, f"whois exited with code {result.returncode}{suffix}"

    raw_text = result.stdout or ""
    parsed = _parse_whois_output(raw_text)
    if not any(parsed.values()):
        return {}, "WHOIS completed but no recognized registration fields were returned"
    return parsed, ""


def run_server_dns_checks(
    ctx: ExecutionContext,
    stage_def: StageDefinition,
) -> StageResult:
    """Inspect DNS, CNAME takeover posture, and WHOIS policy for discovered in-scope assets."""
    inventory = UnifiedEndpointInventory(ctx.workspace)
    assets = inventory.all_assets()
    progress_artifact = "analysis/dns_infrastructure_records.jsonl"
    scope_fingerprint = ctx.scope_engine.policy.fingerprint()
    eligible_assets = {
        str(asset.hostname).strip().lower().rstrip("."): asset
        for asset in assets if getattr(asset, "hostname", None)
    }
    set(eligible_assets)
    records_by_host: dict[str, dict[str, Any]] = {}
    progress_path = ctx.workspace.resolve_path(progress_artifact)
    if progress_path.is_file():
        with progress_path.open("r", encoding="utf-8", errors="replace") as progress_stream:
            for line in progress_stream:
                try:
                    previous = json.loads(line)
                except (TypeError, ValueError):
                    continue
                if not isinstance(previous, dict):
                    continue
                previous_host = str(previous.get("hostname") or "").strip().lower().rstrip(".")
                current_asset = eligible_assets.get(previous_host)
                if (
                    current_asset is not None
                    and previous.get("scope_fingerprint") == scope_fingerprint
                    and previous.get("root_domain") == current_asset.root_domain
                    and previous.get("technologies", []) == current_asset.technologies
                ):
                    records_by_host[previous_host] = previous
    records: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    dig_available = shutil.which("dig") is not None
    whois_available = shutil.which("whois") is not None
    resolution_failures = 0
    notes: list[str] = []
    timeouts = ctx.config.get("timeouts", {})
    tested = 0
    whois_cache: dict[str, tuple[dict[str, Any], str]] = {}
    whois_used_any = False
    probe_snippets = _load_http_probe_snippets(ctx.workspace)
    degraded = False
    txt_cache: dict[str, tuple[list[str], str]] = {}
    email_reported: set[str] = set()
    txt_error_hosts = 0

    # Restore checkpointed findings before checking cancellation. A resumed
    # stage must retain evidence even if cancellation occurs before new work.
    for previous in records_by_host.values():
        findings.extend(previous.get("findings") or [])
        if previous.get("whois_checked"):
            whois_used_any = True
        if (
            previous.get("dns_txt_checked")
            and not previous.get("txt_errors")
            and previous.get("root_domain")
        ):
            email_reported.add(str(previous["root_domain"]).lower())
        if previous.get("status") == "SUCCESS":
            tested += 1

    def _cached_txt(name: str) -> tuple[list[str], str]:
        # Every subdomain shares its root domain's SPF/DMARC: query once, not once per host.
        if name not in txt_cache:
            txt_cache[name] = _query_txt_records(
                name,
                ctx.resource_governor,
                scope_engine=ctx.scope_engine,
                timeout_sec=float(timeouts.get("dns_sec", 8.0)),
            )
        return txt_cache[name]

    if not assets:
        degraded = True
        notes.append("No inventoried assets were available for DNS checks")

    for asset in assets:
        if ctx.resource_governor is not None and ctx.resource_governor.cancelled:
            degraded = True
            notes.append("DNS checks cancelled by operator")
            ctx.coverage.record_skipped_check(stage_def.stage_id, "cancelled", notes[-1])
            break
        host = str(asset.hostname).strip().lower().rstrip(".")
        previous = records_by_host.get(host)
        if previous and previous.get("status") == "SUCCESS":
            ctx.coverage.record_target_tested(
                stage_def.stage_id,
                f"https://{host}/",
                metadata={
                    "resolved_ips": previous.get("resolved_ips", []),
                    "resumed_from_checkpoint": True,
                },
            )
            continue
        if previous:
            for previous_finding in previous.get("findings") or []:
                with contextlib.suppress(ValueError):
                    findings.remove(previous_finding)
        host_finding_start = len(findings)
        ips, resolve_error = _resolve_scoped_host(host, ctx.scope_engine)
        if resolve_error:
            resolution_failures += 1
            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                "dns_resolution",
                f"{host}: {resolve_error}",
            )
        else:
            tested += 1
            ctx.coverage.record_target_tested(
                stage_def.stage_id,
                f"https://{host}/",
                metadata={"resolved_ips": ips},
            )

        cname_records: list[str] = []
        cname_error = ""
        if dig_available and ctx.resource_governor is not None:
            cname_records, cname_error = _query_cname_records(
                host,
                ctx.resource_governor,
                scope_engine=ctx.scope_engine,
                timeout_sec=float(timeouts.get("dns_sec", 8.0)),
            )

        takeover_provider = ""
        for cname_target in cname_records:
            provider = _match_takeover_provider(cname_target)
            if provider:
                takeover_provider = provider
                break

        host_snippet = probe_snippets.get(host.lower(), "")
        matched_banner_provider = ""
        for signature, provider in _TAKEOVER_BODY_SIGNATURES:
            if signature.lower() in host_snippet.lower():
                matched_banner_provider = provider
                break

        if matched_banner_provider and not _banner_matches_cname(matched_banner_provider, takeover_provider):
            matched_banner_provider = ""  # signature text on an unrelated provider is not evidence

        if cname_records and (resolve_error != "" or matched_banner_provider):
            provider_label = matched_banner_provider or takeover_provider or "external CNAME target"
            findings.append(
                FindingRecord(
                    title=f"Potential subdomain takeover on {host} ({provider_label})",
                    category="subdomain_takeover_dangling_cname",
                    severity=Severity.HIGH,
                    verdict=Verdict.CONFIRMED if matched_banner_provider else Verdict.LIKELY,
                    confidence=0.95 if matched_banner_provider else 0.85,
                    asset_id=make_asset_id(host),
                    endpoint_id=f"dns_cname_{host}",
                    identity_id="anonymous",
                    description=(
                        f"Subdomain {host} resolves via CNAME to {cname_records} ({provider_label}), "
                        + (
                            f"and HTTP probe output matched unclaimed service signature for {matched_banner_provider}."
                            if matched_banner_provider
                            else f"but final DNS resolution failed ({resolve_error}), indicating a dangling alias."
                        )
                    ),
                    remediation=(
                        "Remove the dangling DNS CNAME record or claim the corresponding resource on the target cloud provider."
                    ),
                    scanner_source="dns_infrastructure_scanner",
                    metadata={
                        "url": f"https://{host}/",
                        "hostname": host,
                        "cname_chain": cname_records,
                        "provider": provider_label,
                        "resolution_error": resolve_error,
                    },
                ).to_dict()
            )
        elif cname_records and takeover_provider and host.lower() != (asset.root_domain or "").lower():
            findings.append(
                FindingRecord(
                    title=f"Cloud CNAME alias review surface on {host} ({takeover_provider})",
                    category="subdomain_takeover_surface",
                    severity=Severity.MEDIUM,
                    verdict=Verdict.NEEDS_HUMAN_REVIEW,
                    confidence=0.65,
                    asset_id=make_asset_id(host),
                    endpoint_id=f"dns_cname_{host}",
                    identity_id="anonymous",
                    description=(
                        f"Subdomain {host} points via CNAME to {cname_records} ({takeover_provider}). "
                        "Verify that the upstream cloud resource is actively claimed under your organization."
                    ),
                    remediation=(
                        "Audit the CNAME target in your DNS zone and verify ownership of the mapped cloud service."
                    ),
                    scanner_source="dns_infrastructure_scanner",
                    metadata={
                        "url": f"https://{host}/",
                        "hostname": host,
                        "cname_chain": cname_records,
                        "provider": takeover_provider,
                    },
                ).to_dict()
            )

        txt_records: list[str] = []
        dmarc_records: list[str] = []
        txt_errors: list[str] = []

        if dig_available and resolve_error == "":
            txt_records, txt_error = _cached_txt(asset.root_domain or host)
            if txt_error:
                txt_errors.append(f"SPF TXT: {txt_error}")

            dmarc_records, dmarc_error = _cached_txt(f"_dmarc.{asset.root_domain or host}")
            if dmarc_error:
                txt_errors.append(f"DMARC TXT: {dmarc_error}")

        whois_info: dict[str, Any] = {}
        whois_error = ""
        if whois_available and resolve_error == "":
            whois_domain = (asset.root_domain or host).strip().lower().rstrip(".")
            if whois_domain not in whois_cache:
                whois_cache[whois_domain] = _query_whois_record(
                    whois_domain,
                    ctx.resource_governor,
                    scope_engine=ctx.scope_engine,
                    timeout_sec=float(timeouts.get("whois_sec", max(float(timeouts.get("dns_sec", 8.0)), 10.0))),
                )
                whois_used_any = True
            whois_info, whois_error = whois_cache[whois_domain]
            if whois_info and not whois_error:
                whois_used_any = True

        has_spf = any("v=spf1" in record.lower() for record in txt_records)
        has_dmarc = any("v=dmarc1" in record.lower() for record in dmarc_records)

        # SPF/DMARC were collected but never reported. Emit one observation per root domain.
        mail_domain = (asset.root_domain or host).lower()
        if dig_available and resolve_error == "" and not txt_errors and mail_domain not in email_reported:
            email_reported.add(mail_domain)
            for missing, category, severity, title, text in (
                (not has_spf, "missing_spf_record", Severity.INFO,
                 f"No SPF record published for {mail_domain}",
                 "No TXT record beginning with v=spf1 was returned. If the domain sends or should never send email, publish an SPF policy."),
                (not has_dmarc, "missing_dmarc_record", Severity.LOW,
                 f"No DMARC record published for {mail_domain}",
                 "No _dmarc TXT record with v=DMARC1 was returned, so receivers have no policy for spoofed mail."),
            ):
                if not missing:
                    continue
                findings.append(
                    FindingRecord(
                        title=title,
                        category=category,
                        severity=severity,
                        verdict=Verdict.LIKELY,
                        confidence=0.7,
                        asset_id=make_asset_id(mail_domain),
                        endpoint_id=f"dns_txt_{mail_domain}",
                        identity_id="anonymous",
                        description=text,
                        remediation="Publish a SPF record and a DMARC policy (start with p=none and reporting, then enforce).",
                        scanner_source="dns_infrastructure_scanner",
                        metadata={"hostname": mail_domain, "url": f"https://{mail_domain}/"},
                    ).to_dict()
                )

        error_rows = [
            item for item in (
                _classify_dns_error("system_resolver", resolve_error),
                _classify_dns_error("dig", "dig is not installed" if not dig_available else ""),
                _classify_dns_error("dig_cname", cname_error),
                *(_classify_dns_error("dig_txt", error) for error in txt_errors),
                _classify_dns_error("whois", whois_error),
            )
            if item is not None
        ]
        if error_rows:
            degraded = True
            for item in error_rows:
                note = f"{item['source']} {item['category']}: {item['reason']}"
                if note not in notes:
                    notes.append(note)
        records.append({
            "hostname": host,
            "root_domain": asset.root_domain,
            "scope_fingerprint": scope_fingerprint,
            "resolved_ips": ips,
            "cname_records": cname_records,
            "cname_error": cname_error,
            "takeover_provider": takeover_provider,
            "resolution_error": resolve_error,
            "technologies": asset.technologies,
            "dns_txt_checked": bool(dig_available and not txt_errors and resolve_error == ""),
            "has_spf": has_spf if dig_available and not txt_errors else None,
            "has_dmarc": has_dmarc if dig_available and not txt_errors else None,
            "txt_errors": txt_errors,
            "whois_checked": bool(whois_available and not whois_error and resolve_error == ""),
            "whois": whois_info,
            "whois_error": whois_error,
            "status": "PARTIAL" if error_rows else "SUCCESS",
            "pending_retry": any(item["recoverable"] for item in error_rows),
            "errors": error_rows,
            "findings": findings[host_finding_start:],
        })
        records_by_host[host] = records[-1]
        ctx.workspace.append_jsonl(progress_artifact, records[-1])

        if txt_errors:
            txt_error_hosts += 1
            if "TXT lookup errors were recorded for one or more hosts" not in notes:
                notes.append("TXT lookup errors were recorded for one or more hosts")

        if (
            "resource budget exhausted" in cname_error
            or any("resource budget exhausted" in error for error in txt_errors)
            or "resource budget exhausted" in whois_error
        ):
            note = "One or more DNS operations encountered resource backpressure"
            if note not in notes:
                notes.append(note)
            degraded = True

    records = [
        {key: value for key, value in record.items() if key != "findings"}
        for record in records_by_host.values()
    ]

    if not dig_available:
        reason = "dig is not installed; CNAME/SPF/DMARC DNS checks were unavailable"
        notes.append(reason)
        ctx.coverage.record_skipped_check(stage_def.stage_id, "dig", reason)
        degraded = True
    elif ctx.resource_governor is None:
        reason = "shared ResourceGovernor unavailable; SPF/DMARC TXT checks were skipped"
        notes.append(reason)
        ctx.coverage.record_skipped_check(stage_def.stage_id, "dig_resource_governor", reason)
        degraded = True

    if not whois_available:
        reason = "whois is not installed; registration enrichment was excluded"
        notes.append(reason)
        ctx.coverage.record_skipped_check(stage_def.stage_id, "whois", reason)

    tools_used = []
    if dig_available and ctx.resource_governor is not None:
        tools_used.append("dig")
    if whois_used_any:
        tools_used.append("whois")

    baseline = []
    for record in records:
        hostname = str(record.get("hostname") or "").strip().lower().rstrip(".")
        if not hostname:
            continue
        for ip_value in record.get("resolved_ips") or []:
            try:
                record_type = "AAAA" if ipaddress.ip_address(str(ip_value)).version == 6 else "A"
            except ValueError:
                continue
            item = make_item("dns_record", {"name": hostname, "record_type": record_type, "value": str(ip_value),
                                             "source": "dns_resolver"})
            if item is not None:
                baseline.append(("dns_resolver", item))
        for cname_value in record.get("cname_records") or []:
            item = make_item("dns_record", {"name": hostname, "record_type": "CNAME", "value": str(cname_value),
                                             "source": "dig"})
            if item is not None:
                baseline.append(("dig", item))
    convergence, cumulative = ctx.run_stage_convergence(
        stage=stage_def.stage_id, kind="dns_record", baseline=baseline,
        baseline_failure="initial DNS discovery or validation was degraded" if degraded else "",
    )
    if convergence.state != "converged":
        degraded = True
        notes.append(f"DNS convergence {convergence.state}: {convergence.reason}")
    extra: dict[str, Any] = {"status": "skipped", "reason": "target domain unavailable"}
    target_domain = (urlsplit(str(ctx.target)).hostname or "").lower().rstrip(".")
    if target_domain and not (ctx.resource_governor and ctx.resource_governor.cancelled):
        try:
            from security_analyzer.discovery.dns_extra import extra_dns_checks
            extra = extra_dns_checks(
                target_domain,
                scope_engine=ctx.scope_engine,
                timeout=float(timeouts.get("dns_sec", 8.0)),
            )
            extra_error = str(extra.get("error") or "")
            record_errors = extra.get("record_errors") or {}
            transient_record_errors = {
                key: value for key, value in record_errors.items()
                if value not in {"NoAnswer", "NXDOMAIN"}
            }
            axfr_errors = [
                row for row in extra.get("axfr", [])
                if row.get("status") == "FAILED"
            ]
            if extra_error or transient_record_errors or axfr_errors:
                degraded = True
                notes.append(
                    "Supplementary DNS checks incomplete: "
                    f"scope_error={bool(extra_error)}, "
                    f"record_type_errors={len(transient_record_errors)}, "
                    f"axfr_failures={len(axfr_errors)}"
                )
            axfr_allowed = any(row.get("allowed") for row in extra.get("axfr", []))
            if axfr_allowed:
                findings.append({"title": "DNS zone transfer allowed", "category": "dns_zone_transfer_allowed",
                                 "severity": "HIGH", "metadata": {"hostname": target_domain}})
            if (not extra.get("records", {}).get("CAA")
                    and extra.get("record_errors", {}).get("CAA") == "NoAnswer"):
                findings.append({"title": "No CAA record", "category": "no_caa_record", "severity": "INFO",
                                 "metadata": {"hostname": target_domain}})
            if extra.get("dnssec") == "unsigned":
                findings.append({"title": "DNSSEC not enabled", "category": "dnssec_not_enabled", "severity": "LOW",
                                 "metadata": {"hostname": target_domain, "dnssec": "unsigned"}})
        except Exception as exc:  # noqa: BLE001
            extra = {"status": "unavailable", "reason": type(exc).__name__}
            degraded = True
            notes.append(f"Supplementary DNS checks unavailable: {type(exc).__name__}")
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "external_tools_used": tools_used,
        "records": records,
        "extra": extra,
        "findings": findings,
        "canonical_findings": classify_all(cumulative.snapshot()["items"], "dns_intelligence_validation"),
        "convergence": convergence.to_dict(),
        "notes": notes,
    }
    ctx.workspace.write_json_atomic("analysis/dns_infrastructure.json", payload)

    skipped = max(0, len(assets) - tested)
    # Dead subdomains are expected; WHOIS errors remain visible per asset.
    too_many_txt_errors = tested > 0 and txt_error_hosts > tested * 0.5
    status = (
        StageStatus.PARTIAL
        if degraded or tested == 0 or too_many_txt_errors
        else StageStatus.SUCCESS
    )
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Checked {tested}/{len(assets)} asset(s); "
            f"{resolution_failures} unresolved host(s); "
            f"{len(findings)} takeover finding(s)"
            + (f"; {'; '.join(notes)}" if notes else "")
        ),
        artifacts=["analysis/dns_infrastructure.json"],
        metrics={
            "targets_total": len(assets),
            "targets_tested": tested,
            "targets_skipped": skipped,
            "email_auth_domains_checked": len(email_reported),
        },
    )

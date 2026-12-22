"""Supplementary DNS checks for a scope-validated domain."""
from __future__ import annotations

import math
from typing import Any


def extra_dns_checks(domain: str, *, scope_engine, timeout: float = 6.0) -> dict[str, Any]:
    """Query common DNS record types; attempt AXFR only against in-scope nameservers."""
    import dns.exception
    import dns.query
    import dns.resolver

    clean = str(domain or "").strip().lower().rstrip(".")
    result: dict[str, Any] = {
        "domain": clean,
        "records": {},
        "record_errors": {},
        "record_error_details": {},
        "axfr": [],
        "dnssec": "unknown",
    }
    try:
        in_scope = bool(clean) and scope_engine.evaluate_url(f"https://{clean}/", check_dns=False).allowed
    except Exception:  # noqa: BLE001
        in_scope = False
    if not in_scope:
        result["error"] = "domain is outside configured scope"
        return result
    resolver = dns.resolver.Resolver()
    timeout_value = float(timeout)
    if not math.isfinite(timeout_value) or timeout_value <= 0:
        raise ValueError("DNS operation timeout must be a finite positive number")
    resolver.lifetime = timeout_value
    resolver.timeout = timeout_value
    for record_type in ("MX", "NS", "CAA", "SOA", "TXT", "CNAME", "DNSKEY", "DS"):
        try:
            answer = resolver.resolve(clean, record_type, lifetime=resolver.lifetime)
            result["records"][record_type] = [row.to_text() for row in list(answer)]
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            error_name = type(exc).__name__
            result["records"][record_type] = []
            result["record_errors"][record_type] = error_name
            result["record_error_details"][record_type] = {
                "source": "dns_resolver",
                "category": (
                    "no_record" if error_name in {"NoAnswer", "NXDOMAIN"}
                    else "transient_timeout" if "Timeout" in error_name or error_name == "NoNameservers"
                    else "lookup_error"
                ),
                "recoverable": (
                    "Timeout" in error_name or error_name == "NoNameservers"
                ),
            }
    if result["records"].get("DNSKEY"):
        result["dnssec"] = "signed"
    elif result["record_errors"].get("DNSKEY") == "NoAnswer":
        result["dnssec"] = "unsigned"
    for nameserver in result["records"].get("NS", []):
        host = nameserver.rstrip(".")
        # AXFR is a direct TCP connection; do not send it to infrastructure that
        # the active scope policy does not authorize.
        try:
            allowed = scope_engine.evaluate_url(f"https://{host}/", check_dns=False).allowed
        except Exception:  # noqa: BLE001
            allowed = False
        entry: dict[str, Any] = {"ns": host, "allowed": False, "attempted": False}
        if allowed:
            entry["attempted"] = True
            try:
                transferred_records = 0
                for message in dns.query.xfr(
                    host, clean, timeout=resolver.timeout,
                    lifetime=resolver.lifetime,
                ):
                    transferred_records += sum(
                        len(rrset) for rrset in getattr(message, "answer", [])
                    )
                entry.update({
                    "allowed": True,
                    "status": "SUCCESS",
                    "records_transferred": transferred_records,
                })
            except (dns.exception.DNSException, OSError, ValueError) as exc:
                error_name = type(exc).__name__
                no_transfer = error_name in {"TransferError", "Refused"}
                entry.update({
                    "status": "NO_TRANSFER" if no_transfer else "FAILED",
                    "error": error_name,
                    "recoverable": (
                        False if no_transfer
                        else "Timeout" in error_name or error_name == "NoNameservers"
                    ),
                })
        else:
            entry.update({
                "status": "EXCLUDED",
                "reason": "nameserver is outside configured scope",
            })
        result["axfr"].append(entry)
    return result

"""Live, strict stage watcher for `riftavyr -u <url>` / `riftavyr /u <url>`.

The watcher wraps every stage runner of the pipeline. After each stage it
verifies the work independently of the status the stage reported about itself.
A stage only counts as 100% when ALL of these hold:

  * status is SUCCESS; FAILED / SKIPPED normally block, while explicitly
    optional input-dependent stages (for example, offline hash auditing with
    no supplied inventory) and narrowly validated reusable partials may
    continue with an explicit risk mark,
  * no exception, timeout, "not configured" or "no input" evidence,
  * declared artifacts exist, are valid JSON, carry the right scan_id/stage_id,
    were written by THIS attempt (not stale) and are not entirely empty,
  * metrics are consistent (targets tested == targets total, nothing skipped,
    and no unexplained error/timeout counters; Stage 17 may retain low-ratio
    read-only transport errors as explicit evidence notes),
  * the stage log and coverage tracker recorded no errors, failed requests
    or skipped checks for this stage, except for the authenticated-identities
    coverage note in a verified anonymous-only authentication run.

If a stage is not 100%, the pipeline normally stops there. Automatic
continuation exceptions are narrowly validated reusable partials: browser
capture, bounded directory discovery, and TLS checks where responsive origins
completed and only transport-unreachable origins remain. Each remains PARTIAL,
is recorded as CONTINUED_WITH_RISK, and prevents a 100% final verdict. All other
partial stages remain blocking.
"""
from __future__ import annotations

import dataclasses
import importlib
import inspect
import json
import os
import re
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from .diagnostics import diagnose, last_exception_line, text_signals, traceback_location

BLOCKER, WARNING, NOTE = "BLOCKER", "WARNING", "NOTE"
EXIT_STRICT_BLOCKED = 4
_ENVELOPE = {"schema_version", "scan_id", "stage_id"}
_BAD_METRIC = re.compile(r"(error|fail|timeout|timed_out|skipp|unavailable|not_configured|missing|denied|refused|"
                         r"blocked|degraded|fallback|retries_exhausted)", re.I)
_OK_METRIC = re.compile(r"(success|ok|passed|completed|total_requests)", re.I)


class StrictHalt(KeyboardInterrupt):
    """Raised to stop the pipeline cleanly (the orchestrator already handles KeyboardInterrupt)."""


@dataclasses.dataclass
class Issue:
    severity: str
    code: str
    message: str
    cause: str = ""
    fix: str = ""
    evidence: str = ""
    location: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


# --------------------------------------------------------------------------- #
# Terminal helpers
# --------------------------------------------------------------------------- #
class _Tty:
    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stdout
        self.color = bool(getattr(self.stream, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR")

    def c(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    red = lambda self, t: self.c(t, "1;31")      # noqa: E731
    green = lambda self, t: self.c(t, "1;32")    # noqa: E731
    yellow = lambda self, t: self.c(t, "1;33")   # noqa: E731
    cyan = lambda self, t: self.c(t, "1;36")     # noqa: E731
    dim = lambda self, t: self.c(t, "2")         # noqa: E731

    def out(self, text: str = "") -> None:
        print(text, file=self.stream, flush=True)


def _read_new(path: Path, offset: int) -> str:
    try:
        with path.open("rb") as stream:
            stream.seek(offset)
            return stream.read(400_000).decode("utf-8", "replace")
    except OSError:
        return ""


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _is_empty(value: Any) -> bool:
    return value in (None, "", 0, False) or (isinstance(value, (list, dict, tuple, set)) and not value)


_REUSABLE_BROWSER_FAILURE_CLASSES = frozenset({
    "CONNECTIVITY_OR_NAVIGATION_TIMEOUT",
    "CONNECTION_REFUSED",
    "CONNECTION_CLOSED",
    "DNS_FAILURE",
    "EMPTY_RESPONSE",
    "NETWORK_CHANGED",
})


def _is_reusable_browser_partial(workspace, stage_id: str, result, status: str, metrics: dict[str, Any]) -> bool:
    """Permit only useful browser partial evidence to flow downstream; never call it success."""
    if stage_id != "browser_capture" or status != "PARTIAL" or not bool(getattr(result, "reusable_partial", False)):
        return False
    try:
        if int(metrics.get("targets_tested", 0) or 0) <= 0:
            return False
        if (
            int(metrics.get("network_exchanges", 0) or 0) <= 0
            and int(metrics.get("katana_endpoints_added", 0) or 0) <= 0
        ):
            return False
        errors = workspace.read_json("browser/crawl_routes.json").get("navigation_errors", [])
        if not isinstance(errors, list):
            return False
        if not errors:
            return True
        for failure in errors:
            if not isinstance(failure, dict):
                return False
            category = str(failure.get("failure_class") or "")
            if category not in _REUSABLE_BROWSER_FAILURE_CLASSES:
                return False
            if category == "CONNECTIVITY_OR_NAVIGATION_TIMEOUT":
                message = str(failure.get("error", "")).lower()
                if "timeout" not in message:
                    return False
        return True
    except (OSError, TypeError, ValueError, AttributeError):
        return False



def _is_reusable_tls_partial(workspace, stage_id: str, result, status: str, metrics: dict[str, Any]) -> bool:
    """Allow responsive-origin TLS evidence downstream when only origins timed out."""
    if (
        stage_id != "online_security_checks"
        or status != "PARTIAL"
        or not bool(getattr(result, "reusable_partial", False))
        or not bool(metrics.get("transport_only_partial"))
    ):
        return False
    try:
        total = int(metrics.get("targets_total", 0) or 0)
        tested = int(metrics.get("targets_tested", 0) or 0)
        skipped = int(metrics.get("targets_skipped", 0) or 0)
        failures = int(metrics.get("handshake_failures", 0) or 0)
        if total <= 0 or tested <= 0 or skipped <= 0 or skipped != failures or tested + skipped != total:
            return False
        payload = workspace.read_json("analysis/tls_posture.json")
        rows = payload.get("results", [])
        if not isinstance(rows, list) or len(rows) != total:
            return False
        failed_rows = [row for row in rows if isinstance(row, dict) and row.get("certificate_valid") is None]
        successful_rows = [row for row in rows if isinstance(row, dict) and row.get("certificate_valid") is not None]
        if len(failed_rows) != skipped or len(successful_rows) != tested:
            return False
        return all(
            str(row.get("certificate_error", "")).startswith((
                "Connection timed out:",
                "TLS connection could not be completed:",
            ))
            for row in failed_rows
        )
    except (OSError, TypeError, ValueError, AttributeError):
        return False

def _is_reusable_authz_partial(workspace, stage_id: str, result, status: str, metrics: dict[str, Any]) -> bool:
    """Allow a fully processed, bounded IDOR sample downstream without claiming full coverage."""
    if (
        stage_id != "authorization_idor"
        or status != "PARTIAL"
        or not bool(getattr(result, "reusable_partial", False))
    ):
        return False
    try:
        total = int(metrics.get("targets_total", 0) or 0)
        tested = int(metrics.get("targets_tested", 0) or 0)
        skipped = int(metrics.get("targets_skipped", 0) or 0)
        cap_skipped = int(metrics.get("candidate_cap_skipped", 0) or 0)
        selected = int(metrics.get("candidate_cap_selected", 0) or 0)
        if (
            total <= 0
            or tested <= 0
            or cap_skipped <= 0
            or selected <= 0
            or tested != selected
            or total != selected + cap_skipped
            or skipped != cap_skipped
            or int(metrics.get("request_errors", 0) or 0) > 0
            or bool(metrics.get("deadline_hit"))
            or bool(metrics.get("budget_exhausted"))
            or int(metrics.get("graphql_cap_skipped", 0) or 0) > 0
            or bool(metrics.get("graphql_runtime_failure"))
        ):
            return False
        payload = workspace.read_json("analysis/authorization_matrix.json")
        summary = payload.get("summary", {})
        return (
            payload.get("stage_id") == stage_id
            and isinstance(payload.get("tests"), list)
            and isinstance(payload.get("findings"), list)
            and int(summary.get("candidates_total", 0) or 0) == total
            and int(summary.get("candidate_cap_skipped", 0) or 0) == cap_skipped
            and int(summary.get("endpoints_tested", 0) or 0) == tested
        )
    except (OSError, TypeError, ValueError, AttributeError):
        return False


def _is_reusable_directory_partial(workspace, stage_id: str, result, status: str, metrics: dict[str, Any]) -> bool:
    """Allow bounded host-isolated directory partials downstream without calling them complete."""
    if stage_id != "directory_discovery" or status != "PARTIAL" or not bool(getattr(result, "reusable_partial", False)):
        return False
    try:
        payload = workspace.read_json("discovery/directories.json")
        failures = payload.get("host_failures", [])
        tested = int(metrics.get("targets_tested", 0) or 0)
        if payload.get("bounded_partial") is not True or not isinstance(failures, list) or not failures:
            return False
        if tested <= 0 or int(payload.get("targets_tested", 0) or 0) != tested:
            return False
        if any(not isinstance(item, dict) or item.get("reason") != "consecutive_transport_failures" for item in failures):
            return False
        threshold = int(payload.get("host_failure_threshold", 0) or 0)
        if threshold < 1 or any(int(item.get("failure_count", 0) or 0) != threshold for item in failures):
            return False
        if int(metrics.get("host_failures", 0) or 0) != len(failures):
            return False
        if int(metrics.get("request_failures", 0) or 0) < len(failures) * threshold:
            return False
        return True
    except (OSError, TypeError, ValueError, AttributeError):
        return False


def _is_reusable_api_js_partial(workspace, stage_id: str, result, status: str, metrics: dict[str, Any]) -> bool:
    """Allow only complete core API/JS evidence through when Arjun's optional pass timed out."""
    if (
        stage_id != "api_js_intelligence"
        or status != "PARTIAL"
        or not bool(getattr(result, "reusable_partial", False))
        or str(metrics.get("arjun_status", "")).lower() != "partial"
    ):
        return False
    try:
        api = workspace.read_json("analysis/api_catalog.json")
        js = workspace.read_json("analysis/javascript_intel.json")
        contribution = workspace.read_json("inventory/contributions/api_js_intelligence.json")

        scan_id = str(api.get("scan_id") or "")
        if not scan_id or any(
            payload.get("scan_id") != scan_id or payload.get("stage_id") != stage_id
            for payload in (api, js, contribution)
        ):
            return False
        if not isinstance(api.get("operations"), list) or not isinstance(js.get("bundles"), list):
            return False
        if not isinstance(contribution.get("endpoints"), list):
            return False
        if not (api.get("operations") or js.get("bundles")) or not contribution.get("endpoints"):
            return False

        # Core API/JS discovery must be complete. Only Arjun enrichment may be partial.
        if (
            api.get("budget_exhausted") is True
            or api.get("deadline_hit") is True
            or api.get("inventory_cap_hit") is True
            or int(api.get("oversize_skipped", 0) or 0) > 0
            or bool(api.get("input_truncations"))
        ):
            return False

        discovery = api.get("parameter_discovery")
        if not isinstance(discovery, dict) or discovery.get("status") != "partial":
            return False
        failures = discovery.get("failures", [])
        deferred = discovery.get("deferred_targets", [])
        approvals = discovery.get("pending_approvals", [])
        if not isinstance(failures, list) or not isinstance(deferred, list) or not isinstance(approvals, list):
            return False
        if approvals or not (failures or deferred):
            return False
        if any(
            not isinstance(item, dict)
            or item.get("category") not in {"timeout", "partial", "failed", "budget"}
            for item in failures
        ):
            return False
        if any(
            not isinstance(item, dict)
            or not str(item.get("reason", "")).startswith("Deferred:")
            for item in deferred
        ):
            return False

        tested = int(discovery.get("targets_tested", 0) or 0)
        considered = int(discovery.get("targets_considered", 0) or 0)
        accounted = tested + len(failures) + len(deferred)
        if considered <= 0 or accounted != considered:
            return False
        if int(metrics.get("arjun_targets_total", -1)) != considered:
            return False
        if int(metrics.get("arjun_targets_tested", -1)) != tested:
            return False
        if int(metrics.get("arjun_failures", -1)) != len(failures):
            return False
        if int(metrics.get("arjun_targets_deferred", -1)) != len(deferred):
            return False
        if int(metrics.get("arjun_targets_accounted", -1)) != accounted:
            return False
        return True
    except (OSError, TypeError, ValueError, AttributeError):
        return False


def _origin_of(url: Any) -> str:
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(str(url or "").strip())
        host = (parts.hostname or "").lower().rstrip(".")
        if parts.scheme.lower() not in {"http", "https"} or not host:
            return ""
        default = 443 if parts.scheme.lower() == "https" else 80
        netloc = host if parts.port in (None, default) else f"{host}:{parts.port}"
        return f"{parts.scheme.lower()}://{netloc}"
    except ValueError:
        return ""


def _known_unreachable_origins(workspace, stage_id: str) -> set[str]:
    """Origins a stage itself recorded as unreachable coverage gaps (in its own artifact)."""
    try:
        if stage_id == "browser_capture":
            payload = workspace.read_json("browser/crawl_routes.json")
            return {o for e in payload.get("unreachable_origins") or []
                    if isinstance(e, dict) and (o := _origin_of(e.get("origin")))}
        artifact = {"security_review": "analysis/security_headers.json",
                    "network_packet_analysis": "analysis/network_packet_analysis.json"}.get(stage_id)
        if artifact:
            payload = workspace.read_json(artifact)
            return {o for e in payload.get("unreachable_targets") or []
                    if isinstance(e, dict) and (o := _origin_of(e.get("url")))}
    except Exception:  # noqa: BLE001 - missing artifact just means no known gaps
        return set()
    return set()


_UNREACHABLE_WHERE = {
    "browser_capture": "browser/crawl_routes.json (unreachable_origins)",
    "security_review": "analysis/security_headers.json (unreachable_targets)",
    "network_packet_analysis": "analysis/network_packet_analysis.json (unreachable_targets)",
}


def failures_are_known_unreachable(failures: list[dict[str, Any]], origins: set[str]) -> bool:
    """True when every failed request belongs to an origin already recorded as unreachable."""
    return bool(failures) and bool(origins) and all(
        _origin_of(f.get("url")) in origins for f in failures)


# --------------------------------------------------------------------------- #
# Stage evaluation (pure logic: easy to test)
# --------------------------------------------------------------------------- #
def evaluate_stage(*, workspace, stage_def, result, started_wall: float, log_offset: int,
                   coverage_before: dict[str, Any], coverage_after: dict[str, Any],
                   project_root: Path, raised: str = "") -> list[Issue]:
    """Return every reason this stage is NOT 100% complete (empty list == verified 100%)."""
    issues: list[Issue] = []
    stage_id = stage_def.stage_id
    status = str(getattr(getattr(result, "status", None), "value", getattr(result, "status", "")) or "").upper()
    summary = str(getattr(result, "summary", "") or "")
    error = str(getattr(result, "error", "") or "")
    metrics = getattr(result, "metrics", None) or {}
    blob = "\n".join(x for x in (raised, error, summary) if x)
    reusable_browser_partial = _is_reusable_browser_partial(workspace, stage_id, result, status, metrics)
    reusable_directory_partial = _is_reusable_directory_partial(workspace, stage_id, result, status, metrics)
    reusable_tls_partial = _is_reusable_tls_partial(workspace, stage_id, result, status, metrics)
    reusable_authz_partial = _is_reusable_authz_partial(workspace, stage_id, result, status, metrics)
    reusable_api_js_partial = _is_reusable_api_js_partial(workspace, stage_id, result, status, metrics)
    # Operator deliberately turned the stage off in settings (e.g. nuclei.enabled: false).
    deliberately_disabled = (
        status == "SUCCESS" and stage_id == "nuclei_assessment"
        and summary.strip().startswith("Nuclei turned off by configuration")
    )
    if deliberately_disabled:
        issues.append(Issue(NOTE, "STAGE_DISABLED_BY_CONFIG",
                            "Nuclei was deliberately turned off (nuclei.enabled: false). No template scan ran, so "
                            "downstream stages receive zero Nuclei findings. Set nuclei.enabled: true for a real scan.",
                            evidence=summary))

    def add(severity, code, message, evidence="", cause="", fix="", location=None):
        found = diagnose(evidence or blob)
        if found and not cause:
            cause, fix = found[0]["cause"], found[0]["fix"]
        issues.append(Issue(severity, code, message, cause, fix, (evidence or "")[:2500],
                            location or traceback_location(evidence or blob, project_root)))

    # 1. Self-reported status ------------------------------------------------
    if result is None or not hasattr(result, "status"):
        add(BLOCKER, "INVALID_RESULT", "Stage did not return a StageResult.", raised or repr(result),
            "The runner crashed or returned the wrong type.", "Make the runner return StageResult(...) on every code path.")
        return issues
    if raised:
        add(BLOCKER, "UNHANDLED_EXCEPTION", f"Stage crashed: {last_exception_line(raised) or 'exception raised'}", raised)
    if status == "FAILED":
        add(BLOCKER, "STAGE_FAILED", "Stage reported FAILED.", error or summary or "(no error text recorded)")
    elif (status == "SKIPPED" and stage_id == "credential_security_audit"
          and str(metrics.get("input_state", "")) == "hash_inventory_absent" and not raised):
        # This is an optional offline audit: without an operator-approved hash
        # inventory there is no authorized input to process. Continue explicitly
        # with risk; do not claim credential-audit coverage.
        issues.append(Issue(
            NOTE, "STAGE_NOT_APPLICABLE_NO_INPUT",
            "Offline credential security audit was skipped because no approved hash inventory was supplied. No hashes were audited and no credential-audit coverage is claimed.",
            evidence=summary or "approved_hash_inventory_path and hash_inventory_path are unset",
        ))
    elif (status == "SKIPPED" and stage_id == "network_packet_analysis"
          and summary.strip().startswith("No PCAP supplied") and not raised):
        # Input-driven stage with no input configured: not applicable, disclosed, never claimed as 100%.
        issues.append(Issue(NOTE, "STAGE_NOT_APPLICABLE_NO_INPUT",
                            f"Packet analysis did not run: {summary.strip()}. RIFTAVYR tries automatic capture and a "
                            "rootless wire-metadata fallback; both produced nothing. Check packet_capture settings, "
                            "or set supplied_pcap_path to a project-local .pcap/.pcapng.",
                            evidence=summary))
    elif (
        status == "SKIPPED"
        and stage_id == "authorization_idor"
        and str(metrics.get("skip_reason_code", "")) == "AUTH_IDENTITIES_UNAVAILABLE"
    ):
        issues.append(Issue(
            NOTE,
            "STAGE_SKIPPED_MISSING_CREDENTIALS",
            "Multi-identity authorization/IDOR checks were skipped because fewer than two authenticated identities are available. This is an optional credential-dependent capability; no IDOR coverage is claimed.",
            evidence=summary or error or "(no skip reason recorded)",
        ))
    elif (
        status == "SKIPPED"
        and stage_id == "auth_session_lifecycle"
        and not raised
        and "no authenticated identities configured" in f"{summary}\n{error}".lower()
    ):
        # No auth profile configured: anonymous-only run. Not a blocker, so the
        # watcher continues automatically to the next stage (no [r]/[a]/[q] prompt).
        issues.append(Issue(
            NOTE,
            "STAGE_SKIPPED_MISSING_CREDENTIALS",
            "Authentication lifecycle checks were skipped because no authenticated identities are configured. Anonymous coverage completed; no authenticated-session coverage is claimed.",
            evidence=summary or error or "(no skip reason recorded)",
        ))
    elif status == "SKIPPED":
        add(BLOCKER, "STAGE_SKIPPED", "Stage was SKIPPED - the work was NOT done.",
            summary or error or "(no skip reason recorded)")
        if not issues[-1].fix:
            issues[-1].fix = "Remove the reason it was skipped (see cause), then retry. A skipped stage is never counted as complete."
    elif status == "PARTIAL":
        if reusable_browser_partial:
            add(NOTE, "STAGE_PARTIAL_REUSABLE",
                "Browser capture is partial but contains reusable evidence; downstream stages may continue.",
                summary or error or "(no partial reason recorded)",
                "One or more bounded navigation/origin timeouts or connectivity gaps occurred after in-scope pages and network evidence were captured.",
                "Investigate the unavailable/slow URLs separately. This stage remains PARTIAL and is not 100% verified.")
        elif reusable_directory_partial:
            add(NOTE, "STAGE_PARTIAL_REUSABLE",
                "Directory discovery isolated an unresponsive host, preserved findings, and completed bounded checks on other hosts; downstream stages may continue.",
                summary or error or "(no partial reason recorded)",
                "A host circuit breaker stopped repeated transport timeouts without consuming the remaining stage budget.",
                "Investigate the isolated host separately. This stage remains PARTIAL and is not 100% verified.")
        elif reusable_tls_partial:
            add(NOTE, "STAGE_PARTIAL_REUSABLE",
                "TLS posture checks completed for responsive HTTPS origins; only transport-unreachable origins remain unverified. Downstream stages may continue with this coverage gap recorded.",
                summary or error or "(no partial reason recorded)",
                "One or more origins did not complete a TLS handshake within the configured timeout; successful origin results and findings are retained.",
                "Investigate the unavailable origins separately. This stage remains PARTIAL and is not 100% verified.")
        elif reusable_api_js_partial:
            add(NOTE, "STAGE_PARTIAL_REUSABLE",
                "Core API/JavaScript discovery is complete; only optional Arjun parameter enrichment has bounded timeout/deadline gaps. Downstream stages may continue with this limitation recorded.",
                summary or error or "(no partial reason recorded)",
                "Arjun is supplementary enrichment; its timeouts/deferred targets do not invalidate the independently completed API catalog, JavaScript bundles, or endpoint inventory.",
                "Review the Arjun timeout/deferred-target records separately. This stage remains PARTIAL and is not 100% verified.")
        elif reusable_authz_partial:
            add(NOTE, "STAGE_PARTIAL_REUSABLE",
                "Authorization/IDOR checks completed for the configured endpoint sample; remaining candidates exceeded the explicit endpoint cap. Downstream stages may continue with the sample limitation recorded.",
                summary or error or "(no partial reason recorded)",
                "The selected endpoint sample was fully evaluated without request, runtime, or resource-budget failures; unselected candidates remain untested.",
                "Increase deep_checks.max_authz_endpoints only if the larger review is operationally acceptable. This stage remains PARTIAL and is not 100% verified.")
        else:
            add(BLOCKER, "STAGE_PARTIAL", "Stage finished only PARTIALLY (not 100%).", summary or error or "(no partial reason recorded)")
            if not issues[-1].fix:
                issues[-1].fix = "Read the reason above; supply the missing tool/input/credential so the stage can finish fully."
    elif status != "SUCCESS":
        add(BLOCKER, "UNKNOWN_STATUS", f"Unrecognized stage status {status!r}.", summary or error)

    if stage_id == "network_packet_analysis" and status == "SUCCESS" and not raised:
        try:
            mode = str(workspace.read_json("analysis/network_packet_analysis.json").get("mode", ""))
        except Exception:  # noqa: BLE001
            mode = ""
        if mode == "wire_metadata":
            issues.append(Issue(NOTE, "STAGE_REDUCED_EVIDENCE_MODE",
                                "Wire-level metadata (TCP/TLS/HTTP) was collected, not a raw packet capture. Grant capture "
                                "rights (wireshark group, or packet_capture.allow_sudo with passwordless sudo) for full 100%.",
                                evidence=summary))

    # 2. Metrics honesty ----------------------------------------------------
    def num(key):
        try:
            return int(metrics.get(key, 0) or 0)
        except (TypeError, ValueError):
            return 0
    total, tested, skipped = num("targets_total"), num("targets_tested"), num("targets_skipped")
    if status == "SUCCESS":
        if total > 0 and tested == 0:
            add(BLOCKER, "FAKE_SUCCESS_NOTHING_TESTED",
                f"Marked SUCCESS but 0 of {total} targets were tested.", json.dumps(metrics, default=str)[:800],
                "Stage claims success without doing any work.", "Find why no target was tested (no input, scope block, crash) and fix it.")
        elif total > 0 and tested < total:
            add(BLOCKER, "FAKE_SUCCESS_INCOMPLETE",
                f"Marked SUCCESS but only {tested}/{total} targets were tested.", json.dumps(metrics, default=str)[:800],
                "Coverage is incomplete although status says SUCCESS.", "Fix whatever stopped the remaining targets, or lower the target list honestly.")
    if skipped > 0:
        if reusable_tls_partial:
            issues.append(Issue(
                NOTE, "TARGETS_SKIPPED",
                f"{skipped} HTTPS origin(s) did not complete a TLS handshake; responsive origins were inspected.",
                evidence=json.dumps(metrics, default=str)[:800],
            ))
        elif reusable_browser_partial:
            issues.append(Issue(
                NOTE, "TARGETS_SKIPPED",
                f"{skipped} target(s) were not visited within this bounded browser capture.",
                evidence=json.dumps(metrics, default=str)[:800],
            ))
        elif reusable_authz_partial:
            issues.append(Issue(
                NOTE, "TARGETS_SKIPPED",
                f"{skipped} authorization endpoint candidate(s) were outside the configured review sample; the selected sample was fully processed.",
                evidence=json.dumps(metrics, default=str)[:800],
            ))
        else:
            add(WARNING, "TARGETS_SKIPPED", f"{skipped} target(s) were skipped inside this stage.", json.dumps(metrics, default=str)[:800],
                "Some inputs were not processed.", "Check the stage log for the per-target skip reason and remove it.")
    for key, value in metrics.items():
        if _BAD_METRIC.search(str(key)) and not _OK_METRIC.search(str(key)):
            if isinstance(value, str):
                text = value.strip()
                try:
                    bad = float(text) > 0
                except ValueError:
                    bad = bool(text)
            else:
                bad = (isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0) or \
                      (isinstance(value, (list, dict)) and len(value) > 0) or value is True
            if bad and key not in {"targets_skipped"}:
                if stage_id == "authorization_idor" and reusable_authz_partial and key == "candidate_cap_skipped":
                    issues.append(Issue(
                        NOTE, "AUTHZ_ENDPOINT_SAMPLE_LIMIT",
                        f"{value} eligible authorization endpoint(s) were outside the configured endpoint sample; selected endpoints were fully evaluated.",
                        evidence=f"{key}={value!r}",
                    ))
                elif stage_id == "online_security_checks" and reusable_tls_partial and key == "handshake_failures":
                    issues.append(Issue(
                        NOTE, "TLS_HANDSHAKE_COVERAGE_GAP",
                        f"{value} HTTPS origin(s) did not complete a TLS handshake; responsive-origin checks remain usable.",
                        evidence=f"{key}={value!r}",
                    ))
                elif stage_id == "business_logic_checks" and key == "request_errors" and status == "SUCCESS":
                    issues.append(Issue(
                        NOTE, "BUSINESS_LOGIC_REQUEST_ERRORS",
                        f"{value} read-only business-logic request(s) failed; successful responses and other checks were retained.",
                        evidence="See analysis/business_logic.json: request_error_details for endpoint, probe, and exception details.",
                    ))
                elif stage_id == "domain_enumeration" and key == "enumeration_tools_optional_failed":
                    # Optional enumerators enrich discovery but are not required
                    # for the stage's baseline completeness. Their failures must
                    # remain visible without being promoted to WARNING, because
                    # strict mode intentionally blocks on every WARNING.
                    failed_names = (
                        ", ".join(str(name) for name in value)
                        if isinstance(value, (list, tuple, set))
                        else str(value)
                    )
                    issues.append(Issue(
                        NOTE, "OPTIONAL_ENUMERATOR_ENRICHMENT_GAP",
                        f"Optional domain enumerator(s) failed: {failed_names}. Required enumeration results remain independently evaluated.",
                        evidence=f"{key}={value!r}",
                    ))
                elif stage_id == "security_review" and key == "cms_optional_failures":
                    issues.append(Issue(
                        NOTE, "OPTIONAL_CMS_ENRICHMENT_GAP",
                        f"{value} optional CMS/server enrichment operation(s) failed; core header/CORS review remains independently evaluated.",
                        evidence="See analysis/cms_server_scan.json for each tool's status and reason.",
                    ))
                elif stage_id == "api_js_intelligence" and key in {"bundle_request_failures", "bundle_http_errors"} and num("bundle_targets_analyzed") > 0:
                    issues.append(Issue(
                        NOTE, "OPTIONAL_JS_BUNDLE_FETCH_GAP",
                        f"Metric '{key}={value}' occurred while fetching optional JS bundles; analyzed bundles and API catalog remain complete.",
                        evidence=f"{key}={value!r}",
                    ))
                elif reusable_api_js_partial and key == "arjun_failures":
                    issues.append(Issue(
                        NOTE, "OPTIONAL_ARJUN_ENRICHMENT_GAP",
                        f"Metric '{key}={value}' occurred during API/JS enrichment; core API/JavaScript evidence remains reusable.",
                        evidence=f"{key}={value!r}",
                    ))
                elif reusable_browser_partial and key in {"budget_blocked_requests", "identities_skipped"}:
                    issues.append(Issue(
                        NOTE, "BOUNDED_BROWSER_CAPTURE_GAP",
                        f"Metric '{key}={value!r}' occurred during bounded browser capture; captured evidence remains reusable.",
                        evidence=f"{key}={value!r}",
                    ))
                else:
                    add(WARNING, "BAD_METRIC", f"Metric '{key}' reports a problem: {str(value)[:200]}", f"{key}={value!r}")

    if (
        stage_id == "security_review"
        and bool(metrics.get("endpoint_review_limit_applied"))
    ):
        issues.append(Issue(
            NOTE, "ENDPOINT_REVIEW_SAMPLE_LIMIT",
            "The configured Stage 12 endpoint-review limit was applied; SUCCESS covers the selected review set, not every discovered candidate.",
            evidence=(
                f"Reviewed {num('endpoint_candidates_reviewed')} of "
                f"{num('endpoint_candidates_total')} discovered candidates. "
                "Increase limits.max_header_review_endpoints to expand coverage."
            ),
        ))

    # 3. Wording that admits incomplete work although status looks fine -------
    if status == "SUCCESS" and not deliberately_disabled:
        for label, snippet in text_signals(f"{summary}\n{error}"):
            add(WARNING, "SUCCESS_BUT_ADMITS_PROBLEM", f"Marked SUCCESS but its own text mentions: {label}.", snippet)

    # 4. Artifact verification ---------------------------------------------
    from security_analyzer.core.stage_registry import validate_stage_artifacts
    if status in {"SUCCESS", "PARTIAL"}:
        for spec in stage_def.artifacts:
            path_label = spec.relative_path
            try:
                path = workspace.resolve_path(spec.relative_path)
                validate_stage_artifacts(workspace, dataclasses.replace(stage_def, artifacts=(spec,)))
                if path.stat().st_mtime < started_wall - 1.0:
                    add(BLOCKER, "STALE_ARTIFACT", f"{path_label} was NOT written by this run (older than the stage start).",
                        f"mtime={datetime.fromtimestamp(path.stat().st_mtime).isoformat()} < start={datetime.fromtimestamp(started_wall).isoformat()}",
                        "An old file from a previous scan is hiding the fact that this stage wrote nothing.",
                        "Make the stage write its artifact on every run (write_json_atomic).")
                    continue
                payload = workspace.read_json(spec.relative_path)
                content = [k for k in spec.required_keys if k not in _ENVELOPE]
                if content and not deliberately_disabled and all(_is_empty(payload.get(k)) for k in content):
                    add(WARNING, "EMPTY_ARTIFACT",
                        f"{path_label} is valid but every content field is empty ({', '.join(content)}).",
                        json.dumps({k: payload.get(k) for k in content}, default=str)[:600],
                        "The stage produced an envelope with no data - it may not have really worked.",
                        "Check upstream input/tool output. If an empty result is genuinely correct for this target, accept the step.")
            except Exception as exc:  # noqa: BLE001 - every artifact problem must be reported, not raised
                add(BLOCKER, "ARTIFACT_INVALID", f"Required artifact problem: {path_label}", f"{type(exc).__name__}: {exc}",
                    "The stage did not produce a valid, complete output file.",
                    f"Make the stage write {path_label} with keys {list(spec.required_keys)} and the correct scan_id/stage_id.")
    elif not stage_def.artifacts:
        pass

    # 5. Stage log written during this attempt ---------------------------------
    try:
        log_text = _read_new(workspace.resolve_path(f"logs/stage_{stage_id}.jsonl"), log_offset)
    except Exception:  # noqa: BLE001
        log_text = ""
    if log_text:
        bad_lines = [ln for ln in log_text.splitlines()
                     if re.search(r"UNHANDLED EXCEPTION|Traceback|\bERROR\b|\bCRITICAL\b|timed out|TimeoutError", ln)]
        if bad_lines and not raised:
            add(WARNING if status == "SUCCESS" else NOTE, "ERRORS_IN_STAGE_LOG",
                f"{len(bad_lines)} error line(s) in logs/stage_{stage_id}.jsonl during this run.", "\n".join(bad_lines[:6])[:2000])

    # 6. Coverage tracker deltas ---------------------------------------------
    def rows(snapshot, key):
        return [r for r in snapshot.get(key, []) if isinstance(r, dict) and r.get("stage_id") == stage_id]
    new_skipped = rows(coverage_after, "skipped_checks")[len(rows(coverage_before, "skipped_checks")):]
    anonymous_only_auth = False
    if stage_id == "auth_session_lifecycle":
        try:
            auth_payload = workspace.read_json("analysis/auth_sessions.json")
            auth_records = auth_payload.get("records", [])
            anonymous_only_auth = (
                auth_payload.get("stage_id") == stage_id
                and int(auth_payload.get("authenticated_identities", -1)) == 0
                and isinstance(auth_records, list)
                and bool(auth_records)
                and all(
                    isinstance(record, dict)
                    and isinstance(record.get("identity"), dict)
                    and str(record["identity"].get("auth_method", "")).lower() == "anonymous"
                    for record in auth_records
                )
            )
        except (OSError, TypeError, ValueError, AttributeError):
            anonymous_only_auth = False
    for row in new_skipped[:10]:
        check_name = str(row.get("check_name", "unnamed"))
        reason = str(row.get("reason", "no reason recorded"))
        if stage_id == "authorization_idor" and reusable_authz_partial and check_name == "max_authz_endpoints":
            issues.append(Issue(
                NOTE, "AUTHZ_ENDPOINT_SAMPLE_LIMIT",
                "The configured authorization endpoint cap was reached; the selected sample was completed and remaining candidates are explicitly untested.",
                evidence=reason[:2500],
            ))
            continue
        if stage_id == "online_security_checks" and reusable_tls_partial and check_name == "tls_handshake":
            issues.append(Issue(
                NOTE, "TLS_ORIGIN_UNREACHABLE",
                "A TLS handshake could not be completed for an origin; its result remains explicitly unverified.",
                evidence=reason[:2500],
            ))
            continue
        if stage_id == "online_security_checks" and check_name == "tls_legacy_probe":
            issues.append(Issue(
                NOTE, "TLS_LEGACY_PROBE_UNAVAILABLE",
                "The optional legacy-protocol probe was unavailable in the local OpenSSL/network environment; primary TLS results are retained.",
                evidence=reason[:2500],
            ))
            continue
        if anonymous_only_auth and check_name == "authenticated_identities":
            issues.append(Issue(
                NOTE,
                "EXPECTED_ANONYMOUS_ONLY_SKIP",
                "Authenticated checks skipped because no authentication profile was configured; anonymous coverage completed.",
                evidence=reason[:2500],
            ))
            continue
        if (
            stage_id == "browser_capture"
            and check_name in {
                "browser_target_url", "browser_redirect_url",
                "browser_websocket_url", "browser_ws_message_url",
            }
            and "outside the assessment target" in reason.lower()
        ):
            issues.append(Issue(
                NOTE, "OUT_OF_SCOPE_HOST_CAPTURED",
                f"Out-of-scope host observed and recorded, not probed: {check_name}.",
                evidence=reason,
                fix="See browser/out_of_scope_observed.json for every host, URL and reason captured.",
            ))
            continue
        add(WARNING, "SKIPPED_CHECK", f"Check skipped: {check_name}", reason,
            "A check inside this stage was deliberately not executed.", "Remove the reason shown (install tool / configure / supply input) and retry.")
    new_fail = rows(coverage_after, "request_failures")[len(rows(coverage_before, "request_failures")):]
    if new_fail:
        sample = "\n".join(f"{r.get('url')}: {r.get('error')}" for r in new_fail[:6])
        if reusable_browser_partial and all(
            any(cat in str(row.get("error", "")) for cat in _REUSABLE_BROWSER_FAILURE_CLASSES)
            for row in new_fail
        ):
            issues.append(Issue(NOTE, "EXPECTED_PARTIAL_NAVIGATION_TIMEOUT",
                                f"{len(new_fail)} bounded navigation timeout or connectivity failure(s) occurred; captured browser evidence is retained for downstream stages.",
                                evidence=sample[:2500]))
        elif status in {"SUCCESS", "PARTIAL"} and failures_are_known_unreachable(
                new_fail, _known_unreachable_origins(workspace, stage_id)):
            issues.append(Issue(NOTE, "UNREACHABLE_ORIGIN_COVERAGE_GAP",
                                "Origin(s) did not respond; recorded in "
                                f"{_UNREACHABLE_WHERE.get(stage_id, 'the stage artifact')} as a coverage gap. "
                                "Every reachable target was processed.",
                                evidence=sample[:2500]))
        elif reusable_directory_partial:
            issues.append(Issue(NOTE, "EXPECTED_PARTIAL_HOST_ISOLATION",
                                "Transport failures opened a host circuit breaker; findings from responsive hosts are retained.",
                                evidence=sample[:2500]))
        elif stage_id == "business_logic_checks" and status == "SUCCESS":
            issues.append(Issue(
                NOTE, "BUSINESS_LOGIC_TRANSPORT_ERRORS",
                f"{len(new_fail)} read-only business-logic request(s) failed; successful checks were retained.",
                evidence=sample[:2500],
            ))
        else:
            add(WARNING, "REQUEST_FAILURES", f"{len(new_fail)} request(s) failed during this stage.", sample)
    new_scope = rows(coverage_after, "out_of_scope_blocks")[len(rows(coverage_before, "out_of_scope_blocks")):]
    if new_scope:
        issues.append(Issue(NOTE, "SCOPE_BLOCKS", f"{len(new_scope)} request(s) were blocked by the scope engine (expected enforcement).",
                            evidence="\n".join(f"{r.get('url')}: {r.get('reason')}" for r in new_scope[:4])))
    return issues


# --------------------------------------------------------------------------- #
# The watcher
# --------------------------------------------------------------------------- #
class StageWatcher:
    def __init__(self, orchestrator, *, interactive: bool | None = None, level: str = "strict",
                 project_root: Path | None = None, stream=None, announce=None) -> None:
        self.orch = orchestrator
        self.announce = announce
        self.level = level if level in {"strict", "standard"} else "strict"
        self.interactive = (sys.stdin.isatty() and sys.stdout.isatty()) if interactive is None else interactive
        self.root = Path(project_root or Path.cwd()).resolve()
        self.tty = _Tty(stream)
        self.records: dict[str, dict[str, Any]] = {}
        self.handled: dict[str, str] = {}
        self.halted: dict[str, Any] | None = None
        self._inside: set[str] = set()
        self._audit_dir = Path(orchestrator.workspace.scan_dir) / "audit"
        self._audit_dir.mkdir(parents=True, exist_ok=True)

    # -- installation ------------------------------------------------------
    def install(self) -> "StageWatcher":
        """Wrap current and future stage runners.

        Verification remains post-hoc: a runner is evaluated after it returns,
        so this is not a watchdog for a runner that never returns.
        """
        order = self.orch.ordered_ids
        headline = "RIFTAVYR AUDIT WATCHER ACTIVE"
        scope = f"{len(order)} steps, level={self.level}"
        policy = "Unverified stages block unless a narrowly validated reusable browser partial applies."
        if self.announce is not None:
            self.announce("Audit", f"{headline} - {scope}")
            self.announce("Policy", policy)
        else:
            self.tty.out(self.tty.cyan(headline) + f" - {scope}. {policy}")
        for stage_id in order:
            runner = self.orch._runners.get(stage_id)
            if runner is not None:
                self.orch._runners[stage_id] = self._wrap(stage_id, runner)
        original_register_runner = self.orch.register_runner

        def guarded_register_runner(stage_id, runner):
            original_register_runner(stage_id, runner)
            self.orch._runners[stage_id] = self._wrap(stage_id, runner)

        self.orch.register_runner = guarded_register_runner
        original = self.orch._record_stage_state

        def guarded_record(**kwargs):
            original(**kwargs)
            status = getattr(kwargs.get("status"), "value", str(kwargs.get("status")))
            stage_id = kwargs.get("stage_id")
            if self.halted or status not in {"FAILED", "SKIPPED", "PARTIAL"}:
                return
            if self.handled.get(stage_id) == status:
                return
            self.handled[stage_id] = status
            reason = kwargs.get("error") or kwargs.get("summary") or "(no reason recorded)"
            definition = self.orch.definitions[stage_id]
            issues = [Issue(BLOCKER, f"ORCHESTRATOR_{status}",
                            f"The pipeline itself recorded this step as {status} before/after the runner executed.",
                            *self._orch_cause(status, reason), evidence=str(reason)[:2000])]
            self._block(stage_id, definition, issues, retry_possible=False)

        self.orch._record_stage_state = guarded_record
        return self

    @staticmethod
    def _orch_cause(status: str, reason: str) -> tuple[str, str]:
        text = reason.lower()
        if "runner" in text and "not registered" in text:
            return ("This step has NO implementation wired into the pipeline.",
                    "Register its runner in security_analyzer/main.py::register_available_stages (or implement it).")
        if "dependen" in text or "upstream" in text or "prerequisite" in text:
            return ("An earlier step this one depends on did not complete cleanly.",
                    "Fix the earlier step first; this step is skipped automatically until its dependencies are complete.")
        if "budget" in text or "resource" in text:
            return ("The scan time/resource budget ran out.", "Raise limits.max_runtime / limits in config/settings.yaml.")
        found = diagnose(reason)
        return (found[0]["cause"], found[0]["fix"]) if found else ("See evidence.", "Open the stage log and fix the reported problem.")

    def _wrap(self, stage_id: str, runner: Callable) -> Callable:
        def watched(context, stage_def):
            current = runner
            while True:
                # A retry is a fresh attempt: let commands that already succeeded in the
                # previous attempt be replayed from the ledger instead of being refused.
                governor = getattr(context, "resource_governor", None)
                if governor is not None and hasattr(governor, "begin_stage_attempt"):
                    governor.begin_stage_attempt()
                self._inside.add(stage_id)
                self.tty.out(f"\n{self.tty.cyan('>> STEP')} {self._index(stage_id)}/{len(self.orch.ordered_ids)} "
                             f"{stage_def.title} ({stage_id}) - running ...")
                started_wall, started_mono = time.time(), time.monotonic()
                try:
                    log_offset = _size(self.orch.workspace.resolve_path(f"logs/stage_{stage_id}.jsonl"))
                except Exception:  # noqa: BLE001
                    log_offset = 0
                before = context.coverage.snapshot()
                result, raised = None, ""
                try:
                    result = current(context, stage_def)
                except StrictHalt:
                    raise
                except KeyboardInterrupt:
                    raise
                except Exception as exc:  # noqa: BLE001 - the watcher must see the real traceback
                    raised = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
                    result = _failed_result(stage_id, f"Unhandled stage exception: {type(exc).__name__}", raised)
                finally:
                    self._inside.discard(stage_id)
                elapsed = time.monotonic() - started_mono
                after = context.coverage.snapshot()
                try:
                    issues = evaluate_stage(workspace=self.orch.workspace, stage_def=stage_def, result=result,
                                            started_wall=started_wall, log_offset=log_offset, coverage_before=before,
                                            coverage_after=after, project_root=self.root, raised=raised)
                except Exception:  # noqa: BLE001 - a broken watcher must fail closed, never pass silently
                    issues = [Issue(BLOCKER, "WATCHER_ERROR", "The audit watcher itself crashed while verifying this step.",
                                    "Fail-closed: the step cannot be proven 100%.", "Fix riftavyr_audit/stage_watcher.py.",
                                    evidence=traceback.format_exc()[-1800:])]
                blocking = [i for i in issues if i.severity == BLOCKER or (self.level == "strict" and i.severity == WARNING)]
                if not blocking:
                    if any(issue.code in {
                        "STAGE_PARTIAL_REUSABLE",
                        "STAGE_NOT_APPLICABLE_NO_INPUT",
                        "STAGE_REDUCED_EVIDENCE_MODE",
                        "STAGE_SKIPPED_MISSING_CREDENTIALS",
                    } for issue in issues):
                        self._continue_with_risk(stage_id, stage_def, issues, elapsed)
                    else:
                        self._pass(stage_id, stage_def, issues, elapsed, str(getattr(result, "status", "")))
                    self.handled[stage_id] = str(getattr(getattr(result, "status", None), "value", "SUCCESS"))
                    return result
                action = self._block(stage_id, stage_def, issues, retry_possible=True, elapsed=elapsed, result=result)
                if action == "accept":
                    self.handled[stage_id] = str(getattr(getattr(result, "status", None), "value", "SUCCESS"))
                    return result
                current = self._reload(runner)  # action == "retry"
        watched.__name__ = getattr(runner, "__name__", "runner")
        watched.__module__ = getattr(runner, "__module__", __name__)
        watched.__wrapped__ = runner  # lets inspect.getsourcefile() point to the real runner source
        return watched

    # -- outcomes ----------------------------------------------------------
    def _index(self, stage_id: str) -> int:
        return self.orch.ordered_ids.index(stage_id) + 1

    def _pass(self, stage_id, stage_def, issues, elapsed, status):
        self.tty.out(self.tty.green(f"[PASS 100%] {stage_def.title}") + f"  ({elapsed:.1f}s, verified: status+artifacts+metrics+logs+coverage)")
        for i in issues:
            self.tty.out(self.tty.dim(f"    note: {i.message}"))
        self.records[stage_id] = {"verdict": "VERIFIED_100", "issues": [i.to_dict() for i in issues], "elapsed": round(elapsed, 2)}
        self._persist(stage_id, "VERIFIED_100", issues)

    def _continue_with_risk(self, stage_id, stage_def, issues, elapsed: float) -> None:
        """Continue with validated partial evidence without claiming 100% completion."""
        self.tty.out(self.tty.yellow(
            f"[CONTINUE WITH RISK] {stage_def.title} - partial evidence retained; downstream stages will run."
        ) + f"  ({elapsed:.1f}s; NOT verified 100%)")
        for issue in issues:
            if issue.severity == NOTE:
                self.tty.out(self.tty.dim(f"    note: {issue.message}"))
        self.records[stage_id] = {"verdict": "CONTINUED_WITH_RISK",
                                  "issues": [issue.to_dict() for issue in issues],
                                  "elapsed": round(elapsed, 2)}
        self._persist(stage_id, "CONTINUED_WITH_RISK", issues)

    def _block(self, stage_id, stage_def, issues, *, retry_possible, elapsed=0.0, result=None) -> str:
        t = self.tty
        t.out("\n" + t.red("=" * 78))
        t.out(t.red(f"[NOT 100%] STEP {self._index(stage_id)}/{len(self.orch.ordered_ids)}: {stage_def.title} ({stage_id})"))
        t.out(t.red("=" * 78))
        if result is not None:
            t.out(f"Reported status : {getattr(getattr(result, 'status', None), 'value', result)}   duration: {elapsed:.1f}s")
        for n, issue in enumerate(issues, 1):
            color = t.red if issue.severity == BLOCKER else (t.yellow if issue.severity == WARNING else t.dim)
            t.out(color(f"\n  {n}. [{issue.severity}] {issue.code}: {issue.message}"))
            if issue.location:
                loc = issue.location
                t.out(f"     WHERE   : {loc['file']}:{loc['line']} in {loc['function']}()")
            if issue.cause:
                t.out(f"     WHY     : {issue.cause}")
            if issue.evidence:
                shown = issue.evidence.strip().splitlines()
                t.out("     EVIDENCE: " + (shown[0] if shown else ""))
                for line in shown[1:14]:
                    t.out("               " + line)
                if len(shown) > 14:
                    t.out(f"               ... ({len(shown) - 14} more lines in {self._audit_dir}/stage_{stage_id}.json)")
            if issue.fix:
                t.out(t.green(f"     FIX     : {issue.fix}"))
        self.records[stage_id] = {"verdict": "BLOCKED", "issues": [i.to_dict() for i in issues], "elapsed": round(elapsed, 2)}
        self._persist(stage_id, "BLOCKED", issues)
        resume_cmd = f"riftavyr resume --scan-id {self.orch.workspace.scan_id} --scope <scope-file>"
        if not self.interactive:
            return self._halt(stage_id, stage_def, issues, resume_cmd, "non-interactive mode: stopping at the first step that is not 100%.")
        t.out(t.yellow("\nThe next step will NOT start until this step is fixed."))
        options = "[r] I fixed the code - RE-RUN this step   [a] accept anyway (logged as RISK)   [q] quit (resume later)" \
            if retry_possible else "[a] accept anyway (logged as RISK)   [q] quit, fix, then resume"
        while True:
            try:
                answer = input(f"{options}\n> ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = "q"
            if answer == "r" and retry_possible:
                t.out(t.cyan("Re-running the step ..."))
                return "retry"
            if answer == "a":
                self.records[stage_id]["verdict"] = "ACCEPTED_WITH_RISK"
                self._persist(stage_id, "ACCEPTED_WITH_RISK", issues)
                t.out(t.yellow(f"Step accepted WITH RISK and logged in {self._audit_dir}/watch.jsonl - final verdict will not be 100%."))
                return "accept"
            if answer == "q":
                return self._halt(stage_id, stage_def, issues, resume_cmd, "stopped by you.")
            t.out("Type r, a or q.")

    def _halt(self, stage_id, stage_def, issues, resume_cmd, why):
        self.halted = {"stage_id": stage_id, "title": stage_def.title, "reason": why, "issues": [i.to_dict() for i in issues]}
        self.tty.out(self.tty.red(f"\nPIPELINE STOPPED at step '{stage_id}' ({why})"))
        self.tty.out(f"After fixing: {resume_cmd}   (or re-run the same riftavyr -u command)")
        raise StrictHalt()

    def _reload(self, runner: Callable) -> Callable:
        """Best-effort hot reload of the runner's module so a fixed file is picked up without restarting."""
        try:
            module = inspect.getmodule(runner)
            if module is None or module.__name__.startswith(("security_analyzer.core.", "builtins")):
                return runner
            importlib.invalidate_caches()
            module = importlib.reload(module)
            owner = getattr(runner, "__self__", None)
            if owner is not None:  # bound method (stage adapters)
                cls = getattr(module, type(owner).__name__, None)
                if cls is not None:
                    owner.__class__ = cls
                return getattr(owner, runner.__name__)
            return getattr(module, runner.__name__, runner)
        except Exception as exc:  # noqa: BLE001
            self.tty.out(self.tty.yellow(f"(hot reload not possible: {type(exc).__name__}: {exc}. "
                                         "If your fix is in another file, choose [q] and use `riftavyr resume`.)"))
            return runner

    # -- persistence & final report --------------------------------------------
    def _note_persist_failure(self, stage_id: str, location: str, exc: OSError) -> None:
        detail = f"{type(exc).__name__}: {exc}"
        record = self.records.setdefault(stage_id, {"verdict": "PERSIST_FAILED", "issues": []})
        record["persist_error"] = detail
        try:
            self.tty.out(self.tty.yellow(
                f"WARNING: audit evidence could not be saved to {location}: {detail}"))
        except Exception:  # noqa: BLE001 - the failure is already recorded above
            record["persist_warning_failed"] = True

    def _persist(self, stage_id: str, verdict: str, issues: list[Issue]) -> None:
        row = {"timestamp": datetime.now(UTC).isoformat(), "stage_id": stage_id, "verdict": verdict,
               "issues": [i.to_dict() for i in issues]}
        try:
            with (self._audit_dir / "watch.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, default=str) + "\n")
            (self._audit_dir / f"stage_{stage_id}.json").write_text(json.dumps(row, indent=2, default=str), encoding="utf-8")
        except OSError as exc:
            self._note_persist_failure(stage_id, str(self._audit_dir), exc)

    def _earlier_verdict(self, stage_id: str) -> str | None:
        """Verdict saved by a previous run, only if it still matches the persisted stage result.

        A resumed scan reuses finished steps without calling their runners, so this
        process has no in-memory record for them.
        """
        entry = (self.orch.state.get("stages") or {}).get(stage_id) or {}
        status = str(entry.get("status", ""))
        allowed = {
            "VERIFIED_100": {"SUCCESS"},
            "CONTINUED_WITH_RISK": {"SUCCESS", "PARTIAL", "SKIPPED"},
            "ACCEPTED_WITH_RISK": {"SUCCESS", "PARTIAL", "SKIPPED", "FAILED"},
        }
        try:
            row = json.loads((self._audit_dir / f"stage_{stage_id}.json").read_text(encoding="utf-8"))
            verdict = row["verdict"]
            if status not in allowed.get(verdict, set()):
                return None
            # The verdict must belong to the latest attempt, not an older one.
            started = entry.get("started_at")
            if not started or datetime.fromisoformat(row["timestamp"]) < datetime.fromisoformat(started):
                return None
            hashes = entry.get("artifact_hashes") or {}
            for spec in self.orch.definitions[stage_id].artifacts:
                # Shared artifacts are legitimately rewritten by later stages.
                expected = None if spec.allowed_stage_ids else hashes.get(spec.relative_path)
                if expected and self.orch.workspace.file_sha256(spec.relative_path) != expected:
                    return None
        except (OSError, KeyError, TypeError, ValueError, AttributeError):
            return None
        return verdict

    def final_report(self) -> int:
        """Print the 100%-or-not table for every step and return the exit code."""
        t, order = self.tty, self.orch.ordered_ids
        t.out("\n" + t.cyan("=" * 78) + "\n" + t.cyan("RIFTAVYR AUDIT - FINAL STEP-BY-STEP VERDICT") + "\n" + t.cyan("=" * 78))
        verified = 0
        rows = []
        for stage_id in order:
            rec = self.records.get(stage_id)
            earlier = self._earlier_verdict(stage_id) if rec is None else None
            if rec is not None:
                verdict = rec["verdict"]
            elif earlier:
                verdict = earlier
            else:
                state_status = (self.orch.state.get("stages", {}).get(stage_id) or {}).get("status", "PENDING")
                # A step that has a successful result on disk was reached, even without a saved verdict.
                reached = state_status in {"SUCCESS", "PARTIAL"}
                verdict = "NOT_REACHED" if self.halted and not reached else f"UNVERIFIED({state_status})"
            verified += verdict == "VERIFIED_100"
            rows.append({"stage_id": stage_id, "verdict": verdict})
            mark = t.green("PASS 100%") if verdict == "VERIFIED_100" else (
                t.yellow("CONTINUED WITH RISK") if verdict == "CONTINUED_WITH_RISK" else t.red(verdict)
            )
            origin = t.dim("  (earlier run)") if earlier else ""
            t.out(f"  {self._index(stage_id):>2}. {stage_id:<34} {mark}{origin}")
        runtime = {}
        try:
            from .runtime_verifier import RuntimeVerifier
            definitions = tuple(
                self.orch.definitions[stage_id] for stage_id in order
                if stage_id in getattr(self.orch, "definitions", {})
            ) or None
            runtime = RuntimeVerifier(self.orch.workspace, definitions=definitions).verify()
            t.out(f"\nPersisted-state cross-check (RuntimeVerifier): {runtime['status']}  {runtime.get('summary', {})}")
        except Exception as exc:  # noqa: BLE001
            t.out(t.yellow(f"Persisted-state cross-check unavailable: {type(exc).__name__}: {exc}"))
        full = verified == len(order) and not self.halted and runtime.get("status") == "PASSED"
        t.out((t.green if full else t.red)(f"\nRESULT: {verified}/{len(order)} steps verified 100%"
                                           + (" - EVERYTHING WORKED." if full else " - NOT COMPLETE. Fix the first NOT-100% step above.")))
        try:
            (self._audit_dir / "summary.json").write_text(json.dumps(
                {"scan_id": self.orch.workspace.scan_id, "verified": verified, "total": len(order), "complete": full,
                 "halted": self.halted, "steps": rows, "runtime_verifier": runtime}, indent=2, default=str), encoding="utf-8")
            t.out(f"Audit evidence saved in: {self._audit_dir}")
        except OSError as exc:
            self._note_persist_failure("_summary", str(self._audit_dir / "summary.json"), exc)
        return 0 if full else EXIT_STRICT_BLOCKED


def _failed_result(stage_id: str, summary: str, error: str):
    from security_analyzer.core.stage_registry import StageResult, StageStatus
    return StageResult(stage_id=stage_id, status=StageStatus.FAILED, summary=summary, error=error)


def print_startup_failure(state: Any, stream=None) -> bool:
    """Explain failures that happen BEFORE any stage runs (environment check, doctor, scope, config)."""
    if not isinstance(state, dict) or not state.get("error") or state.get("scan_id"):
        return False
    t = _Tty(stream)
    text = str(state["error"])
    t.out("\n" + t.red("=" * 78))
    t.out(t.red("[NOT 100%] STEP 0: Environment / preflight / scope - the scan never started"))
    t.out(t.red("=" * 78))
    for line in text.strip().splitlines()[:30]:
        t.out("  " + line)
    for found in diagnose(text) or [{"cause": "See the message above.", "fix": "Fix the listed problem, then re-run."}]:
        t.out(t.yellow(f"  WHY: {found['cause']}"))
        t.out(t.green(f"  FIX: {found['fix']}"))
    doctor = state.get("doctor")
    if isinstance(doctor, dict):
        for name, info in (doctor.get("checks") or {}).items() if isinstance(doctor.get("checks"), dict) else []:
            if isinstance(info, dict) and not info.get("ok", info.get("available", True)):
                t.out(t.red(f"  missing/failed: {name} - {info.get('hint') or info.get('detail') or ''}"))
    t.out(t.yellow("\nStep 1 will not start until Step 0 is fixed. Run `riftavyr doctor --profile full-scanner` for details."))
    return True

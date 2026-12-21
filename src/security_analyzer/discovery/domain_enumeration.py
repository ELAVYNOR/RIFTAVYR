from __future__ import annotations

import json
import re
import threading
from datetime import UTC, datetime
from urllib.parse import urlsplit

from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.scope_engine import _dns_delegated_to_proxy
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.endpoint_normalizer import normalize_endpoint
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.models.asset import AssetRecord, make_asset_id
from security_analyzer.runtime.command_planner import CommandPlanner, PlannedTask
from security_analyzer.runtime.convergence import (
    CONVERGED, ConvergenceLoop, Limits, ToolRun, subdomain_items,
)
from security_analyzer.runtime.final_commit import commit_final
from security_analyzer.runtime.investigation_ledger import InvestigationLedger
from security_analyzer.runtime.result_merge import CumulativeStore
from security_analyzer.runtime.stage_tool_client import StageToolClient

# Sensible per-tool defaults when settings.yaml has no "<tool>_sec" key (FIX 5).
_DEFAULT_TOOL_TIMEOUTS = {
    "subfinder": 120, "assetfinder": 120, "amass": 300, "bbot": 1200,
    "findomain": 300, "crtsh": 120, "theharvester": 180,
}

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
    r"|^(?:\d{1,3}\.){3}\d{1,3}$"
)

# Six independent baseline sources are required for Step 2 completeness.
# Amass is retained as optional passive enrichment: it is slower and overlaps
# heavily with Subfinder, BBOT, Findomain, and certificate-transparency sources.
# Its failure remains visible in per-tool metrics and notes, but must not hold
# the entire discovery stage hostage when the required sources completed.
_REQUIRED_ENUMERATORS = frozenset({
    "subfinder", "assetfinder", "bbot", "findomain", "crtsh", "theharvester",
})

# Optional enrichment sources must never gate the required baseline inventory.
# Amass can be denied by a stale execution-ledger retry budget as well as timing
# out; both are operationally visible but neither invalidates the other sources.
_OPTIONAL_ENUMERATORS = frozenset({"amass"})


def _is_timeout_reason(reason: str) -> bool:
    text = (reason or "").lower()
    return any(marker in text for marker in (
        "timed out", "timeout", "time budget", "exceeded",
    ))

# These tools enumerate a registrable/root domain. Re-running them against each
# discovered subdomain is redundant and can consume the convergence budget.
_ROOT_DOMAIN_ONLY_ENUMERATORS = frozenset({"subfinder", "assetfinder"})


def _enumeration_tools_complete(
    attempted_tools: set[str],
    failed_tools: set[str],
    partial_tools: set[str],
) -> bool:
    """Return True only when every required enumerator completed fully."""
    return (
        _REQUIRED_ENUMERATORS.issubset(attempted_tools)
        and not (_REQUIRED_ENUMERATORS & failed_tools)
        and not (_REQUIRED_ENUMERATORS & partial_tools)
    )


def _normalize_discovered_host(value: object) -> str | None:
    """Extract a hostname from a scanner result without trusting its scope."""

    if not isinstance(value, str):
        return None

    candidate = value.strip().lower().rstrip(".")

    if not candidate:
        return None

    if candidate.startswith("*."):
        candidate = candidate[2:]

    if "://" in candidate:
        candidate = urlsplit(candidate).hostname or ""
    else:
        candidate = candidate.split("/", 1)[0].split(":", 1)[0]

    candidate = candidate.strip().rstrip(".")

    if (
        not candidate
        or len(candidate) > 253
        or any(ch.isspace() for ch in candidate)
    ):
        return None

    if candidate.startswith(".") or ".." in candidate:
        return None

    # Drop banner/garbage tokens (e.g. "****...", "!", "[*]") and wildcards.
    if not _HOSTNAME_RE.match(candidate):
        return None

    return candidate


def _hosts_from_lines(stdout: str) -> list[str]:
    """Parse one-host-per-line tool output (first token of each line)."""
    found: set[str] = set()
    for line in stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        host = _normalize_discovered_host(parts[0])
        if host:
            found.add(host)
    return sorted(found)


def _finish_line_tool(ok: bool, stdout: str, error: str) -> tuple[bool, list[str], str]:
    """Return hosts; on timeout/truncation keep partial hosts as a warning."""
    hosts = _hosts_from_lines(stdout) if stdout else []
    if ok:
        return True, hosts, ""
    if hosts:
        return True, hosts, f"partial results kept: {error}"
    return False, [], error


# --------------------------------------------------------------------------------------
# Gateway-backed runners. Stage code never starts a process: every enumerator is executed by
# ScannerToolGateway through the registered command builder (scope, permissions, budget,
# audit, cache and history all apply). Signature keeps `governor` for caller compatibility.
# --------------------------------------------------------------------------------------
_GATEWAY_MAX_TIMEOUT = 86400


def _json_objects(stdout: str) -> list[dict]:
    """Read a JSON document, JSON array, or JSONL without losing valid rows."""
    text = (stdout or "").strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        return [payload]
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    rows = []
    for line in text.splitlines():
        line = line.strip().rstrip(",")
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
        elif isinstance(row, list):
            rows.extend(item for item in row if isinstance(item, dict))
    return rows


def _hosts_from_amass(stdout: str) -> list[str]:
    hosts: set[str] = set()
    for row in _json_objects(stdout):
        value = (
            row.get("name") or row.get("name_value") or row.get("host")
            or row.get("domain") or row.get("fqdn") or row.get("hostname")
        )
        host = _normalize_discovered_host(value)
        if host:
            hosts.add(host)
    if not hosts:
        hosts.update(_hosts_from_lines(stdout))
    return sorted(hosts)


def _hosts_from_assetfinder(stdout: str) -> list[str]:
    return _hosts_from_lines(stdout)


def _hosts_from_findomain(stdout: str) -> list[str]:
    hosts: set[str] = set()
    for row in _json_objects(stdout):
        value = row.get("domain") or row.get("host") or row.get("name") or row.get("name_value") or row.get("subdomain")
        host = _normalize_discovered_host(value)
        if host:
            hosts.add(host)
    if not hosts:
        hosts.update(_hosts_from_lines(stdout))
    return sorted(hosts)


def _hosts_from_theharvester(stdout: str) -> list[str]:
    hosts: set[str] = set()
    for row in _json_objects(stdout):
        for key in ("host", "hostname", "domain", "subdomain", "name"):
            value = row.get(key)
            if isinstance(value, str):
                host = _normalize_discovered_host(value)
                if host:
                    hosts.add(host)
        for key in ("hosts", "hostnames", "subdomains", "domains"):
            values = row.get(key)
            if isinstance(values, str):
                values = [values]
            if isinstance(values, list):
                for value in values:
                    if isinstance(value, dict):
                        value = value.get("host") or value.get("hostname") or value.get("domain") or value.get("name")
                    host = _normalize_discovered_host(value)
                    if host:
                        hosts.add(host)
    if not hosts:
        for line in (stdout or "").splitlines():
            candidate = line.strip()
            if not candidate or "@" in candidate or "://" in candidate:
                continue
            host = _normalize_discovered_host(candidate)
            if host:
                hosts.add(host)
    return sorted(hosts)


def _hosts_from_bbot(stdout: str) -> list[str]:
    hosts: set[str] = set()
    for row in _json_objects(stdout):
        if str(row.get("type", "")).upper() != "DNS_NAME":
            continue
        value = row.get("data")
        if isinstance(value, dict):
            value = value.get("host") or value.get("hostname") or value.get("name")
        host = _normalize_discovered_host(value)
        if host:
            hosts.add(host)
    return sorted(hosts)


def _hosts_from_enumerator_output(tool: str, stdout: str | None = None) -> list[str]:
    if stdout is None:
        legacy_text = tool
        hosts = set(_hosts_from_lines(legacy_text))
        hosts.update(_hosts_from_findomain(legacy_text))
        hosts.update(_hosts_from_bbot(legacy_text))
        return sorted(hosts)
    parsers = {
        "amass": _hosts_from_amass,
        "assetfinder": _hosts_from_assetfinder,
        "findomain": _hosts_from_findomain,
        "theharvester": _hosts_from_theharvester,
        "bbot": _hosts_from_bbot,
        "subfinder": _hosts_from_findomain,
    }
    parser = parsers.get(tool.lower(), _hosts_from_lines)
    return parser(stdout or "")


def _run_enumerator(tool: str, root_domain: str, timeout_sec: int, client,
                    options: dict | None = None, *, strategy_id: str | None = None) -> tuple[bool, list[str], str]:
    if client is None:
        return False, [], f"{tool} not run: scanner gateway unavailable"
    request = dict(options or {})
    request["execution_timeout_sec"] = max(10, min(int(timeout_sec), _GATEWAY_MAX_TIMEOUT))
    if strategy_id is None:
        result = client.run(tool, f"https://{root_domain}/", request)
    else:
        result = client.run(
            tool, f"https://{root_domain}/", request, strategy_id=strategy_id,
        )
    hosts = _hosts_from_enumerator_output(tool, result.stdout or "")
    if result.ok and hosts:
        return True, hosts, ""
    if result.ok and not hosts:
        return False, [], f"{tool} completed but returned no parseable hostname records"
    if hosts:
        return True, hosts, f"partial results kept: {result.reason}"
    return False, [], result.reason or f"{tool} failed without usable output"


def _run_subfinder(root_domain, timeout_sec, governor=None, client=None):
    # The configured scanner timeout is the operation ceiling. Do not silently
    # clamp Subfinder to 300 seconds; the gateway still enforces its per-operation
    # hang timeout and cancellation lifecycle.
    max_time_sec = max(1, int(timeout_sec))
    return _run_enumerator(
        "subfinder", root_domain, timeout_sec, client,
        {"all_sources": True, "max_time_sec": max_time_sec},
    )


def _run_assetfinder(root_domain, timeout_sec, governor=None, client=None):
    return _run_enumerator("assetfinder", root_domain, timeout_sec, client)


def _run_amass(root_domain, timeout_sec, governor=None, client=None):
    """Run Amass v3/v4 directly or Amass v5 through its persistent graph database."""
    del governor
    if client is None:
        return False, [], "amass not run: scanner gateway unavailable"

    from security_analyzer.runtime.tool_schemas import amass_is_legacy

    effective_timeout = max(180, int(timeout_sec))
    margin_sec = 120
    minutes = max(1, (effective_timeout - margin_sec) // 60)
    kill_after = minutes * 60 + margin_sec
    binary = "amass"

    if amass_is_legacy(binary):
        return _run_enumerator(
            "amass", root_domain, kill_after, client,
            {"max_time_min": minutes},
            strategy_id="domain-enumeration:amass-legacy-v2",
        )

    database_dir = "agent_runtime/amass_db"
    enum_result = client.run(
        "amass", f"https://{root_domain}/",
        {
            "max_time_min": minutes,
            "execution_timeout_sec": kill_after,
            "database_dir": database_dir,
        },
        strategy_id="domain-enumeration:amass-v5-enum-v1",
    )
    if not enum_result.ok and enum_result.exit_code not in (0, None):
        partial_hosts = _hosts_from_amass(enum_result.stdout or "")
        if partial_hosts:
            return True, partial_hosts, f"Amass v5 enumeration partially completed: {enum_result.reason}"
        return False, [], enum_result.reason or "Amass v5 enumeration failed"

    db_result = client.run(
        "amass-db", f"https://{root_domain}/",
        {"database_dir": database_dir},
        strategy_id="domain-enumeration:amass-v5-db-v1",
    )
    hosts = _hosts_from_amass(db_result.stdout or "")
    if not hosts:
        hosts = _hosts_from_amass(enum_result.stdout or "")
    if not hosts:
        return False, [], db_result.reason or "Amass v5 completed but its graph database returned no parseable names"
    if not db_result.ok:
        return True, hosts, f"Amass v5 database export returned partial output: {db_result.reason}"
    return True, hosts, ""


def _run_bbot(root_domain, timeout_sec, governor=None, client=None):
    ok, hosts, reason = _run_enumerator("bbot", root_domain, timeout_sec, client)
    if ok and not hosts:
        return False, [], "bbot completed successfully but produced no parseable DNS_NAME events"
    return ok, hosts, reason


def _run_findomain(root_domain, timeout_sec, governor=None, client=None):
    return _run_enumerator("findomain", root_domain, timeout_sec, client)


def _run_theharvester(root_domain, timeout_sec, governor=None, client=None):
    return _run_enumerator("theharvester", root_domain, timeout_sec, client,
                           {"sources": ["certspotter", "hackertarget", "rapiddns", "subdomaincenter", "thc"]})


def _run_crtsh(root_domain, timeout_sec, governor=None, client=None):
    """Query crt.sh through the scanner gateway and fail closed on unusable JSON."""
    if client is None:
        return False, [], "crtsh not run: scanner gateway unavailable"

    result = client.run(
        "crtsh",
        f"https://{root_domain}/",
        {"timeout_sec": max(5, int(timeout_sec)),
         "execution_timeout_sec": max(10, min(int(timeout_sec), _GATEWAY_MAX_TIMEOUT))},
    )
    raw = (result.stdout or "").strip()
    if not raw:
        if getattr(result, "exit_code", None) == 22:
            # curl --fail exit 22 == HTTP >= 400; for crt.sh that is almost always
            # 429 (rate limit) or 502/503/504 that outlasted the retry window.
            return False, [], (
                "crt.sh rejected the request (HTTP error, typically 429 rate limit "
                "or 5xx) after exponential-backoff retries; re-run the step later"
            )
        return False, [], result.reason or "crt.sh returned an empty response"

    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return False, [], "crt.sh returned invalid JSON"

    if not isinstance(payload, list):
        return False, [], "crt.sh returned invalid JSON structure (expected an array)"

    hosts: set[str] = set()
    for record in payload:
        if not isinstance(record, dict):
            continue
        name_value = record.get("name_value")
        if not isinstance(name_value, str):
            continue
        for candidate in name_value.splitlines():
            host = _normalize_discovered_host(candidate)
            if host:
                hosts.add(host)

    if not hosts:
        return False, [], "crt.sh returned no valid certificate hostnames"

    if result.ok:
        return True, sorted(hosts), ""
    return True, sorted(hosts), f"partial results kept: {result.reason}"


def _target_fingerprint(ctx) -> str:
    method = getattr(getattr(ctx.scope_engine, "policy", None), "fingerprint", None)
    return str(method()) if callable(method) else ""


_PROGRESS_PATH = "runtime/domain_enumeration_progress.json"


def _load_enumeration_progress(ctx, seed_url: str) -> dict[str, object]:
    """Load only progress belonging to this scan, seed and exact scope policy."""
    try:
        payload = ctx.workspace.read_json(_PROGRESS_PATH)
    except (FileNotFoundError, OSError, ValueError, TypeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    if (
        payload.get("schema_version") != "1.0"
        or payload.get("scan_id") != ctx.workspace.scan_id
        or payload.get("seed_target") != seed_url
        or payload.get("target_fingerprint") != _target_fingerprint(ctx)
    ):
        return {}
    if not isinstance(payload.get("candidate_hosts"), dict):
        return {}
    return payload


def _save_enumeration_progress(
    ctx,
    *,
    seed_url: str,
    candidate_hosts: dict[str, set[str]],
    tool_status: dict[str, dict[str, object]],
) -> None:
    """Checkpoint each completed source result for interruption-safe stage resume."""
    ctx.workspace.write_json_atomic(_PROGRESS_PATH, {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": "domain_enumeration",
        "seed_target": seed_url,
        "target_fingerprint": _target_fingerprint(ctx),
        "updated_at": datetime.now(UTC).isoformat(),
        "candidate_hosts": {
            host: sorted(sources) for host, sources in sorted(candidate_hosts.items())
        },
        "tool_status": tool_status,
    })


def _followup_tasks(planner, stage: str) -> list[PlannedTask]:
    """Build convergence tasks without repeating root-domain-only enumerators."""
    return [
        task
        for tool in planner.catalog.tools_for(stage)
        for task in planner.plan_tool(stage, tool, phase="followup")
        if str(getattr(task, "tool", "")).strip().lower() not in _ROOT_DOMAIN_ONLY_ENUMERATORS
    ]


def _converge_subdomains(ctx, stage_def, client, planner, candidate_hosts, tool_stats, tools_used,
                         attempted_tools, failed_tools, partial_tools, notes, limits) -> dict | None:
    """Rerun passive enumerators only against newly found, in-scope subdomains."""
    stage = stage_def.stage_id
    followups = _followup_tasks(planner, stage)
    if not followups:
        return None
    store_path = f"discovery/convergence/{stage}.json"
    try:
        # Resume cumulative findings from an interrupted run of this scan. A corrupt
        # store is a hard failure: starting empty could repeat work and lose discoveries.
        store = CumulativeStore.load(ctx.workspace, store_path)
        if store.stage != stage or store.kind != "subdomain":
            raise ValueError("persisted convergence store belongs to a different stage or finding kind")
        notes.append(f"convergence restored {len(store)} cumulative subdomain finding(s)")
    except FileNotFoundError:
        store = CumulativeStore(stage, "subdomain")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        partial_tools.add("convergence")
        reason = f"convergence recovery failed closed: {type(exc).__name__}: {exc}"
        notes.append(reason)
        return {"state": "incomplete", "reason": reason, "rounds": [],
                "unfinished": [{"tool": "cumulative-store", "item": store_path,
                                "category": "recovery_failed", "reason": reason}],
                "total_items": 0, "fingerprint": ""}
    root = ctx.scope_engine.policy.root_host.lower().rstrip(".")
    roots = {root}
    stats_lock = threading.Lock()

    def in_scope(host: str) -> tuple[bool, str]:
        decision = ctx.scope_engine.evaluate_url(f"https://{host}/", check_dns=False)
        return bool(decision.allowed), str(getattr(decision, "reason", "") or "")

    def execute(task: PlannedTask, host: str | None, round_no: int) -> ToolRun:
        with stats_lock:
            attempted_tools.add(task.tool)
            stats = tool_stats.setdefault(
                task.tool, {"attempts": 0, "successful_runs": 0, "failed_runs": 0,
                            "partial_runs": 0, "discovered_hosts": set()},
            )
            stats["attempts"] = int(stats["attempts"]) + 1
        timeout_cfg = ctx.config.get("timeouts", {}) if isinstance(ctx.config, dict) else {}
        operation_timeout = int(
            timeout_cfg.get(
                f"{task.tool}_sec",
                _DEFAULT_TOOL_TIMEOUTS.get(task.tool, timeout_cfg.get("subfinder_sec", 120)),
            )
        ) if isinstance(timeout_cfg, dict) else _DEFAULT_TOOL_TIMEOUTS.get(task.tool, 120)
        result = client.run_task(
            task, f"https://{host}/", round_no=round_no,
            extra_options={"execution_timeout_sec": min(max(10, operation_timeout), _GATEWAY_MAX_TIMEOUT)},
        )
        with stats_lock:
            if result.ok:
                tool_stats[task.tool]["successful_runs"] = int(tool_stats[task.tool]["successful_runs"]) + 1
                tools_used.add(task.tool)
            elif result.category == "partial" or result.stdout.strip():
                tool_stats[task.tool]["partial_runs"] = int(tool_stats[task.tool]["partial_runs"]) + 1
                # Follow-up quality is reported in per-tool stats and the
                # convergence ledger; it must not downgrade the required
                # root-domain enumeration contract.
            else:
                tool_stats[task.tool]["failed_runs"] = int(tool_stats[task.tool]["failed_runs"]) + 1
                # A failed optional follow-up is not a failed root enumerator.
                # Keep it visible in convergence telemetry, but do not add it
                # to failed_tools (which drives Step 2's required-tool gate).
        return ToolRun(
            result.ok, result.stdout, result.category, result.reason, result.cache_hit,
            result.invocation_id, result.executed_tool, result.output_refs, result.duration_sec,
        )

    def persist_progress(rep) -> None:
        store.save(ctx.workspace, store_path)
        notes.append(f"convergence {rep.line()}")

    loop = ConvergenceLoop(
        stage=stage, store=store, execute=execute, initial_tasks=[], followup_tasks=followups,
        in_scope=in_scope, ledger=InvestigationLedger.for_workspace(ctx.workspace), limits=limits,
        scope_fingerprint=_target_fingerprint(ctx),
        on_progress=persist_progress,
    )
    for tool, stats in sorted(tool_stats.items()):
        found = sorted(stats["discovered_hosts"]) if isinstance(stats["discovered_hosts"], set) else []
        loop.ingest(1, tool, subdomain_items(found))
    # Persist the merged baseline before starting follow-up work. Each completed round
    # persists again through persist_progress, so a restart can restore cumulative state.
    store.save(ctx.workspace, store_path)
    for root in roots:  # roots were fully enumerated in round 1
        for task in followups:
            loop.mark_done(root, task.strategy_id)
    result = loop.run_followups(start_round=2)
    store.save(ctx.workspace, store_path)
    for rec in store.snapshot()["items"]:
        host = rec["identity"]
        if host in loop.out_of_scope:
            continue
        for src in rec["sources"]:
            candidate_hosts.setdefault(host, set()).add(src["tool"])
            tools_used.add(src["tool"])
            stats = tool_stats.setdefault(
                src["tool"], {"attempts": 0, "successful_runs": 0, "failed_runs": 0,
                               "partial_runs": 0, "discovered_hosts": set()},
            )
            if isinstance(stats["discovered_hosts"], set):
                stats["discovered_hosts"].add(host)
    if result.state != CONVERGED:
        partial_tools.add("convergence")
        notes.append(f"convergence not reached: {result.reason}")
    return result.to_dict()


def run_domain_enumeration(
    ctx: ExecutionContext,
    stage_def: StageDefinition,
) -> StageResult:

    scope_config = ctx.config.get("scope", {}) if isinstance(ctx.config, dict) else {}
    check_dns = bool(scope_config.get("check_dns", True)) if isinstance(scope_config, dict) else True

    seed_url = ctx.scope_engine.enforce_url(
        ctx.target,
        check_dns=check_dns,
    )

    parsed_seed = urlsplit(seed_url)

    seed_host = (
        parsed_seed.hostname or ""
    ).lower().rstrip(".")

    seed_port = parsed_seed.port or (
        443 if parsed_seed.scheme == "https" else 80
    )

    candidate_hosts: dict[str, set[str]] = {
        seed_host: {"target_seed"}
    }
    progress = _load_enumeration_progress(ctx, seed_url)
    saved_hosts = progress.get("candidate_hosts", {})
    if isinstance(saved_hosts, dict):
        for raw_host, raw_sources in saved_hosts.items():
            host = _normalize_discovered_host(raw_host)
            if host is None or not isinstance(raw_sources, list):
                continue
            sources = {source for source in raw_sources if isinstance(source, str) and source}
            if sources:
                candidate_hosts.setdefault(host, set()).update(sources)

    tools_used: set[str] = set()
    attempted_tools: set[str] = set()
    failed_tools: set[str] = set()
    missing_tools: set[str] = set()
    partial_tools: set[str] = set()
    tool_stats: dict[str, dict[str, object]] = {}
    notes: list[str] = []
    saved_status = progress.get("tool_status", {})
    tool_status: dict[str, dict[str, object]] = (
        dict(saved_status) if isinstance(saved_status, dict) else {}
    )

    def persist_progress() -> None:
        _save_enumeration_progress(
            ctx, seed_url=seed_url, candidate_hosts=candidate_hosts,
            tool_status=tool_status,
        )

    client = None
    planner = None
    try:
        client = StageToolClient.from_context(ctx, stage_def.stage_id)
        planner = CommandPlanner.from_context(ctx)
    except Exception as exc:  # noqa: BLE001 - reported per tool below, never treated as zero results
        notes.append(f"scanner gateway unavailable: {type(exc).__name__}")

    enumeration_tools = (
        ("subfinder", _run_subfinder),
        ("amass", _run_amass),
        ("assetfinder", _run_assetfinder),
        ("bbot", _run_bbot),
        ("findomain", _run_findomain),
        ("crtsh", _run_crtsh),
        ("theharvester", _run_theharvester),
    )

    if (
        ctx.scope_engine.policy.include_subdomains
        and ctx.scope_engine.policy.root_host
    ):

        timeout_cfg = ctx.config.get("timeouts", {})

        for root_domain in (ctx.scope_engine.policy.root_host,):

            for tool_name, runner in enumeration_tools:

                timeout_sec = int(
                    timeout_cfg.get(
                        f"{tool_name}_sec",
                        _DEFAULT_TOOL_TIMEOUTS.get(
                            tool_name, timeout_cfg.get("subfinder_sec", 120)
                        ),
                    )
                )

                attempted_tools.add(tool_name)
                # Isolate unexpected tool failures so the remaining independent
                # enumerators still execute and their discoveries are retained.
                try:
                    ok, hosts, reason = runner(
                        root_domain,
                        timeout_sec,
                        ctx.resource_governor,
                        client=client,
                    )
                except Exception as exc:  # noqa: BLE001 - third-party tool boundary
                    ok, hosts, reason = (
                        False, [],
                        f"{tool_name} execution error: {type(exc).__name__}: {str(exc)[:240]}",
                    )
                stats = tool_stats.setdefault(
                    tool_name,
                    {"attempts": 0, "successful_runs": 0, "failed_runs": 0,
                     "partial_runs": 0, "discovered_hosts": set()},
                )
                stats["attempts"] = int(stats["attempts"]) + 1

                if ok:

                    tools_used.add(tool_name)
                    stats["successful_runs"] = int(stats["successful_runs"]) + 1
                    if reason:
                        partial_tools.add(tool_name)
                        stats["partial_runs"] = int(stats["partial_runs"]) + 1
                    discovered_for_tool = stats["discovered_hosts"]
                    if isinstance(discovered_for_tool, set):
                        discovered_for_tool.update(hosts)

                    for host in hosts:
                        candidate_hosts.setdefault(
                            host,
                            set(),
                        ).add(tool_name)

                    if reason:  # ok, but with a warning (partial results)
                        notes.append(f"{tool_name} ({root_domain}): {reason}")

                else:

                    # Amass is optional passive enrichment. Its failures include
                    # timeouts, unavailable data sources, and ledger retry exhaustion.
                    # Keep the exact reason in the artifact/metrics, but do not turn
                    # an optional source into a required-stage failure or a skipped
                    # coverage check. The required baseline tools still determine
                    # whether Step 2 can pass.
                    if tool_name in _OPTIONAL_ENUMERATORS:
                        stats["failed_runs"] = int(stats["failed_runs"]) + 1
                        optional_status = (
                            "optional_timeout" if _is_timeout_reason(reason)
                            else "optional_unavailable"
                        )
                        notes.append(
                            f"{tool_name} ({root_domain}): optional enrichment unavailable: {reason}"
                        )
                        tool_status[f"{root_domain}:{tool_name}"] = {
                            "status": optional_status, "reason": reason[:300],
                        }
                        persist_progress()
                        continue

                    # Required baseline enumerators remain fail-closed: a failed
                    # source is visible and prevents a false 100% completion claim.
                    failed_tools.add(tool_name)
                    if "not installed" in reason.lower() or "binary not installed" in reason.lower():
                        missing_tools.add(tool_name)
                    stats["failed_runs"] = int(stats["failed_runs"]) + 1
                    note = (
                        f"{tool_name} ({root_domain}): {reason}"
                    )

                    notes.append(note)

                    ctx.coverage.record_skipped_check(
                        stage_def.stage_id,
                        f"{tool_name}:{root_domain}",
                        reason,
                    )

                tool_status[f"{root_domain}:{tool_name}"] = {
                    "status": "partial" if ok and reason else "completed" if ok else "failed",
                    "discovered_hosts": len(hosts),
                    "reason": reason[:300] if reason else "",
                }
                persist_progress()

    else:

        reason = (
            "Subdomain enumeration skipped because "
            "include_subdomains is false or only CIDRs are configured"
        )

        notes.append(reason)

        for tool_name, _runner in enumeration_tools:

            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                tool_name,
                reason,
            )

    convergence_report: dict | None = None
    conv_cfg = ctx.config.get("convergence") or {}
    convergence_requested = (
        conv_cfg.get("enabled", True)
        and ctx.scope_engine.policy.include_subdomains
        and ctx.scope_engine.policy.root_host
    )
    if convergence_requested:
        if client is not None and planner is not None:
            convergence_report = _converge_subdomains(
                ctx, stage_def, client, planner, candidate_hosts, tool_stats, tools_used,
                attempted_tools, failed_tools, partial_tools, notes,
                Limits.from_config(conv_cfg.get("domain_enumeration", conv_cfg)),
            )
            if convergence_report is None:
                notes.append("convergence skipped: no follow-up profiles are available")
        else:
            partial_tools.add("convergence")
            notes.append("convergence not reached: scanner gateway or command planner unavailable")

    inventory = UnifiedEndpointInventory(ctx.workspace)

    assets: list[AssetRecord] = []

    targets_discovered = len(candidate_hosts)
    targets_in_scope = 0
    targets_dns_unresolved = 0
    # Stage 02 owns the complete eligible host inventory. max_urls_per_stage is
    # a shared downstream-stage setting and must not truncate this source inventory.
    targets_limit_skipped = 0

    for host in sorted(candidate_hosts.keys()):

        probe_url = f"{parsed_seed.scheme}://{host}"

        if (
            parsed_seed.scheme == "http"
            and seed_port != 80
        ) or (
            parsed_seed.scheme == "https"
            and seed_port != 443
        ):
            probe_url += f":{seed_port}"

        probe_url += "/"

        # Every enumerator result is DNS-validated and scope-checked here.
        decision = ctx.scope_engine.evaluate_url(
            probe_url,
            check_dns=check_dns,
        )

        if not decision.allowed:
            reason_lower = str(decision.reason).lower()
            if "dns resolution failed" in reason_lower or "no valid ip addresses" in reason_lower or "resolved ip" in reason_lower:
                targets_dns_unresolved += 1
                ctx.coverage.record_skipped_check(
                    stage_def.stage_id, f"dns-validation:{host}", decision.reason,
                )
            continue

        targets_in_scope += 1

        resolved_ips = list(decision.resolved_ips)

        # In Docker the scanner has no DNS: the egress proxy resolves and validates IPs,
        # so an empty IP list is expected there and must not drop every host.
        if check_dns and not resolved_ips and not _dns_delegated_to_proxy():
            targets_dns_unresolved += 1
            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                f"dns-validation:{host}",
                "No DNS-validated IP address available",
            )

            continue

        sources = sorted(candidate_hosts[host])

        root_domain = next(
            (
                domain
                for domain in (ctx.scope_engine.policy.root_host,)
                if (
                    host == domain
                    or host.endswith("." + domain)
                )
            ),
            host,
        )

        asset = AssetRecord(
            asset_id=make_asset_id(host),
            hostname=host,
            root_domain=root_domain,
            ip_addresses=resolved_ips,
            ports=[seed_port],
            in_scope=True,
            sources=sources,
        )

        assets.append(asset)

        inventory.upsert_asset(
            host,
            root_domain=root_domain,
            ip_addresses=resolved_ips,
            ports=[seed_port],
            source=sources[0],
            in_scope=True,
        )

        ctx.coverage.record_target_tested(
            stage_def.stage_id,
            decision.normalized_url,
        )

        ep = normalize_endpoint(
            decision.normalized_url,
            scope_engine=ctx.scope_engine,
            source=sources[0],
            check_dns=check_dns,
        )

        if ep is not None:

            for src in sources[1:]:
                ep.sources.append(src)

            inventory.upsert_endpoint(ep)

    inventory.save(stage_id=stage_def.stage_id)

    payload = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "seed_target": seed_url,
        "subfinder_used": "subfinder" in tools_used,  # legacy key, kept for compatibility
        "enumeration_tools_used": sorted(tools_used),
        "enumeration_tools": {
            name: {
                "attempts": int(stats["attempts"]),
                "successful_runs": int(stats["successful_runs"]),
                "failed_runs": int(stats["failed_runs"]),
                "partial_runs": int(stats["partial_runs"]),
                "discovered_hosts": len(stats["discovered_hosts"]),
                "required": name not in _OPTIONAL_ENUMERATORS,
            }
            for name, stats in sorted(tool_stats.items())
        },
        "notes": notes,
        "convergence": convergence_report,
        "hosts": [
            asset.to_dict()
            for asset in assets
        ],
    }

    # Canonical commit is owned by PipelineOrchestrator after status and schema validation.
    # The stage runner writes its candidate artifact; the orchestrator commits all declared
    # artifacts together and records one verified stage receipt.
    from security_analyzer.core.stage_quality import attach_quality, build_domain_quality  # stage-quality hook
    attach_quality(payload, build_domain_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("discovery/subdomains.json", payload)

    subdomains_not_requested = not (
        ctx.scope_engine.policy.include_subdomains
        and ctx.scope_engine.policy.root_host
    )

    # A successful seed asset must not mask failures in required baseline sources.
    # Optional enrichment failures remain visible in telemetry/notes but do not
    # downgrade otherwise complete baseline coverage. Partial required-source
    # results remain usable downstream, but the stage must be visibly PARTIAL.
    required_tools_complete = _enumeration_tools_complete(
        attempted_tools, failed_tools, partial_tools,
    )
    status = (
        StageStatus.SUCCESS
        if assets and (subdomains_not_requested or required_tools_complete)
        else StageStatus.PARTIAL
    )

    summary = (
        f"Enumerated {len(assets)} in-scope host(s) "
        f"using {', '.join(sorted(tools_used))}"
        if tools_used
        else
        "Seeded target host(s); subdomain enumeration was not requested"
        if subdomains_not_requested and assets
        else (
            f"Seeded {len(assets)} in-scope host(s) "
            "(all external enumeration tools unavailable/skipped)"
        )
    )

    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=summary,
        artifacts=[
            "discovery/subdomains.json",
            "inventory/unified_endpoints.json",
            "inventory/contributions/domain_enumeration.json",
        ],
        reusable_partial=(
            status == StageStatus.PARTIAL
            and not tools_used
            and all(
                "not installed" in note.lower()
                or "skipped because include_subdomains" in note.lower()
                or "only cidrs are configured" in note.lower()
                for note in notes
            )
        ),
        metrics={
            # Scope-rejected discoveries are tracked separately and never inflate
            # the in-scope target denominator or the skipped-target count.
            "targets_discovered": targets_discovered,
            "targets_total": targets_in_scope,
            "targets_in_scope": targets_in_scope,
            "targets_tested": len(assets),
            "targets_skipped": max(0, targets_in_scope - len(assets)),
            "targets_dns_unresolved": targets_dns_unresolved,
            "targets_limit_skipped": targets_limit_skipped,
            "enumeration_tools_required": len(_REQUIRED_ENUMERATORS),
            "enumeration_tools_optional": sorted(_OPTIONAL_ENUMERATORS),
            "enumeration_tools_optional_failed": sorted(
                name for name in _OPTIONAL_ENUMERATORS
                if int(tool_stats.get(name, {}).get("failed_runs", 0)) > 0
            ),
            "enumeration_tools_missing": sorted(missing_tools),
            "enumeration_tool_invocations": sum(int(v["attempts"]) for v in tool_stats.values()),
            "enumeration_tools_used": len(tools_used),
            "enumeration_tools_attempted": len(attempted_tools),
            "enumeration_tools_failed": len(failed_tools),
            "enumeration_tools_failed_names": sorted(failed_tools),
            "enumeration_tools_partial": len(partial_tools),
            "enumeration_tools_partial_names": sorted(partial_tools),
        },
    )

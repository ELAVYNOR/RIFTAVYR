from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from security_analyzer.authentication.identity_context import load_auth_profiles
from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.intelligence.graphql_analyzer import GraphQlAnalyzer
from security_analyzer.intelligence.intel_artifacts import write_intel_artifacts
from security_analyzer.intelligence.js_bundle_analyzer import JsBundleAnalyzer
from security_analyzer.intelligence.openapi_analyzer import ApiOperationRecord, OpenApiAnalyzer
from security_analyzer.runtime.stage_task_journal import read_jsonl_rows
from security_analyzer.utils.http_client import ScopedHttpClient

_TEMPLATE_PARAMETER_RE = re.compile(r"\{([^{}]+)\}")
# The old pattern `id$` matched any name ending in "id" (paid, valid, grid, invalid).
_ID_PARAMETER_RE = re.compile(
    r"(?:(?i:^id$|[_-]id$|uuid|^key$|[_-]key$"
    r"|(?:user|account|order|customer|item|post|product|resource|object|session|doc|file|team|org|tenant|project|invoice|comment|ticket|message|record|entity)id$)"
    r"|[a-z]Id$|[a-z]ID$)"
)
_API_INVENTORY_PATH_RE = re.compile(
    r"^/(?:api(?:/|$)|v[1-9][0-9]*(?:/|$)|graphql(?:/|$)|oauth(?:/|$)|auth(?:/|$)|"
    r"(?:users?|accounts?|orders?|payments?|sessions?|profiles?|customers?|invoices?|"
    r"products?|projects?|admin)(?:/|$))",
    re.IGNORECASE,
)
_STATIC_ASSET_SUFFIX_RE = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot)$",
    re.IGNORECASE,
)



def _is_api_inventory_endpoint(endpoint: Any) -> bool:
    """Identify API-shaped inventory paths without treating arbitrary site pages as APIs."""
    path = str(getattr(endpoint, "path", "") or "")
    if not path.startswith("/") or _STATIC_ASSET_SUFFIX_RE.search(path):
        return False
    return bool(_API_INVENTORY_PATH_RE.match(path))


def _is_static_asset_endpoint(endpoint: Any) -> bool:
    return bool(_STATIC_ASSET_SUFFIX_RE.search(str(getattr(endpoint, "path", "") or "")))


def _inventory_api_operations(endpoints, scope_engine, *, check_dns: bool) -> list[ApiOperationRecord]:
    """Convert in-scope API-shaped inventory observations into catalog operations."""
    operations: list[ApiOperationRecord] = []
    seen: set[tuple[str, str]] = set()
    network_sources = {
        "playwright_network", "native_proxy_history", "browser_network",
        "proxy_history", "browser_capture",
    }
    for endpoint in endpoints:
        if getattr(endpoint, "excluded", False):
            continue
        if _is_static_asset_endpoint(endpoint):
            continue
        if str(getattr(endpoint, "scope_status", "in_scope")).lower() != "in_scope":
            continue
        tags = set(getattr(endpoint, "tags", []) or [])
        is_api_path = _is_api_inventory_endpoint(endpoint)
        if not tags.intersection({"api_candidate", "api_operation", "js_extracted"}) and not is_api_path:
            continue
        url = str(getattr(endpoint, "canonical_url", "") or getattr(endpoint, "url", "") or "")
        if not url or "{" in url or "}" in url:
            continue
        try:
            decision = scope_engine.evaluate_url(url, check_dns=check_dns)
        except Exception:  # noqa: BLE001,S112
            continue
        if not decision.allowed:
            continue
        method = str(getattr(endpoint, "method", "GET") or "GET").upper()
        key = (url, method)
        if key in seen:
            continue
        seen.add(key)
        sources = set(getattr(endpoint, "discovery_sources", []) or [])
        source = "browser_network" if sources.intersection(network_sources) else "observed_inventory"
        operations.append(ApiOperationRecord(
            operation_id=f"inventory.{getattr(endpoint, 'endpoint_id', len(operations))}",
            method=method,
            url=url,
            path=str(getattr(endpoint, "path", "") or urlsplit(url).path),
            source=source,
            query_params=list(getattr(endpoint, "query_param_names", []) or []),
            tags=sorted(tags | ({"api_candidate", "inventory_api_path"} if is_api_path else set())),
        ))
    return operations


def _arjun_target_url(value: str) -> str | None:
    """Return a query/fragment-free HTTP URL suitable for parameter discovery."""
    try:
        parts = urlsplit(str(value).strip())
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        if parts.username or parts.password or "{" in parts.path or "}" in parts.path:
            return None
        return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", "", ""))
    except ValueError:
        return None


def _arjun_candidates(operations, inventory, scope_engine, *, check_dns: bool) -> list[str]:
    """Select concrete, GET-only API routes; never probe generic site roots or GraphQL."""
    candidates: list[str] = []
    seen: set[str] = set()

    def add(value: str, method: str, tags=(), source: str = "") -> None:
        if str(method or "GET").upper() != "GET":
            return
        url = _arjun_target_url(value)
        if not url:
            return
        path = urlsplit(url).path.lower().rstrip("/") or "/"
        tags = set(tags or ())
        # JS route extraction includes client-side navigation routes; only send
        # concrete API resources or explicitly identified API operations to Arjun.
        api_prefix = bool(re.match(r"^/(?:api|v[1-9][0-9]*)(?:/|$)", path))
        explicit_api_operation = bool(
            tags.intersection({"api_operation", "openapi_operation", "browser_api_request"})
            or str(source).lower() in {"openapi", "browser_network"}
        )
        if not api_prefix and not explicit_api_operation:
            return
        if path == "/api" or re.fullmatch(r"/(?:api/)?v[1-9][0-9]*", path):
            return
        if re.search(r"/(?:health|healthz|readyz|livez|status|ping)$", path):
            return
        if "graphql" in path:
            return
        try:
            decision = scope_engine.evaluate_url(url, check_dns=check_dns)
        except Exception:  # noqa: BLE001
            return
        if not decision.allowed:
            return
        normalized = str(decision.normalized_url or url)
        if normalized not in seen:
            seen.add(normalized)
            candidates.append(normalized)

    for operation in operations:
        add(
            getattr(operation, "url", ""),
            getattr(operation, "method", "GET"),
            getattr(operation, "tags", ()),
            getattr(operation, "source", ""),
        )

    inventory_endpoints = inventory.get_endpoints(include_excluded=False)
    inventory_endpoints = sorted(
        inventory_endpoints,
        key=lambda endpoint: (
            0 if re.match(
                r"^/(?:api|v[1-9][0-9]*)/.+",
                str(getattr(endpoint, "path", "") or ""),
                re.IGNORECASE,
            ) else 1,
            -len(str(getattr(endpoint, "path", "") or "").split("/")),
            str(getattr(endpoint, "canonical_url", "") or getattr(endpoint, "url", "")),
        ),
    )
    for endpoint in inventory_endpoints:
        if _is_static_asset_endpoint(endpoint):
            continue
        tags = set(getattr(endpoint, "tags", []) or [])
        add(getattr(endpoint, "canonical_url", "") or getattr(endpoint, "url", ""),
            getattr(endpoint, "method", "GET"), tags)
    return candidates


def _run_arjun_parameter_discovery(ctx, stage_def, targets: list[str]) -> dict[str, Any]:
    """Run Arjun through the governed scanner gateway using configured approval mode."""
    from security_analyzer.agent_runtime.contracts import AgentRole
    from security_analyzer.runtime.result_merge import parse_tool_output
    from security_analyzer.runtime.stage_tool_client import StageToolClient

    result: dict[str, Any] = {
        "status": "not_applicable" if not targets else "pending",
        "tool": "arjun",
        "targets_considered": len(targets),
        "targets_tested": 0,
        "parameters_found": 0,
        "retry_attempts": 0,
        "results": [],
        "pending_approvals": [],
        "failures": [],
        "deferred_targets": [],
    }
    if not targets:
        result["reason"] = "No concrete, in-scope GET API endpoints were available"
        return result

    api_settings = ctx.config.get("api_js_intelligence", {})
    if not isinstance(api_settings, dict):
        result.update(
            status="failed",
            reason="api_js_intelligence settings must be a mapping",
        )
        return result
    auto_approval_value = api_settings.get("arjun_auto_approve", False)
    if type(auto_approval_value) is bool:
        auto_approve = auto_approval_value
    elif isinstance(auto_approval_value, str) and auto_approval_value.strip().lower() in {"on", "off"}:
        auto_approve = auto_approval_value.strip().lower() == "on"
    else:
        result.update(
            status="failed",
            reason="api_js_intelligence.arjun_auto_approve must be on or off",
        )
        return result

    try:
        client = StageToolClient.from_context(
            ctx, stage_def.stage_id, role=AgentRole.API_SECURITY,
        )
    except Exception as exc:  # noqa: BLE001
        result.update(status="failed", reason=f"Scanner gateway unavailable ({type(exc).__name__})")
        return result

    scanner_cfg = ctx.config.get("scanner_tools", {})
    if not isinstance(scanner_cfg, dict):
        scanner_cfg = {}
    tool_settings = scanner_cfg.get("tool_settings", {})
    if not isinstance(tool_settings, dict):
        tool_settings = {}
    arjun_settings = tool_settings.get("arjun", {})
    if not isinstance(arjun_settings, dict):
        arjun_settings = {}

    def configured_int(key: str, default: int, minimum: int = 1) -> int:
        value = arjun_settings.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            return default
        return value

    arjun_threads = configured_int("default_threads", 10)
    arjun_rate = configured_int("default_rate_limit", 50)
    arjun_timeout = configured_int("default_timeout_sec", 30, 3)
    invocation_timeout = configured_int("default_execution_timeout_sec", 120, 10)

    parameter_map: dict[tuple[str, str], list[str]] = {}
    for target_index, target in enumerate(targets):
        effective_exec_timeout = invocation_timeout
        invocation_options = {
            "threads": arjun_threads,
            "rate_limit": arjun_rate,
            "timeout_sec": arjun_timeout,
            "execution_timeout_sec": effective_exec_timeout,
        }
        invocation_kwargs = {
            "strategy_id": "api_js_intelligence/arjun/api_parameter_baseline/initial",
            "require_human_approval": not auto_approve,
            "auto_approve": auto_approve,
        }
        tool_result = client.run("arjun", target, invocation_options, **invocation_kwargs)

        def _is_execution_timeout(candidate: Any) -> bool:
            category = str(getattr(candidate, "category", ""))
            reason = str(getattr(candidate, "reason", "")).lower()
            # StageToolClient labels timed-out runs with captured stdout as
            # "partial"; distinguish that from an ordinary non-zero exit.
            return category == "timeout" or (
                category == "partial" and "exceeded its execution timeout" in reason
            )

        # Retry one transient timeout with the same bounded per-invocation
        # timeout and exact approval binding; no stage-wide deadline truncates work.
        timed_out = _is_execution_timeout(tool_result)
        if (
            not tool_result.ok
            and timed_out
        ):
            result["retry_attempts"] += 1
            tool_result = client.run("arjun", target, invocation_options, **invocation_kwargs)
            timed_out = _is_execution_timeout(tool_result)
        if not tool_result.ok and "approval_required:" in tool_result.reason:
            import re
            match = re.search(r"approval request ([a-f0-9]{16,64})", tool_result.reason)
            result["pending_approvals"].append({
                "target": target,
                "request_id": match.group(1) if match else None,
                "reason": tool_result.reason[:240],
            })
            continue
        if not tool_result.ok and tool_result.category == "not_installed":
            result["status"] = "unavailable"
            result["reason"] = "Arjun is not installed"
            continue
        if not tool_result.ok:
            failure_category = (
                "timeout" if timed_out
                else str(getattr(tool_result, "category", "failed"))
            )
            result["failures"].append({
                "target": target,
                "reason": (tool_result.reason or "Arjun returned partial output")[:240],
                "category": failure_category,
            })
            # A timeout is isolated to this optional enrichment target. Continue
            # with other eligible candidates; resource-admission failures are
            # classified and all remaining targets are explicitly accounted for.
            if tool_result.category == "budget":
                for pending_target in targets[target_index + 1:]:
                    result["failures"].append({
                        "target": pending_target,
                        "reason": "Not attempted because the scanner gateway budget was exhausted",
                        "category": "budget",
                    })
                break
            if failure_category == "timeout":
                # A timed-out invocation is accounted as one failed target.
                # Its captured stdout may be truncated and is not authoritative.
                continue
            if not tool_result.stdout.strip():
                continue

        try:
            parsed = parse_tool_output("arjun", tool_result.stdout, target=target)
        except (KeyError, TypeError, ValueError) as exc:
            result["failures"].append({
                "target": target,
                "reason": f"Arjun output parsing failed ({type(exc).__name__})",
                "category": "failed",
            })
            continue
        if parsed.malformed:
            result["failures"].append({
                "target": target,
                "reason": f"Arjun output contained {len(parsed.malformed)} malformed record(s)",
                "category": "failed",
            })
        result["targets_tested"] += 1
        names: list[str] = []
        for item in parsed.items:
            item_url = _arjun_target_url(str(item.data.get("url") or target))
            if not item_url:
                continue
            try:
                decision = ctx.scope_engine.evaluate_url(
                    item_url, check_dns=bool(ctx.config.get("scope", {}).get("check_dns", False)),
                )
            except Exception:  # noqa: BLE001,S112
                continue
            if not decision.allowed:
                continue
            name = str(item.data.get("parameter") or "").strip()
            if not name:
                continue
            if name not in names:
                names.append(name)
        if names:
            parameter_map[("GET", target)] = sorted(names, key=str.lower)
        result["results"].append({"target": target, "method": "GET", "parameters": sorted(names, key=str.lower)})
        result["parameters_found"] += len(names)

    result["parameter_map"] = [
        {"method": method, "url": url, "parameters": names}
        for (method, url), names in sorted(parameter_map.items())
    ]
    if result["pending_approvals"]:
        result["status"] = "waiting_approval"
    elif result["failures"] or result["deferred_targets"]:
        result["status"] = "partial"
    elif result["status"] not in {"unavailable", "failed"}:
        result["status"] = "completed"
    return result


def _concrete_route_variants(route_url: str, owned_ids: list[str]) -> list[str]:
    """Replace every path template token before an endpoint can enter active checks."""
    parameter_names = _TEMPLATE_PARAMETER_RE.findall(route_url)
    if not parameter_names:
        return [route_url]
    id_parameters = [name for name in parameter_names if _ID_PARAMETER_RE.search(name)]
    samples = list(dict.fromkeys(owned_ids)) if id_parameters else ["1"]
    if not samples:
        samples = ["1"]

    concrete: list[str] = []
    for sample in samples:
        candidate = route_url
        for name in parameter_names:
            replacement = quote(sample, safe="") if name in id_parameters else "1"
            candidate = candidate.replace("{" + name + "}", replacement)
        if not _TEMPLATE_PARAMETER_RE.search(candidate) and "{" not in candidate and "}" not in candidate:
            concrete.append(candidate)
    return list(dict.fromkeys(concrete))



def run_api_js_intelligence(ctx: ExecutionContext, stage_def: StageDefinition) -> StageResult:
    """`api_js_intelligence`: Build the API catalog (OpenAPI, GraphQL, JS and browser XHR) and update inventory."""
    inventory = UnifiedEndpointInventory(ctx.workspace)
    normalizer = EndpointNormalizer(
        ctx.scope_engine,
        ctx.coverage,
        check_dns=bool(ctx.config.get("scope", {}).get("check_dns", False)),
    )

    timeouts = ctx.config.get("timeouts", {})
    client = ScopedHttpClient(
        ctx.scope_engine,
        coverage=ctx.coverage,
        connect_timeout=float(timeouts.get("http_connect_sec", 10)),
        read_timeout=float(timeouts.get("http_read_sec", 20)),
        max_redirects=int(timeouts.get("max_redirects", 5)),
        check_dns=bool(ctx.config.get("scope", {}).get("check_dns", False)),
        governor=ctx.resource_governor,
        max_response_bytes=None,
        assessment_mode=get_assessment_mode(ctx.config),
    )

    check_dns = bool(ctx.config.get("scope", {}).get("check_dns", False))
    task_journal_path = "analysis/api_js_tasks.jsonl"
    prior_task_rows = [
        row for row in read_jsonl_rows(ctx.workspace, task_journal_path)
        if row.get("scan_id") == ctx.workspace.scan_id and row.get("stage_id") == stage_def.stage_id
    ]
    latest_task_rows: dict[str, dict[str, Any]] = {}
    for row in prior_task_rows:
        task_id = str(row.get("task_id") or "")
        if task_id:
            latest_task_rows[task_id] = row
    prior_outcomes = [
        row for row in latest_task_rows.values()
        if isinstance(row.get("outcome"), dict)
    ]
    prior_outcomes_by_key = {
        (str(row.get("task_type") or ""), str(row.get("target") or "")): row
        for row in prior_outcomes
    }

    def record_task_outcome(task_type: str, outcome: dict[str, Any]) -> None:
        from security_analyzer.intelligence.js_bundle_analyzer import _redact_url

        def redact_nested_urls(value: Any, key: str = "") -> Any:
            if isinstance(value, dict):
                return {name: redact_nested_urls(item, name) for name, item in value.items()}
            if isinstance(value, list):
                return [redact_nested_urls(item, key) for item in value]
            if isinstance(value, str) and (
                key in {"url", "spec_url", "source_url", "source_map_url", "matched_at"}
                or key.endswith(("_url", "_urls", "_routes"))
            ):
                return _redact_url(value)
            return value

        task_type = str(outcome.get("task_type") or task_type)
        raw_url = str(outcome.get("url") or "")
        task_id = hashlib.sha256(
            f"{task_type}\0{raw_url}".encode("utf-8", errors="replace")
        ).hexdigest()
        status = str(outcome.get("status") or "unknown")
        state = (
            "completed" if status in {
                "analyzed", "html_analyzed", "not_html", "not_found",
                "not_graphql_endpoint", "not_javascript", "not_js",
            }
            else "excluded" if status in {
                "excluded", "skipped_out_of_scope", "blocked_by_scope",
                "blocked_by_request_policy", "skipped_invalid_template",
            }
            else "pending_resume" if status in {
                "pending_resume", "not_attempted_resource_budget",
                "not_fetched_resource_budget",
            }
            else "failed"
        )
        safe_outcome = redact_nested_urls(dict(outcome))
        if raw_url:
            safe_outcome["url"] = _redact_url(raw_url)
        ctx.workspace.append_jsonl(task_journal_path, {
            "schema_version": 1,
            "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id,
            "task_id": task_id,
            "task_type": task_type,
            "target": _redact_url(raw_url) if raw_url else "",
            "state": state,
            "outcome": safe_outcome,
            "recorded_at": datetime.now(UTC).isoformat(),
        })

    all_eps = inventory.get_endpoints()
    all_base_urls = sorted({
        f"{ep.scheme}://{ep.hostname}" + (f":{ep.port}" if ep.port not in {80, 443} else "")
        for ep in all_eps
    })
    base_urls = all_base_urls
    if not base_urls:
        base_urls = [ctx.target]

    known_urls_all = [ep.url for ep in all_eps]
    known_urls = known_urls_all
    html_pages_all = [
        ep.url for ep in all_eps if ep.reachable and "html" in ep.content_type.lower()
    ]
    html_pages = html_pages_all or base_urls
    candidate_specs = [
        url for url in known_urls
        if "{" not in url and "}" not in url
        and any(marker in url.lower() for marker in ("openapi", "swagger", "api-docs"))
    ]
    candidate_gql = [
        url for url in known_urls
        if "{" not in url and "}" not in url and "graphql" in url.lower()
    ]

    from security_analyzer.intelligence.openapi_analyzer import ApiOperationRecord

    completed_openapi = {
        target for (task_type, target), row in prior_outcomes_by_key.items()
        if task_type == "openapi" and row.get("state") in {"completed", "excluded"}
    }
    completed_graphql = {
        target for (task_type, target), row in prior_outcomes_by_key.items()
        if task_type == "graphql" and row.get("state") in {"completed", "excluded"}
    }
    recovered_specs, recovered_openapi_ops, recovered_openapi_findings = [], [], []
    recovered_gql_endpoints, recovered_gql_ops, recovered_gql_findings = [], [], []
    for row in prior_outcomes:
        outcome = row.get("outcome", {})
        task_type = str(row.get("task_type") or "")
        if row.get("state") not in {"completed", "excluded"}:
            continue
        if task_type == "openapi":
            recovered_specs.extend(item for item in outcome.get("specs", []) if isinstance(item, dict))
            recovered_openapi_ops.extend(
                ApiOperationRecord(**item) for item in outcome.get("operations", [])
                if isinstance(item, dict)
            )
            recovered_openapi_findings.extend(item for item in outcome.get("findings", []) if isinstance(item, dict))
        elif task_type == "graphql":
            recovered_gql_endpoints.extend(item for item in outcome.get("endpoints", []) if isinstance(item, dict))
            recovered_gql_ops.extend(
                ApiOperationRecord(**item) for item in outcome.get("operations", [])
                if isinstance(item, dict)
            )
            recovered_gql_findings.extend(item for item in outcome.get("findings", []) if isinstance(item, dict))

    openapi_analyzer = OpenApiAnalyzer(
        client, stage_id=stage_def.stage_id, check_dns=check_dns,
        on_outcome=lambda row: record_task_outcome("openapi", row),
        completed_urls=completed_openapi,
    )
    new_specs, new_openapi_ops, new_openapi_findings = openapi_analyzer.discover_and_parse(base_urls, candidate_specs)
    specs = [*recovered_specs, *new_specs]
    openapi_ops = [*recovered_openapi_ops, *new_openapi_ops]
    openapi_findings = [*recovered_openapi_findings, *new_openapi_findings]

    graphql_analyzer = GraphQlAnalyzer(
        client, stage_id=stage_def.stage_id, check_dns=check_dns,
        on_outcome=lambda row: record_task_outcome("graphql", row),
        completed_urls=completed_graphql,
    )
    new_gql_endpoints, new_gql_ops, new_gql_findings = graphql_analyzer.analyze(base_urls, candidate_gql)
    gql_endpoints = [*recovered_gql_endpoints, *new_gql_endpoints]
    gql_ops = [*recovered_gql_ops, *new_gql_ops]
    gql_findings = [*recovered_gql_findings, *new_gql_findings]

    js_analyzer = JsBundleAnalyzer(
        client,
        stage_id=stage_def.stage_id,
        check_dns=check_dns,
        on_outcome=lambda row: record_task_outcome("javascript_bundle", row),
        completed_outcomes=prior_outcomes_by_key,
    )
    bundle_urls = js_analyzer.discover_bundle_urls(html_pages, known_urls)
    bundle_records, js_routes, js_findings = js_analyzer.analyze_bundles(bundle_urls)

    owned_ids: list[str] = []
    profiles_path = ctx.config.get("auth_profiles_path")
    if profiles_path:
        try:
            profiles, _ = load_auth_profiles(Path(str(profiles_path)))
            for profile in profiles.values():
                owned_ids.extend(
                    str(resource_id)
                    for resource_id in profile.owned_resource_ids
                    if str(resource_id)
                )
        except Exception:  # noqa: BLE001
            # The authentication lifecycle reports invalid profiles; discovery remains
            # conservative and uses the generic sample if no valid owned IDs are available.
            owned_ids = []

    # Keep every explicitly configured resource ID available for endpoint inventory.
    owned_ids = list(dict.fromkeys(owned_ids))
    id_parameter_re = _ID_PARAMETER_RE

    def _owned_id_variants(operation: ApiOperationRecord) -> list[str]:
        """Return one concrete URL per configured owned ID, never a {id} template."""
        id_params = [
            name for name in operation.path_params
            if id_parameter_re.search(str(name))
        ]
        values = owned_ids or ["1"]
        if not id_params:
            values = ["1"]

        variants: list[str] = []
        for owned_id in values:
            concrete_url = operation.url
            for param_name in operation.path_params:
                replacement = quote(owned_id, safe="") if param_name in id_params else "1"
                concrete_url = concrete_url.replace(f"{{{param_name}}}", replacement)
            if operation.query_params:
                q_str = "&".join(f"{key}=1" for key in operation.query_params)
                concrete_url = f"{concrete_url}{'&' if '?' in concrete_url else '?'}{q_str}"
            if "{" not in concrete_url and "}" not in concrete_url:
                variants.append(concrete_url)
        return list(dict.fromkeys(variants))

    # Merge all discovered API operations and JS routes into UnifiedEndpointInventory
    all_operations: list[ApiOperationRecord] = [*openapi_ops, *gql_ops]

    for route_url in js_routes:
        for concrete_route in _concrete_route_variants(route_url, owned_ids):
            ep = normalizer.normalize(
                concrete_route,
                method="GET",
                source="javascript_intel",
                stage_id=stage_def.stage_id,
                evidence_ref="analysis/javascript_intel.json",
                tags=["api_candidate", "js_extracted"],
            )
            if ep is not None:
                inventory.upsert_endpoint(ep)
                all_operations.append(
                    ApiOperationRecord(
                        operation_id=f"js.{ep.endpoint_id}",
                        method="GET",
                        url=ep.url,
                        path=ep.path,
                        source="javascript",
                        query_params=ep.query_param_names,
                        tags=["js_extracted"],
                    )
                )
    # Commit the JavaScript-derived inventory before parsing the API specs so an
    # interruption cannot erase already-normalized discoveries.
    inventory.save(stage_id=stage_def.stage_id)

    all_spec_operations = [*openapi_ops, *gql_ops]
    for op in all_spec_operations:
        # Inventory all configured owned resource IDs so later identity-aware
        # authorization checks can select the correct actor-owned resource.
        for concrete_url in _owned_id_variants(op):
            ep = normalizer.normalize(
                concrete_url,
                method=op.method,
                source=f"api_spec:{op.source}",
                stage_id=stage_def.stage_id,
                request_content_type=op.request_content_type or (
                    "application/json" if op.source == "graphql" else ""
                ),
                request_body_schema=op.request_body_schema,
                evidence_ref="analysis/api_catalog.json",
                tags=[
                    "api_operation",
                    op.source,
                    *op.tags,
                    *([f"template:{op.path}"] if op.path_params else []),
                ],
            )
            if ep is not None:
                inventory.upsert_endpoint(ep)
    inventory.save(stage_id=stage_def.stage_id)

    # Include explicit API candidates and API-shaped inventory observations.
    # Directory discovery can find real API routes even when no OpenAPI document,
    # GraphQL endpoint, or JS string literal exposes them.
    known_ops = {(o.url, o.method) for o in all_operations}
    observed_operations = _inventory_api_operations(
        inventory.get_endpoints(include_excluded=False),
        ctx.scope_engine,
        check_dns=check_dns,
    )
    for operation in observed_operations:
        key = (operation.url, operation.method)
        if key not in known_ops:
            known_ops.add(key)
            all_operations.append(operation)

    existing_operation_task_ids = {
        str(row.get("task_id")) for row in latest_task_rows.values()
        if row.get("task_type") == "api_operation" and row.get("state") == "completed"
    }
    for operation in all_operations:
        operation_data = operation.to_dict()
        operation_key = "\0".join((
            str(operation_data.get("method") or "GET").upper(),
            str(operation_data.get("url") or ""),
            str(operation_data.get("source") or ""),
            str(operation_data.get("operation_id") or ""),
        ))
        operation_task_id = hashlib.sha256(operation_key.encode("utf-8", errors="replace")).hexdigest()
        if operation_task_id not in existing_operation_task_ids:
            ctx.workspace.append_jsonl(task_journal_path, {
                "schema_version": 1,
                "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id,
                "task_id": operation_task_id,
                "task_type": "api_operation",
                "state": "completed",
                "operation": operation_data,
                "recorded_at": datetime.now(UTC).isoformat(),
            })
            existing_operation_task_ids.add(operation_task_id)


    arjun_targets = _arjun_candidates(
        all_operations, inventory, ctx.scope_engine, check_dns=check_dns,
    )
    arjun_result = _run_arjun_parameter_discovery(ctx, stage_def, arjun_targets)
    arjun_parameter_map = {
        (str(row.get("method") or "GET").upper(), str(row.get("url") or "")): list(row.get("parameters") or [])
        for row in arjun_result.get("parameter_map", []) if isinstance(row, dict)
    }
    operation_payload = [op.to_dict() for op in all_operations]
    for operation in operation_payload:
        operation_url = _arjun_target_url(str(operation.get("url") or ""))
        operation_key = (str(operation.get("method") or "GET").upper(), operation_url or "")
        operation["discovered_parameters"] = arjun_parameter_map.get(operation_key, [])

    combined_findings = [*openapi_findings, *gql_findings, *js_findings]

    analyzers = (openapi_analyzer, graphql_analyzer, js_analyzer)
    budget_exhausted = any(a.budget_exhausted for a in analyzers)
    oversize_skipped = sum(a.oversize_skipped for a in analyzers)
    analyzer_outcomes = [
        *[row.get("outcome", {}) for row in prior_outcomes if isinstance(row.get("outcome"), dict)],
        *openapi_analyzer.target_outcomes,
        *graphql_analyzer.target_outcomes,
        *js_analyzer.target_outcomes,
    ]
    incomplete_outcomes = [
        row for row in analyzer_outcomes
        if row.get("status") in {
            "request_failed", "oversize", "unsupported_or_malformed",
            "unsupported_content", "introspection_unavailable", "http_status", "http_error",
            "pending_resume", "not_fetched_resource_budget",
            "not_attempted_resource_budget",
        }
    ]
    if budget_exhausted:
        ctx.coverage.record_skipped_check(stage_def.stage_id, "http_resource_budget", "Scan-wide resource budget exhausted during API/JS discovery")
    if oversize_skipped:
        ctx.coverage.record_skipped_check(
            stage_def.stage_id, "oversize_responses",
            f"{oversize_skipped} spec/bundle/source-map response(s) exceeded the response size limit and were skipped",
        )

    api_catalog_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "assessment_mode": get_assessment_mode(ctx.config),
        "generated_at": datetime.now(UTC).isoformat(),
        "openapi_specs": specs,
        "openapi_target_outcomes": openapi_analyzer.target_outcomes,
        "graphql_endpoints": gql_endpoints,
        "graphql_target_outcomes": graphql_analyzer.target_outcomes,
        "total_operations": len(all_operations),
        "operations": operation_payload,
        "parameter_discovery": {
            key: value for key, value in arjun_result.items() if key != "parameter_map"
        },
        "findings": combined_findings,
        "budget_exhausted": budget_exhausted,
        "oversize_skipped": oversize_skipped,
        "incomplete_target_outcomes": len(incomplete_outcomes),
    }
    js_intel_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "assessment_mode": get_assessment_mode(ctx.config),
        "generated_at": datetime.now(UTC).isoformat(),
        "bundles_analyzed": len(bundle_records),
        "extracted_routes_count": len(js_routes),
        "target_outcomes": js_analyzer.target_outcomes,
        "duplicate_aliases_skipped": js_analyzer.duplicate_aliases_skipped,
        "bundles": bundle_records,
        "findings": js_findings,
    }

    from security_analyzer.core.stage_quality import attach_quality, build_api_quality  # stage-quality hook
    attach_quality(api_catalog_payload, build_api_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/api_catalog.json", api_catalog_payload)
    from security_analyzer.core.stage_quality import attach_quality, build_js_quality  # stage-quality hook
    attach_quality(js_intel_payload, build_js_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/javascript_intel.json", js_intel_payload)
    intel_artifacts = write_intel_artifacts(
        ctx.workspace, scan_id=str(getattr(ctx, "scan_id", "") or getattr(ctx.workspace, "scan_id", "") or ""),
        specs=specs, openapi_ops=openapi_ops, openapi_findings=openapi_findings,
        gql_endpoints=gql_endpoints, gql_ops=gql_ops, gql_findings=gql_findings,
        bundle_records=bundle_records, js_routes=js_routes, js_findings=js_findings,
    )
    inv_saved = inventory.save(stage_id=stage_def.stage_id)

    no_discovery = not all_operations and not bundle_records
    # Arjun is supplementary parameter enrichment. Unavailable, unauthorized,
    # or failed invocations remain visible as PARTIAL rather than implying coverage.
    arjun_status = str(arjun_result.get("status", "unknown"))
    arjun_failures = arjun_result.get("failures", [])
    arjun_deferred = arjun_result.get("deferred_targets", [])
    arjun_pending = arjun_result.get("pending_approvals", [])
    arjun_accounted = (
        int(arjun_result.get("targets_tested", 0) or 0)
        + len(arjun_failures)
        + len(arjun_deferred)
        + len(arjun_pending)
    )
    arjun_reusable_partial = (
        arjun_status == "partial"
        and bool(arjun_failures or arjun_deferred)
        and not arjun_pending
        and arjun_accounted == int(arjun_result.get("targets_considered", 0) or 0)
        and all(
            isinstance(item, dict)
            and item.get("category") in {"timeout", "partial", "failed", "budget"}
            for item in arjun_failures
        )
        and not (budget_exhausted or oversize_skipped)
    )
    arjun_incomplete = arjun_status in {
        "partial", "waiting_approval", "unavailable", "failed",
    }
    status = (
        StageStatus.PARTIAL
        if budget_exhausted or oversize_skipped or incomplete_outcomes
        or not base_urls or arjun_incomplete
        else StageStatus.SUCCESS
    )
    bundle_outcomes = [
        outcome for outcome in js_analyzer.target_outcomes
        if outcome.get("task_type") == "javascript_bundle"
    ]
    bundle_attempted = sum(1 for outcome in bundle_outcomes if outcome.get("attempted") is True)
    bundle_not_attempted = sum(1 for outcome in bundle_outcomes if outcome.get("attempted") is False)
    excluded_statuses = {
        "excluded", "skipped_out_of_scope", "blocked_by_scope",
        "blocked_by_request_policy", "skipped_invalid_template",
    }
    pending_statuses = {
        "pending_resume", "not_fetched_resource_budget",
        "not_attempted_resource_budget",
    }
    completed_statuses = {
        "analyzed", "html_analyzed", "not_html", "not_found",
        "not_graphql_endpoint",
    }
    targets_excluded = sum(1 for row in analyzer_outcomes if row.get("status") in excluded_statuses)
    targets_pending = sum(1 for row in analyzer_outcomes if row.get("status") in pending_statuses)
    targets_completed = sum(1 for row in analyzer_outcomes if row.get("status") in completed_statuses)
    targets_failed = len(incomplete_outcomes) - targets_pending
    targets_total = len(analyzer_outcomes) + int(arjun_result.get("targets_considered", 0) or 0)
    targets_tested = sum(1 for row in analyzer_outcomes if row.get("attempted") is True) + int(arjun_result.get("targets_tested", 0) or 0)
    targets_skipped = targets_excluded + targets_failed + targets_pending
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Cataloged {len(all_operations)} API operation(s) ({len(specs)} OpenAPI spec(s), "
            f"{len(gql_endpoints)} GraphQL endpoint(s), {len(bundle_records)} JS bundle(s)); "
            f"inventory now has {inv_saved['summary']['total_endpoints']} endpoint(s)"
            + (f"; Arjun tested {arjun_result.get('targets_tested', 0)} endpoint(s) and found {arjun_result.get('parameters_found', 0)} parameter(s)" if arjun_result.get("status") in {"completed", "partial"} else "")
            + ("; Arjun is waiting for explicit human approval" if arjun_result.get("status") == "waiting_approval" else "")
            + ("; Arjun is unavailable" if arjun_result.get("status") == "unavailable" else "")
            + ("; Arjun scanner gateway or execution failed" if arjun_result.get("status") == "failed" else "")
            + (
                f"; Arjun parameter discovery incomplete: {len(arjun_failures)} timed-out/failed target(s), "
                f"{len(arjun_deferred)} deferred/pending target(s)"
                if arjun_status == "partial" else ""
            )
            + ("; no API operations or JavaScript bundles were discovered" if no_discovery else "")
        ),
        artifacts=["analysis/api_catalog.json", "analysis/javascript_intel.json", task_journal_path, *intel_artifacts, "inventory/unified_endpoints.json", "inventory/contributions/api_js_intelligence.json"],
        metrics={
            "targets_total": targets_total,
            "targets_tested": targets_tested,
            "targets_skipped": targets_skipped,
            "targets_completed": targets_completed + int(arjun_result.get("targets_tested", 0) or 0),
            "targets_excluded": targets_excluded,
            "targets_failed": targets_failed + len(arjun_failures),
            "targets_pending": targets_pending + len(arjun_deferred) + len(arjun_pending),
            "operations_cataloged": len(all_operations),
            "bundle_targets_attempted": bundle_attempted,
            "bundle_targets_not_attempted": bundle_not_attempted,
            "bundle_targets_analyzed": len(bundle_records),
            "bundle_http_errors": sum(
                1 for outcome in js_analyzer.target_outcomes
                if outcome.get("status") == "http_error"
                and outcome.get("task_type") == "javascript_bundle"
            ),
            "bundle_request_failures": sum(
                1 for outcome in js_analyzer.target_outcomes
                if outcome.get("status") == "request_failed"
                and outcome.get("task_type") == "javascript_bundle"
            ),
            "oversize_skipped": oversize_skipped,
            "arjun_targets_total": arjun_result.get("targets_considered", 0),
            "arjun_targets_tested": arjun_result.get("targets_tested", 0),
            "arjun_parameters_found": arjun_result.get("parameters_found", 0),
            "arjun_status": arjun_result.get("status", "unknown"),
            "arjun_failures": len(arjun_failures),
            "arjun_targets_deferred": len(arjun_deferred),
            "arjun_targets_accounted": arjun_accounted,
            "arjun_approval_pending": len(arjun_pending),
            "api_js_tasks_total": len(analyzer_outcomes),
            "api_js_tasks_incomplete": len(incomplete_outcomes),
        },
        reusable_partial=arjun_reusable_partial,
    )

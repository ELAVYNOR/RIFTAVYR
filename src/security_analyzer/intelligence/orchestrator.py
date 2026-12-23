"""Stage-level coordinator for Step 6 adaptive intelligence artifacts."""
from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.intelligence.attack_graph import build_attack_surface_graph
from security_analyzer.intelligence.coverage_engine import CoverageEngine
from security_analyzer.intelligence.investigation_memory import InvestigationMemory
from security_analyzer.intelligence.priority_engine import PriorityEngine

logger = logging.getLogger(__name__)

_ARTIFACT_PRODUCERS = {
    "analysis/api_catalog.json": "api_js_intelligence",
    "analysis/javascript_intel.json": "api_js_intelligence",
    "analysis/source_intake.json": "source_intake_analysis",
    "analysis/threat_model.json": "threat_model_planning",
    "analysis/dns_infrastructure.json": "dns_intelligence_validation",
    "discovery/redirects.json": "redirect_analysis",
    "browser/crawl_routes.json": "browser_capture",
    "browser/proxy_history_summary.json": "browser_capture",
    "analysis/source_runtime_correlation.json": "source_runtime_correlation",
    "analysis/source_runtime_correlations.json": "source_runtime_correlation",  # legacy artifact read compatibility
}


def _load_validated(workspace) -> dict[str, Any]:
    from security_analyzer.core.stage_registry import load_validated_stage_artifact
    result = {}
    for relative, producer in _ARTIFACT_PRODUCERS.items():
        try:
            payload = load_validated_stage_artifact(workspace, producer, relative)
            if payload is not None:
                result[relative] = payload
        except Exception:
            logger.debug("Validated artifact unavailable: %s", relative, exc_info=True)
    return result


def _load_proxy_rows(workspace, allowed_hosts: set[str]) -> list[dict[str, Any]]:
    path = workspace.resolve_path("logs/proxy_history.jsonl")
    if not path.is_file():
        return []
    rows = []
    try:
        with path.open("r", encoding="utf-8") as stream:
            for line in stream:
                if len(line) > 32 * 1024:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(row, dict):
                    continue
                host = str(row.get("host") or "").lower().rstrip(".")
                url = str(row.get("url") or "")
                parsed_host = (urlsplit(url).hostname or "").lower().rstrip(".") if url else host
                if parsed_host not in allowed_hosts:
                    continue
                # Native proxy log records are metadata-only. Do not infer raw traffic.
                rows.append({
                    "id": str(row.get("request_id_hash") or "")[:128],
                    "url": url, "method": str(row.get("method") or "GET")[:16],
                    "status": str(row.get("status") or "")[:32],
                    "event": str(row.get("event") or "")[:64],
                })
    except OSError:
        logger.warning("Could not read proxy metadata history", exc_info=True)
    return rows



def _load_burp_rows(limit: int = 100) -> tuple[list[dict[str, Any]], str]:
    """Fetch every available page of metadata-only Burp history.

    Older bridges expose only a single /history?limit= endpoint. In that case
    the first page is retained but explicitly marked partial rather than being
    represented as complete history.
    """
    try:
        from security_analyzer.integrations.proxy.config import ProxyConfig
        config = ProxyConfig.from_env()
        if not config.use_burp():
            return [], "not_configured"
        import asyncio
        from concurrent.futures import ThreadPoolExecutor

        from security_analyzer.integrations.proxy.burp_client import BurpBackend

        async def fetch():
            backend = BurpBackend(base_url=config.burp_url, token=config.burp_token, timeout=8)
            try:
                await asyncio.wait_for(backend.connect(), timeout=8)
                rows: list[dict[str, Any]] = []
                seen_ids: set[str] = set()
                offset = 0
                cursor = None
                while True:
                    try:
                        page = await asyncio.wait_for(
                            backend.list_requests_page(limit=limit, offset=offset, cursor=cursor),
                            timeout=8,
                        )
                    except Exception as pagination_error:  # noqa: BLE001
                        # Legacy bridge fallback is intentionally partial because
                        # it cannot prove that its single page is the full history.
                        legacy_rows = await asyncio.wait_for(
                            backend.list_requests(limit=limit), timeout=8
                        )
                        return legacy_rows, f"partial:pagination_unsupported:{type(pagination_error).__name__}"

                    page_rows = page.get("requests") or []
                    new_rows = []
                    for row in page_rows:
                        request_id = str(row.get("id") or "")
                        if not request_id or request_id in seen_ids:
                            rows.extend(new_rows)
                            return rows, "partial:pagination_duplicate_or_invalid_id"
                        seen_ids.add(request_id)
                        new_rows.append(row)
                    rows.extend(new_rows)
                    if not page.get("has_more"):
                        return rows, "available"
                    next_cursor = page.get("next_cursor")
                    if next_cursor:
                        if next_cursor == cursor:
                            return rows, "partial:pagination_cursor_stalled"
                        cursor = next_cursor
                    else:
                        if not new_rows:
                            return rows, "partial:pagination_empty_page"
                        offset += len(new_rows)
            finally:
                await backend.close()

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            rows, state = asyncio.run(fetch())
        else:
            with ThreadPoolExecutor(max_workers=1) as pool:
                rows, state = pool.submit(asyncio.run, fetch()).result()
        safe_rows = []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            safe_rows.append({
                "id": _safe_id(row.get("id")),
                "url": str(row.get("url") or ""),
                "method": str(row.get("method") or "GET"),
                "status": row.get("status") if type(row.get("status")) is int else None,
                "source_provider": "burp",
            })
        return safe_rows, state
    except Exception as exc:  # noqa: BLE001
        logger.info("Burp history metadata hydration unavailable: %s", type(exc).__name__)
        return [], f"unavailable:{type(exc).__name__}"


def _safe_id(value: Any) -> str:
    return "".join(ch for ch in str(value or "") if ch.isalnum() or ch in "._~-")[:128]

def _correlate_workspace(workspace, artifacts: dict[str, Any], allowed_hosts: set[str]) -> dict[str, Any]:
    from security_analyzer.integrations.proxy.traffic_correlator import TrafficCorrelator
    browser = artifacts.get("browser/crawl_routes.json", {})
    api = artifacts.get("analysis/api_catalog.json", {})
    source = artifacts.get("analysis/source_runtime_correlation.json") or artifacts.get("analysis/source_runtime_correlations.json", {})
    browser_rows = browser.get("network_exchanges", []) if isinstance(browser, dict) else []
    api_rows = api.get("operations", []) if isinstance(api, dict) else []
    source_rows = source.get("correlations", []) if isinstance(source, dict) else []
    proxy_rows = _load_proxy_rows(workspace, allowed_hosts)
    burp_rows, burp_state = _load_burp_rows()
    proxy_rows.extend(burp_rows)

    def filtered(rows):
        accepted = []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or row.get("sanitized_url") or row.get("canonical_url") or row.get("endpoint") or "")
            host = (urlsplit(url).hostname or "").lower().rstrip(".") if url else ""
            if host and host not in allowed_hosts:
                continue
            if url and not host:
                continue
            accepted.append(row)
        return accepted

    result = TrafficCorrelator().correlate(
        browser_exchanges=filtered(browser_rows), proxy_exchanges=filtered(proxy_rows),
        api_endpoints=filtered(api_rows), source_references=filtered(source_rows),
    )
    result.update({
        "schema_version": "1.0", "scan_id": workspace.scan_id,
        "status": "metadata_correlation_hypotheses_only",
        "raw_proxy_bodies_loaded": False,
        "scope_basis": "canonical in-scope endpoint inventory",
        "burp_history_state": burp_state,
        "burp_history_complete": burp_state == "available",
        "burp_history_metadata_records": len(burp_rows),
        "raw_burp_requests_persisted": False,
    })
    workspace.write_json_atomic("analysis/proxy_traffic_correlation.json", result)
    return result


def refresh_scan_intelligence(workspace, *, artifacts: dict[str, Any] | None = None,
                              max_priority_tasks: int | None = None, budget_units: int | None = None,
                              memory_ttl_days: dict[str, int] | None = None) -> dict[str, Any]:
    """Refresh graph, coverage, priorities and memory summaries for one scan.

    Only validated stage artifacts and the canonical inventory are consumed.
    This function is safe to call at `authorization_idor` and again before final reporting.
    """
    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory

    artifact_map = artifacts if artifacts is not None else _load_validated(workspace)
    inventory = UnifiedEndpointInventory(workspace)
    assets = [row.to_dict() for row in inventory.all_assets()]
    endpoints = [row.to_dict() for row in inventory.all_endpoints()]
    eligible_hosts = {
        str(row.get("hostname") or "").lower().rstrip(".")
        for row in endpoints if row.get("scope_status") == "in_scope" and not row.get("excluded", False)
    }
    eligible_hosts.update(
        str(row.get("hostname") or "").lower().rstrip(".")
        for row in assets if row.get("in_scope") is True
    )
    eligible_hosts.discard("")

    coverage = CoverageEngine(workspace).persist()
    correlation = _correlate_workspace(workspace, artifact_map, eligible_hosts)
    # Correlation is an auxiliary artifact; it never adds hosts or endpoints to scope.
    artifact_map = dict(artifact_map)
    artifact_map["analysis/proxy_traffic_correlation.json"] = correlation

    # Fingerprint endpoint behavior as well as detected technologies. A changed
    # method/path/content type/status/schema/auth context invalidates old memory.
    import hashlib
    endpoint_fingerprints = {}
    assets_by_host = {str(row.get("hostname") or "").lower().rstrip("."): row for row in assets}
    for endpoint in endpoints:
        if endpoint.get("scope_status") != "in_scope" or endpoint.get("excluded", False):
            continue
        endpoint_id = str(endpoint.get("endpoint_id") or "")
        host = str(endpoint.get("hostname") or "").lower().rstrip(".")
        asset = assets_by_host.get(host, {})
        material = {
            "technologies": sorted(str(v) for v in (asset.get("technologies") or []) if v),
            "method": endpoint.get("method"), "path": endpoint.get("path"),
            "content_type": endpoint.get("content_type"),
            "request_content_type": endpoint.get("request_content_type"),
            "status_codes": sorted(endpoint.get("status_codes") or []),
            "body_schema_keys": sorted(str(k) for k in (endpoint.get("request_body_schema") or {})),
            "auth_contexts": sorted(str(v) for v in (endpoint.get("auth_contexts") or [])),
        }
        if endpoint_id:
            endpoint_fingerprints[endpoint_id] = hashlib.sha256(
                json.dumps(material, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()[:24]
    workspace.write_json_atomic("analysis/endpoint_fingerprints.json", {
        "schema_version": "1.0", "scan_id": workspace.scan_id,
        "endpoints": endpoint_fingerprints,
    })
    memory = InvestigationMemory(workspace, ttl_days=memory_ttl_days)
    # Only `evidence_verification` registry rows can create verified facts in persistent memory.
    for test in coverage.get("tests", []):
        if not isinstance(test, dict) or test.get("verification_status") != "VERIFIED" or not test.get("finding_id"):
            continue
        try:
            memory.record_verified_fact(
                endpoint_id=str(test.get("endpoint_id") or ""),
                vulnerability_class=str(test.get("vulnerability_class") or ""),
                finding_id=str(test.get("finding_id") or ""),
                content=(f"`evidence_verification` verified {test.get('vulnerability_class')} on endpoint "
                         f"{test.get('endpoint_id')}; finding {test.get('finding_id')}"),
                evidence_refs=tuple(test.get("evidence_ids") or ()),
            )
        except (ValueError, PermissionError):
            logger.debug("Verified memory record not created for a non-matching `evidence_verification` row")
    invalidated = 0
    for endpoint_id, fingerprint in endpoint_fingerprints.items():
        invalidated += memory.invalidate_endpoint(
            endpoint_id, current_fingerprint=fingerprint,
            reason="endpoint behavior or technology fingerprint changed; historical context requires revalidation",
        )

    graph = build_attack_surface_graph(
        scan_id=workspace.scan_id, assets=assets, endpoints=endpoints,
        artifacts=artifact_map, coverage=coverage,
    )
    priorities = PriorityEngine().rank(
        graph=graph, coverage=coverage,
        max_tasks=max_priority_tasks, budget_units=budget_units,
    )
    workspace.write_json_atomic("analysis/attack_surface_graph.json", graph)
    workspace.write_json_atomic("analysis/investigation_priorities.json", priorities)
    memory_summary = memory.summary()
    summary = {
        "schema_version": "1.0", "scan_id": workspace.scan_id,
        "status": "adaptive_intelligence_snapshot",
        "graph": graph.get("summary", {}),
        "coverage": coverage.get("counts", {}),
        "priorities": {"candidate_count": priorities.get("candidate_count", 0),
                       "selected_count": priorities.get("selected_count", 0),
                       "budget": priorities.get("budget", {})},
        "memory": memory_summary,
        "memory_records_invalidated": invalidated,
        "scope_expansion": False,
        "permissions_granted": False,
        "findings_confirmed": 0,
    }
    workspace.write_json_atomic("analysis/adaptive_intelligence.json", summary)
    return {
        "graph": graph, "coverage": coverage, "priorities": priorities,
        "memory": memory_summary, "summary": summary,
        "artifacts": [
            "analysis/attack_surface_graph.json",
            "analysis/investigation_coverage.json",
            "analysis/investigation_priorities.json",
            "analysis/proxy_traffic_correlation.json",
            "analysis/adaptive_intelligence.json",
            "analysis/endpoint_fingerprints.json",
        ],
    }

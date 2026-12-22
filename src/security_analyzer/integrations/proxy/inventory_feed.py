"""Automatic feed from proxy/native history into the endpoint inventory.

Uses the shared EndpointNormalizer, so scope enforcement and URL redaction are
identical to every other discovery source. Works with the native backend and
therefore needs no Burp.
"""
from __future__ import annotations

import logging
from typing import Any

from security_analyzer.integrations.proxy.native_backend import NativeBrowserBackend
from security_analyzer.integrations.proxy.traffic_correlator import TrafficCorrelator

logger = logging.getLogger(__name__)

CORRELATION_ARTIFACT = "browser/native_traffic_correlation.json"


def feed_inventory_from_history(ctx, stage_id: str, *, inventory=None,
                                limit: int = 5000) -> dict[str, Any]:
    """Normalize captured history rows into inventory endpoints and correlate them.

    Returns a small summary; never raises for a single bad row.
    """
    from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer

    backend = NativeBrowserBackend(ctx.workspace)
    rows = backend.history_rows(limit)
    normalizer = EndpointNormalizer(ctx.scope_engine, getattr(ctx, "coverage", None), check_dns=False)
    added = skipped = 0
    seen: set[tuple[str, str]] = set()
    browser_rows: list[dict[str, Any]] = []
    for row in rows:
        url = str(row.get("url") or "")
        method = str(row.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")) or (method, url) in seen:
            continue
        seen.add((method, url))
        browser_rows.append({"url": url, "method": method,
                             "id": row.get("request_id_hash") or ""})
        try:
            endpoint = normalizer.normalize(
                url, method=method, source="native_proxy_history",
                stage_id=stage_id, evidence_ref="logs/proxy_history.jsonl",
                tags=["proxy_history"], check_dns=False,
            )
        except (ValueError, TypeError) as exc:
            logger.debug("history row skipped: %s", type(exc).__name__)
            skipped += 1
            continue
        if endpoint is None:
            skipped += 1
            continue
        if inventory is not None:
            inventory.upsert_endpoint(endpoint)
        added += 1
    if inventory is not None and added:
        inventory.save(stage_id=stage_id)
    correlation = TrafficCorrelator().correlate(browser_exchanges=browser_rows)
    ctx.workspace.write_json_atomic(CORRELATION_ARTIFACT, {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_id, **correlation,
    })
    return {"history_rows": len(rows), "endpoints_added": added, "skipped": skipped,
            "correlated_pairs": correlation["summary"]["correlated_pairs"]}

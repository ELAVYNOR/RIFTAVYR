"""Bounded cross-source HTTP traffic correlation.

Correlation preserves source, request provenance and identity boundaries. It
links observations; it never infers vulnerability status.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any
from urllib.parse import parse_qsl, urlsplit

_SECRET = re.compile(
    r"(?:token|secret|password|passwd|api.?key|session|cookie|auth|csrf|xsrf|jwt|otp|code|nonce)",
    re.I,
)


def _endpoint_key(method: str, url: str) -> tuple[str, str, int, str, str]:
    parsed = urlsplit(str(url or ""))
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        port = -1
    path = re.sub(r"/\d+(?=/|$)", "/{id}", parsed.path or "/")
    return str(method or "GET").upper(), scheme, port, host, path


def _params(url: str) -> set[str]:
    return {
        key for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)
        if key and not _SECRET.search(key)
    }


class TrafficCorrelator:
    """Build provenance-preserving links with strict work and output bounds."""

    def correlate(
        self,
        *,
        browser_exchanges: list[dict] | None = None,
        proxy_exchanges: list[dict] | None = None,
        api_endpoints: list[dict] | None = None,
        source_references: list[dict] | None = None,
    ) -> dict[str, Any]:
        sources = {
            "browser": browser_exchanges or [],
            "proxy": proxy_exchanges or [],
            "api": api_endpoints or [],
            "source": source_references or [],
        }
        # endpoint key -> source -> every distinct observation.
        index: dict[tuple[str, str, int, str, str], dict[str, list[dict]]] = defaultdict(
            lambda: defaultdict(list)
        )
        nodes: dict[str, dict] = {}
        input_count = 0
        dropped_rows = 0

        for source_name, rows in sources.items():
            if not isinstance(rows, list):
                continue
            for row in rows:
                input_count += 1
                if not isinstance(row, dict):
                    dropped_rows += 1
                    continue
                url = str(
                    row.get("url") or row.get("canonical_url") or row.get("endpoint") or ""
                )
                if not url.startswith(("http://", "https://")):
                    dropped_rows += 1
                    continue
                method = str(row.get("method") or "GET").upper()
                key = _endpoint_key(method, url)
                if key[2] < 1 or not key[3]:
                    dropped_rows += 1
                    continue
                params = sorted(_params(url) | {
                    str(item) for item in row.get("parameter_names", [])
                    if isinstance(item, str) and item and not _SECRET.search(item)
                })
                reference = str(
                    row.get("id") or row.get("request_id") or row.get("source_id") or ""
                )
                identity_id = str(row.get("identity_id") or "") or "anonymous"
                material = "\\x1f".join((
                    source_name, *map(str, key), ",".join(params),
                    identity_id, reference,
                ))
                node_id = hashlib.sha256(material.encode()).hexdigest()[:24]
                if node_id in nodes:
                    continue
                source_group = index[key][source_name]
                node = {
                    "node_id": node_id,
                    "source": source_name,
                    "method": method,
                    "scheme": key[1],
                    "port": key[2],
                    "host": key[3],
                    "path": key[4],
                    "parameter_names": params,
                    "reference": reference,
                    "identity_id": None if identity_id == "anonymous" else identity_id,
                }
                nodes[node_id] = node
                source_group.append(node)

        edges: list[dict] = []
        for key, source_groups in index.items():  # noqa: B007
            if len(source_groups) < 2:
                continue
            source_names = sorted(source_groups)
            for left_index, left_source in enumerate(source_names):
                for right_source in source_names[left_index + 1:]:
                    for left in source_groups[left_source]:
                        for right in source_groups[right_source]:
                            # Distinct identities are useful correlation context,
                            # but they must never be collapsed into one observation.
                            shared = sorted(
                                set(left["parameter_names"]) & set(right["parameter_names"])
                            )
                            edges.append({
                                "from": left["node_id"],
                                "to": right["node_id"],
                                "relation": "same_method_host_path",
                                "shared_parameter_names": shared,
                                "identity_comparison": (
                                    "same" if left["identity_id"] == right["identity_id"]
                                    else "different"
                                ),
                            })
        return {
            "nodes": list(nodes.values()),
            "edges": edges,
            "summary": {
                "source_counts": {
                    name: sum(1 for node in nodes.values() if node["source"] == name)
                    for name in sources
                },
                "correlated_pairs": len(edges),
                "distinct_endpoints": len(index),
                "input_rows": input_count,
                "invalid_rows": dropped_rows,
                "truncated": False,
            },
        }

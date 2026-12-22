from __future__ import annotations

from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import requests

from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.intelligence.openapi_analyzer import ApiOperationRecord, is_oversize_error
from security_analyzer.utils.http_client import ScopedHttpClient

COMMON_GRAPHQL_PATHS: tuple[str, ...] = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphql/api",
)

from security_analyzer.utils.request_safety import (  # noqa: E402
    GRAPHQL_BOUNDED_INTROSPECTION_QUERY,
    GRAPHQL_TYPENAME_QUERY,
)

TYPENAME_QUERY = GRAPHQL_TYPENAME_QUERY
BOUNDED_INTROSPECTION_QUERY = GRAPHQL_BOUNDED_INTROSPECTION_QUERY



def _type_ref_label(type_ref: Any) -> tuple[str, str]:
    """Return the named GraphQL type and outer named kind from a bounded type-ref chain."""
    current = type_ref
    outer_kind = str(current.get("kind", "")) if isinstance(current, dict) else ""
    while isinstance(current, dict):
        if current.get("name"):
            return outer_kind or str(current.get("kind", "")), str(current["name"])
        current = current.get("ofType")
    return outer_kind, ""


def _field_is_object(field: dict[str, Any], type_by_name: dict[str, dict[str, Any]]) -> bool:
    kind, name = _type_ref_label(field.get("type"))
    named = type_by_name.get(name, {})
    return str(named.get("kind", "")) in {"OBJECT", "INTERFACE", "UNION"} or kind in {"OBJECT", "INTERFACE", "UNION"}


class GraphQlAnalyzer:
    """Detects GraphQL endpoints, tests read-only introspection exposure, and extracts query/mutation operations."""

    def __init__(
        self,
        client: ScopedHttpClient,
        stage_id: str = "api_js_intelligence",
        *,
        check_dns: bool = True,
        on_outcome: Callable[[dict[str, Any]], None] | None = None,
        completed_urls: set[str] | None = None,
    ) -> None:
        self.client = client
        self.stage_id = stage_id
        self.check_dns = check_dns
        self.budget_exhausted = False
        self.oversize_skipped = 0
        self.target_outcomes: list[dict[str, Any]] = []
        self.on_outcome = on_outcome
        self.completed_urls = set(completed_urls or ())

    def _record_outcome(self, url: str, status: str, **details: Any) -> None:
        row = {"url": url, "status": status, **details}
        self.target_outcomes.append(row)
        if self.on_outcome is not None:
            self.on_outcome(row)

    def analyze(
        self,
        base_urls: list[str],
        candidate_graphql_urls: list[str] | None = None,
    ) -> tuple[list[dict[str, Any]], list[ApiOperationRecord], list[dict[str, Any]]]:
        candidates: list[str] = []
        seen: set[str] = set()

        for u in candidate_graphql_urls or []:
            if self.client.scope_engine.evaluate_url(u, check_dns=self.check_dns).allowed and u not in seen:
                seen.add(u)
                candidates.append(u)

        for base in base_urls:
            parsed = urlsplit(base)
            if not parsed.scheme or not parsed.netloc:
                continue
            origin = f"{parsed.scheme}://{parsed.netloc}"
            for suffix in COMMON_GRAPHQL_PATHS:
                full = urljoin(origin, suffix)
                if self.client.scope_engine.evaluate_url(full, check_dns=self.check_dns).allowed and full not in seen:
                    seen.add(full)
                    candidates.append(full)

        endpoints_info: list[dict[str, Any]] = []
        operations: list[ApiOperationRecord] = []
        findings: list[dict[str, Any]] = []

        for candidate_index, gql_url in enumerate(candidates):
            if gql_url in self.completed_urls:
                continue
            operation_start = len(operations)
            finding_start = len(findings)
            endpoint_start = len(endpoints_info)
            try:
                probe = self.client.request(
                    "POST",
                    gql_url,
                    stage_id=self.stage_id,
                    json_body=TYPENAME_QUERY,
                    headers={"Accept": "application/json"},
                    allow_readonly_graphql_introspection=True,
                )
            except ResourceLimitExceeded as exc:
                if is_oversize_error(exc):
                    self.oversize_skipped += 1
                    self._record_outcome(gql_url, "oversize", reason=str(exc))
                    continue
                self.budget_exhausted = True
                self._record_outcome(gql_url, "pending_resume", reason=str(exc))
                for pending_url in candidates[candidate_index + 1:]:
                    self._record_outcome(pending_url, "pending_resume", reason="HTTP resource admission exhausted")
                break
            except (ScopeViolationError, requests.RequestException) as exc:
                self._record_outcome(gql_url, "request_failed", reason=f"{type(exc).__name__}: {exc}")
                continue

            if probe.status_code not in {200, 400}:
                self._record_outcome(gql_url, "not_found" if probe.status_code == 404 else "http_status", http_status=int(probe.status_code))
                continue

            try:
                body = probe.json()
            except ValueError:
                self._record_outcome(gql_url, "unsupported_or_malformed", http_status=int(probe.status_code))
                continue

            if not isinstance(body, dict) or not isinstance(body.get("data"), dict) or "__typename" not in body["data"]:
                self._record_outcome(gql_url, "not_graphql_endpoint", http_status=int(probe.status_code))
                continue

            # Confirmed GraphQL endpoint; test bounded schema introspection
            introspection_enabled = False
            query_fields: list[str] = []
            mutation_fields: list[str] = []
            query_field_records: list[dict[str, Any]] = []
            mutation_field_records: list[dict[str, Any]] = []

            try:
                intro_resp = self.client.request(
                    "POST",
                    gql_url,
                    stage_id=self.stage_id,
                    json_body=BOUNDED_INTROSPECTION_QUERY,
                    headers={"Accept": "application/json"},
                    allow_readonly_graphql_introspection=True,
                )
                if intro_resp.status_code == 200:
                    intro_json = intro_resp.json()
                    schema_data = (intro_json.get("data") or {}).get("__schema") if isinstance(intro_json, dict) and isinstance(intro_json.get("data"), dict) else None
                    if isinstance(schema_data, dict):
                        introspection_enabled = True
                        q_type_name = ((schema_data.get("queryType") or {}).get("name")) or "Query"
                        m_type_name = ((schema_data.get("mutationType") or {}).get("name")) or "Mutation"
                        type_by_name = {
                            str(item.get("name")): item
                            for item in (schema_data.get("types") or [])
                            if isinstance(item, dict) and isinstance(item.get("name"), str)
                        }
                        query_field_records: list[dict[str, Any]] = []
                        mutation_field_records: list[dict[str, Any]] = []
                        for t_obj in (schema_data.get("types") or []):
                            if not isinstance(t_obj, dict):
                                continue
                            t_name = str(t_obj.get("name", ""))
                            if t_name not in {q_type_name, m_type_name}:
                                continue
                            target = query_field_records if t_name == q_type_name else mutation_field_records
                            for field_obj in (
                                t_obj.get("fields")
                                if isinstance(t_obj.get("fields"), list)
                                else []
                            ):
                                if not isinstance(field_obj, dict) or not isinstance(field_obj.get("name"), str):
                                    continue
                                args: list[dict[str, Any]] = []
                                for arg in (field_obj.get("args") if isinstance(field_obj.get("args"), list) else []):
                                    if not isinstance(arg, dict) or not isinstance(arg.get("name"), str):
                                        continue
                                    arg_kind, arg_name = _type_ref_label(arg.get("type"))
                                    args.append({
                                        "name": arg["name"],
                                        "type": arg_name,
                                        "required": arg_kind == "NON_NULL" and arg.get("defaultValue") is None,
                                    })
                                return_kind, return_name = _type_ref_label(field_obj.get("type"))
                                target.append({
                                    "name": field_obj["name"],
                                    "args": args,
                                    "return_kind": return_kind,
                                    "return_type": return_name,
                                    "returns_object": _field_is_object(field_obj, type_by_name),
                                })
                        query_field_records = sorted(query_field_records, key=lambda item: item["name"])
                        mutation_field_records = sorted(mutation_field_records, key=lambda item: item["name"])
                        query_fields = [item["name"] for item in query_field_records]
                        mutation_fields = [item["name"] for item in mutation_field_records]
            except ResourceLimitExceeded as exc:
                introspection_enabled = False
                if is_oversize_error(exc):
                    self.oversize_skipped += 1
                else:
                    self.budget_exhausted = True
            except Exception:  # noqa: BLE001
                introspection_enabled = False

            parsed_path = urlsplit(gql_url).path or "/graphql"
            endpoints_info.append(
                {
                    "url": gql_url,
                    "introspection_enabled": introspection_enabled,
                    "query_fields_count": len(query_fields),
                    "mutation_fields_count": len(mutation_fields),
                    "query_fields": query_fields,
                    "mutation_fields": mutation_fields,
                    "query_field_details": query_field_records,
                    "mutation_field_details": mutation_field_records,
                }
            )

            for field_info in query_field_records:
                q_field = field_info["name"]
                operations.append(
                    ApiOperationRecord(
                        operation_id=f"graphql.query.{q_field}",
                        method="POST",
                        url=gql_url,
                        path=parsed_path,
                        source="graphql",
                        summary=f"GraphQL Query: {q_field}",
                        tags=["graphql", "query"],
                        graphql_field=q_field,
                        graphql_args=field_info["args"],
                        graphql_return_kind=field_info["return_kind"],
                        graphql_return_type=field_info["return_type"],
                        graphql_returns_object=field_info["returns_object"],
                    )
                )
            for field_info in mutation_field_records:
                m_field = field_info["name"]
                operations.append(
                    ApiOperationRecord(
                        operation_id=f"graphql.mutation.{m_field}",
                        method="POST",
                        url=gql_url,
                        path=parsed_path,
                        source="graphql",
                        summary=f"GraphQL Mutation: {m_field}",
                        tags=["graphql", "mutation"],
                        graphql_field=m_field,
                        graphql_args=field_info["args"],
                        graphql_return_kind=field_info["return_kind"],
                        graphql_return_type=field_info["return_type"],
                        graphql_returns_object=field_info["returns_object"],
                    )
                )

            if introspection_enabled:
                findings.append(
                    {
                        "category": "graphql_introspection_enabled",
                        "severity": "INFO",
                        "url": gql_url,
                        "title": "GraphQL schema introspection available (informational)",
                        "details": (
                            f"Introspection returned {len(query_fields)} query field(s) and "
                            f"{len(mutation_fields)} mutation field(s). Exposure alone is not a confirmed vulnerability."
                        ),
                    }
                )

            self._record_outcome(
                gql_url,
                "analyzed" if introspection_enabled else "introspection_unavailable",
                http_status=int(probe.status_code),
                query_fields=len(query_fields),
                mutation_fields=len(mutation_fields),
                operations=[row.to_dict() for row in operations[operation_start:]],
                findings=findings[finding_start:],
                endpoints=endpoints_info[endpoint_start:],
            )

        return endpoints_info, operations, findings

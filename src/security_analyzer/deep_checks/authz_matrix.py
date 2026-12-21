"""Authorization matrix primitives with explicit tenant and ownership boundaries.

A role allow-list never overrides a cross-tenant boundary. Unknown policy context
remains unknown and cannot be converted into an unauthorized-access finding.
"""
from __future__ import annotations

from typing import Any

DIMENSIONS = ("horizontal", "vertical", "tenant", "ownership", "function", "api")
PRIVILEGED = {"admin", "administrator", "privileged", "superuser", "root", "owner"}


def _strings(value: Any) -> set[str]:
    if isinstance(value, str):
        return {value.strip()} if value.strip() else set()
    if isinstance(value, (list, tuple, set)):
        return {str(item).strip() for item in value if str(item).strip()}
    return set()


def _policy(identity: dict[str, Any], resource: dict[str, Any]) -> tuple[bool | None, list[str]]:
    """Return (expected access, reasons); None means required policy context is unknown."""
    identity_id = str(identity.get("id") or "")
    owner_id = str(resource.get("owner_id") or "")
    identity_tenant = str(identity.get("tenant") or "")
    resource_tenant = str(resource.get("tenant") or "")
    reasons: list[str] = []

    # Tenant isolation is an independent deny boundary and takes precedence over role.
    tenant_required = bool(resource.get("tenant_required"))
    if identity_tenant and resource_tenant and identity_tenant != resource_tenant:
        return False, ["cross_tenant_boundary"]
    if tenant_required and (not identity_tenant or not resource_tenant):
        return None, ["tenant_policy_context_missing"]

    role = str(identity.get("role") or "user").strip().lower()
    allowed_roles = {item.lower() for item in _strings(resource.get("allowed_roles"))}
    permissions = {item.lower() for item in _strings(identity.get("permissions"))}
    required_permissions = {item.lower() for item in _strings(resource.get("required_permissions"))}
    function_roles = {item.lower() for item in _strings(resource.get("function_roles"))}

    if required_permissions and not required_permissions.issubset(permissions):
        return False, ["required_permission_missing"]
    if function_roles and role not in function_roles:
        return False, ["function_role_not_allowed"]

    if owner_id and identity_id == owner_id:
        return True, ["resource_owner"]
    if allowed_roles:
        return role in allowed_roles, ["role_allowlist"]
    if function_roles:
        return role in function_roles, ["function_role_policy"]
    if required_permissions:
        return required_permissions.issubset(permissions), ["permission_policy"]
    if owner_id:
        return False, ["not_resource_owner"]
    # Without explicit tenant/owner/role/permission policy, no expected decision
    # can safely be inferred from an HTTP response.
    return None, ["authorization_policy_unknown"]


def build_matrix(
    identities: list[dict[str, Any]],
    resources: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build every identity/resource pair with explicit, tri-state authorization policy."""
    cells: list[dict[str, Any]] = []
    for ident in identities:
        for res in resources:
            expected, reasons = _policy(ident, res)
            role = str(ident.get("role") or "user").strip().lower()
            owner_id = str(res.get("owner_id") or "")
            tenant = str(ident.get("tenant") or "")
            resource_tenant = str(res.get("tenant") or "")
            dims: list[str] = []
            if owner_id and str(ident.get("id") or "") != owner_id:
                dims.extend(("ownership", "horizontal"))
            if tenant and resource_tenant and tenant != resource_tenant:
                dims.append("tenant")
            if role in PRIVILEGED or str(res.get("owner_role") or "").lower() in PRIVILEGED:
                dims.append("vertical")
            if res.get("privileged_function") or res.get("function_roles") or res.get("required_permissions"):
                dims.append("function")
            if str(res.get("endpoint") or "").startswith("/api"):
                dims.append("api")
            cells.append({
                "identity_id": ident.get("id"),
                "role": role,
                "tenant": tenant or None,
                "resource_id": res.get("id"),
                "endpoint": res.get("endpoint", ""),
                "dimensions": list(dict.fromkeys(dims)) or ["ownership"],
                "expected_allowed": expected,
                "policy_complete": expected is not None,
                "policy_reasons": reasons,
                "tenant_boundary_enforced": bool(
                    tenant and resource_tenant and tenant != resource_tenant
                ),
            })
    return cells


def evaluate(
    cell: dict[str, Any],
    *,
    substantive_success: bool,
    evidence_ids: list[str],
) -> dict[str, Any]:
    """Evaluate an observation; unknown policy or missing evidence never proves access."""
    expected = cell.get("expected_allowed")
    boundary_crossed = expected is False and bool(substantive_success)
    valid_evidence = [str(item) for item in evidence_ids if isinstance(item, str) and item.strip()]
    if boundary_crossed and valid_evidence:
        verdict = "unauthorized_access"
    elif expected is None and substantive_success:
        verdict = "policy_unknown_observation"
    elif substantive_success:
        verdict = "observation_only"
    else:
        verdict = "no_access_observed"
    return {
        **cell,
        "verdict": verdict,
        "evidence_ids": valid_evidence,
        "proof_ready": verdict == "unauthorized_access",
    }

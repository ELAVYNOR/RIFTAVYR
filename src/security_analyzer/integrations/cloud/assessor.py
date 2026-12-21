from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from security_analyzer.integrations.cloud.cli import ReadOnlyCli


def _id(prefix: str, value: str) -> str:
    return prefix + hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:20]


def _finding(rule: str, title: str, severity: str, provider: str, resource_id: str,
             detail: str, remediation: str, *, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    material = f"{rule}|{provider}|{resource_id}"
    return {
        "finding_id": _id("cloud_", material),
        "title": title,
        "category": rule,
        "severity": severity,
        "verdict": "LIKELY",
        "confidence": 0.78,
        "asset_id": _id("cloud_asset_", f"{provider}|{resource_id}"),
        "endpoint_id": _id("cloud_resource_", f"{provider}|{resource_id}"),
        "identity_id": "configured_read_only_identity",
        "description": detail[:1500],
        "remediation": remediation[:1200],
        "scanner_source": "cloud_infrastructure_assessment",
        "metadata": {
            "source_artifact": "analysis/cloud_assessment.json",
            "provider": provider,
            "resource_id": resource_id[:512],
            "rule_id": rule,
            "evidence": evidence or {},
            "verification_required": True,
        },
    }


def _asset(provider: str, kind: str, resource_id: str, scope_id: str,
           payload: dict[str, Any] | None = None, *, exposure: str = "UNKNOWN") -> dict[str, Any]:
    return {
        "asset_id": _id("cloud_asset_", f"{provider}|{resource_id}"),
        "provider": provider,
        "account_project_subscription": scope_id,
        "resource_id": resource_id[:512],
        "resource_type": kind[:128],
        "exposure_status": exposure,
        "permission_context": "read_only_cli_identity",
        "configuration_evidence": payload or {},
    }


def assess_aws(cli: ReadOnlyCli, cfg: dict[str, Any]) -> tuple[list, list, dict]:
    assets, findings, statuses = [], [], []
    accounts = cfg.get("account_ids") or []
    regions = cfg.get("regions") or []
    if not accounts or not regions:
        return assets, findings, {"status": "SKIPPED", "reason": "explicit_account_ids_and_regions_required"}
    base = ["aws"]
    if cfg.get("profile"):
        base += ["--profile", cfg["profile"]]
    identity, status = cli.json(base + ["sts", "get-caller-identity", "--output", "json", "--no-cli-pager"])
    statuses.append({"operation": "identity", **status})
    if not isinstance(identity, dict) or str(identity.get("Account", "")) not in accounts:
        return assets, findings, {"status": "FAILED", "reason": "caller_account_not_in_explicit_scope", "operations": statuses}
    allowed_principals = cfg.get("principal_arns") or []
    if allowed_principals and str(identity.get("Arn") or "") not in allowed_principals:
        return assets, findings, {"status": "FAILED", "reason": "caller_principal_not_in_explicit_scope", "operations": statuses}
    account = str(identity["Account"])
    policy, policy_status = cli.json(base + ["iam", "get-account-authorization-details",
                                               "--output", "json", "--no-cli-pager"])
    statuses.append({"operation": "iam_authorization_details", **policy_status})
    if isinstance(policy, dict):
        for collection in ("UserDetailList", "RoleDetailList", "GroupDetailList"):
            for item in (policy.get(collection) or []):
                name = str(item.get("UserName") or item.get("RoleName") or item.get("GroupName") or "unknown")
                resource = f"arn:aws:iam::{account}:{collection[:-4].lower()}/{name}"
                assets.append(_asset("aws", collection[:-4].lower(), resource, account,
                                     {"name": name, "attached_policies": item.get("AttachedManagedPolicies", [])}))
                inline_policies = (
                    (item.get("UserPolicyList") or [])
                    + (item.get("RolePolicyList") or [])
                    + (item.get("GroupPolicyList") or [])
                )
                for policy_doc in inline_policies:
                    doc = policy_doc.get("PolicyDocument") if isinstance(policy_doc, dict) else None
                    if _wildcard_admin_policy(doc):
                        findings.append(_finding("aws_iam_wildcard_admin_policy",
                            "IAM identity has a wildcard administrative policy", "HIGH", "aws", resource,
                            "An inline policy contains Action '*' and Resource '*'. Effective permissions may also be constrained by boundaries, SCPs and explicit denies.",
                            "Replace wildcard actions/resources with task-specific permissions and validate effective permissions with policy simulation.",
                            evidence={"policy_name": str(policy_doc.get("PolicyName", ""))[:160]}))
                # Attached managed policies are inspected by ARN and default version only.
                for attached in (item.get("AttachedManagedPolicies") or []):
                    arn = str(attached.get("PolicyArn") or "")
                    if not arn:
                        continue
                    policy_meta, _ = cli.json(base + ["iam", "get-policy", "--policy-arn", arn,
                        "--output", "json", "--no-cli-pager"])
                    version = ((policy_meta or {}).get("Policy") or {}).get("DefaultVersionId")
                    if not version:
                        continue
                    version_data, _ = cli.json(base + ["iam", "get-policy-version", "--policy-arn", arn,
                        "--version-id", str(version), "--output", "json", "--no-cli-pager"])
                    managed_doc = ((version_data or {}).get("PolicyVersion") or {}).get("Document")
                    if _wildcard_admin_policy(managed_doc):
                        findings.append(_finding("aws_iam_managed_wildcard_admin_policy",
                            "IAM identity attaches a managed wildcard administrative policy", "HIGH", "aws", resource,
                            "An attached managed policy default version contains Action '*' and Resource '*'. Effective permissions may still be constrained by boundaries, SCPs and explicit denies.",
                            "Replace the managed policy with a least-privilege policy and validate effective permissions.",
                            evidence={"policy_arn": arn[:256], "version": str(version)}))
    for region in regions:
        region_args = ["--region", region]
        for operation, args in (
            ("s3_buckets", ["s3api", "list-buckets"]),
            ("security_groups", ["ec2", "describe-security-groups"]),
            ("instances", ["ec2", "describe-instances"]),
            ("cloudtrail", ["cloudtrail", "describe-trails", "--include-shadow-trails"]),
        ):
            if operation == "s3_buckets":
                # S3 is global; execute once to avoid duplicate enumeration.
                if region != regions[0]:
                    continue
                command = base + args + ["--output", "json", "--no-cli-pager"]
            else:
                command = base + args + region_args + ["--output", "json", "--no-cli-pager"]
            data, meta = cli.json(command)
            statuses.append({"operation": operation, "region": region, **meta})
            if not isinstance(data, dict):
                continue
            if operation == "s3_buckets":
                for bucket in (data.get("Buckets") or []):
                    name = str(bucket.get("Name") or "")
                    if not name:
                        continue
                    bucket_id = f"arn:aws:s3:::{name}"
                    public_block, block_meta = cli.json(base + ["s3api", "get-public-access-block",
                        "--bucket", name, "--output", "json", "--no-cli-pager"])
                    policy_status_data, policy_meta = cli.json(base + ["s3api", "get-bucket-policy-status",
                        "--bucket", name, "--output", "json", "--no-cli-pager"])
                    acl_data, acl_meta = cli.json(base + ["s3api", "get-bucket-acl",
                        "--bucket", name, "--output", "json", "--no-cli-pager"])
                    public = bool((policy_status_data or {}).get("PolicyStatus", {}).get("IsPublic"))
                    grants = (acl_data or {}).get("Grants") or []
                    public_acl = any(
                        str(((grant.get("Grantee") or {}).get("URI") or "")).endswith((
                            "/AllUsers", "/AuthenticatedUsers"
                        ))
                        for grant in grants if isinstance(grant, dict)
                    )
                    block = (public_block or {}).get("PublicAccessBlockConfiguration", {})
                    block_complete = all(block.get(key) is True for key in (
                        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
                    assets.append(_asset("aws", "s3_bucket", bucket_id, account,
                        {"creation_date": bucket.get("CreationDate"), "public_access_block_complete": block_complete,
                         "policy_is_public": public, "acl_is_public": public_acl},
                        exposure="PUBLIC" if public or public_acl else ("RESTRICTED" if block_complete else "UNKNOWN")))
                    if public or public_acl:
                        findings.append(_finding("aws_s3_bucket_public_access", "S3 bucket policy or ACL grants public access",
                            "HIGH", "aws", bucket_id, "GetBucketPolicyStatus reports IsPublic=true.",
                            "Remove unintended public principals/ACL grants and enable all four S3 Block Public Access controls.",
                            evidence={"policy_status": policy_status_data, "acl_is_public": public_acl}))
                    elif block_meta.get("status") == "SUCCESS" and not block_complete:
                        findings.append(_finding("aws_s3_public_access_block_incomplete",
                            "S3 bucket does not enable all public-access-block controls", "MEDIUM",
                            "aws", bucket_id, "One or more bucket-level Block Public Access controls are false.",
                            "Enable BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy and RestrictPublicBuckets.",
                            evidence={"public_access_block": block}))
            elif operation == "security_groups":
                for group in (data.get("SecurityGroups") or []):
                    gid = str(group.get("GroupId") or "")
                    resource = f"arn:aws:ec2:{region}:{account}:security-group/{gid}"
                    assets.append(_asset("aws", "security_group", resource, account,
                        {"group_name": group.get("GroupName"), "vpc_id": group.get("VpcId"),
                         "ingress_rule_count": len(group.get("IpPermissions") or [])}))
                    for rule in group.get("IpPermissions") or []:
                        ports = _ports(rule)
                        cidrs = [str(x.get("CidrIp")) for x in rule.get("IpRanges") or []]
                        cidrs += [str(x.get("CidrIpv6")) for x in rule.get("Ipv6Ranges") or []]
                        open_cidrs = [x for x in cidrs if x in {"0.0.0.0/0", "::/0"}]
                        sensitive = sorted(port for port in ports if port in {22, 3389, 3306, 5432, 6379, 27017, 9200})
                        if open_cidrs and sensitive:
                            findings.append(_finding("aws_security_group_sensitive_port_public",
                                "Security group exposes an administrative/data port to the internet", "HIGH",
                                "aws", resource, f"Ingress permits {open_cidrs} to sensitive port(s) {sensitive}.",
                                "Restrict ingress to approved source CIDRs or private network paths.",
                                evidence={"ports": sensitive, "source_cidrs": open_cidrs}))
            elif operation == "instances":
                for reservation in data.get("Reservations") or []:
                    for instance in reservation.get("Instances") or []:
                        iid = str(instance.get("InstanceId") or "")
                        resource = f"arn:aws:ec2:{region}:{account}:instance/{iid}"
                        metadata = instance.get("MetadataOptions") or {}
                        assets.append(_asset("aws", "ec2_instance", resource, account,
                            {"state": (instance.get("State") or {}).get("Name"),
                             "public_ip_present": bool(instance.get("PublicIpAddress")),
                             "http_tokens": metadata.get("HttpTokens"),
                             "http_endpoint": metadata.get("HttpEndpoint")},
                            exposure="PUBLIC" if instance.get("PublicIpAddress") else "PRIVATE"))
                        if metadata.get("HttpEndpoint") == "enabled" and metadata.get("HttpTokens") != "required":
                            findings.append(_finding("aws_ec2_imdsv2_not_required",
                                "EC2 instance does not require IMDSv2", "MEDIUM", "aws", resource,
                                "Instance metadata endpoint is enabled but HttpTokens is not required.",
                                "Set instance metadata HttpTokens to required and review hop-limit settings.",
                                evidence={"metadata_options": metadata}))
            elif operation == "cloudtrail":
                for trail in (data.get("trailList") or []):
                    name = str(trail.get("Name") or "")
                    resource = str(trail.get("TrailARN") or f"cloudtrail:{account}:{region}:{name}")
                    assets.append(_asset("aws", "cloudtrail", resource, account,
                        {"is_multi_region": trail.get("IsMultiRegionTrail"),
                         "is_organization_trail": trail.get("IsOrganizationTrail"),
                         "log_file_validation_enabled": trail.get("LogFileValidationEnabled")}))
                    if trail.get("IsMultiRegionTrail") is False:
                        findings.append(_finding("aws_cloudtrail_not_multi_region",
                            "CloudTrail trail is not multi-region", "MEDIUM", "aws", resource,
                            "The trail is not configured as a multi-region trail.",
                            "Use an organization-managed multi-region trail and verify delivery to a protected log bucket.",
                            evidence={"trail": trail}))
    return assets, findings, {
        "status": "SUCCESS" if all(x.get("status") == "SUCCESS" for x in statuses) else "PARTIAL",
        "account_id": account, "operations": statuses,
    }


def assess_azure(cli: ReadOnlyCli, cfg: dict[str, Any]) -> tuple[list, list, dict]:
    assets, findings, statuses = [], [], []
    verified_subscriptions = 0
    subscriptions = cfg.get("subscription_ids") or []
    if not subscriptions:
        return assets, findings, {"status": "SKIPPED", "reason": "explicit_subscription_ids_required"}
    for subscription in subscriptions:
        identity, meta = cli.json(["az", "account", "show", "--subscription", subscription, "--output", "json"])
        statuses.append({"operation": "identity", "subscription": subscription, **meta})
        if (
            not isinstance(identity, dict)
            or str(identity.get("id", "")).lower() != subscription.lower()
            or str(identity.get("tenantId", "")).lower() not in (cfg.get("tenant_ids") or [])
        ):
            continue
        verified_subscriptions += 1
        for operation, args in (
            ("role_assignments", ["role", "assignment", "list", "--all"]),
            ("storage_accounts", ["storage", "account", "list"]),
            ("network_security_groups", ["network", "nsg", "list"]),
            ("virtual_machines", ["vm", "list", "--show-details"]),
            ("key_vaults", ["keyvault", "list"]),
        ):
            data, result = cli.json(["az", *args, "--subscription", subscription, "--output", "json"])
            statuses.append({"operation": operation, "subscription": subscription, **result})
            if not isinstance(data, list):
                continue
            for item in data:
                rid = str(item.get("id") or item.get("name") or "")
                kind = operation[:-1] if operation.endswith("s") else operation
                if operation == "role_assignments":
                    principal = str(item.get("principalName") or item.get("principalId") or "")
                    role = str(item.get("roleDefinitionName") or "")
                    assets.append(_asset("azure", "role_assignment", rid, subscription,
                        {"role": role, "principal_type": item.get("principalType"), "scope": item.get("scope")}))
                    if role.lower() in {"owner", "contributor"} and str(item.get("scope") or "").rstrip("/").lower() == f"/subscriptions/{subscription}".lower():
                        findings.append(_finding("azure_subscription_broad_role_assignment",
                            "Broad Azure role is assigned at subscription scope", "HIGH", "azure", rid,
                            f"Role {role} is assigned at subscription scope to principal {principal[:120]}.",
                            "Replace subscription-wide Owner/Contributor grants with resource-group/resource-level least-privilege roles.",
                            evidence={"role": role, "principal_type": item.get("principalType")}))
                else:
                    props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
                    if operation == "storage_accounts":
                        public = bool(item.get("allowBlobPublicAccess", props.get("allowBlobPublicAccess", False)))
                        assets.append(_asset("azure", "storage_account", rid, subscription,
                            {"allow_blob_public_access": public, "https_only": item.get("enableHttpsTrafficOnly"),
                             "minimum_tls_version": item.get("minimumTlsVersion")},
                            exposure="POTENTIALLY_PUBLIC" if public else "RESTRICTED"))
                        if public:
                            findings.append(_finding("azure_storage_public_blob_access",
                                "Azure Storage account permits public blob access", "HIGH", "azure", rid,
                                "allowBlobPublicAccess is true; container-level settings determine actual anonymous access.",
                                "Disable public blob access unless explicitly required and validate container ACLs."))
                    elif operation == "network_security_groups":
                        rules = (props.get("securityRules") or item.get("securityRules") or [])
                        assets.append(_asset("azure", "network_security_group", rid, subscription,
                            {"security_rule_count": len(rules)}))
                        for rule in rules:
                            source = str(rule.get("sourceAddressPrefix") or "")
                            port = str(rule.get("destinationPortRange") or "")
                            if source in {"*", "0.0.0.0/0", "Internet"} and port in {"22", "3389", "3306", "5432", "6379", "9200", "*"} and str(rule.get("access", "")).lower() == "allow":
                                findings.append(_finding("azure_nsg_sensitive_port_public",
                                    "Azure NSG allows a sensitive port from the internet", "HIGH", "azure", rid,
                                    f"Rule {str(rule.get('name') or '')[:100]} allows source {source} to destination port {port}.",
                                    "Restrict the source CIDR and destination ports; remove unused allow rules.",
                                    evidence={"rule_name": rule.get("name"), "port": port, "source": source}))
                    elif operation == "virtual_machines":
                        assets.append(_asset("azure", "virtual_machine", rid, subscription,
                            {"provisioning_state": props.get("provisioningState"),
                             "public_ips": item.get("publicIps", "")},
                            exposure="PUBLIC" if item.get("publicIps") else "UNKNOWN"))
                    elif operation == "key_vaults":
                        public = str(item.get("publicNetworkAccess") or props.get("publicNetworkAccess") or "").lower()
                        assets.append(_asset("azure", "key_vault", rid, subscription,
                            {"public_network_access": public},
                            exposure="PUBLIC" if public == "enabled" else "UNKNOWN"))
                        if public == "enabled":
                            findings.append(_finding("azure_key_vault_public_network",
                                "Azure Key Vault public network access is enabled", "MEDIUM", "azure", rid,
                                "Key Vault accepts traffic over its public network endpoint; firewall rules may still restrict callers.",
                                "Disable public network access or restrict it to approved networks and private endpoints."))
    identity_ok = verified_subscriptions > 0
    return assets, findings, {
        "status": "SUCCESS" if identity_ok else "FAILED",
        "reason": "" if identity_ok else "azure_identity_or_tenant_scope_check_failed",
        "operations": statuses,
    }


def assess_gcp(cli: ReadOnlyCli, cfg: dict[str, Any]) -> tuple[list, list, dict]:
    assets, findings, statuses = [], [], []
    verified_projects = 0
    projects = cfg.get("project_ids") or []
    if not projects:
        return assets, findings, {"status": "SKIPPED", "reason": "explicit_project_ids_required"}
    active_accounts, auth_meta = cli.json([
        "gcloud", "--quiet", "auth", "list", "--filter=status:ACTIVE", "--format=json"
    ])
    statuses.append({"operation": "active_principal", **auth_meta})
    if auth_meta.get("status") != "SUCCESS":
        return assets, findings, {"status": "FAILED", "reason": "gcp_auth_context_unavailable", "operations": statuses}
    allowed_principals = set(cfg.get("principals") or [])
    active_principals = {
        str(item.get("account") or "") for item in (active_accounts or [])
        if isinstance(item, dict) and item.get("status") == "ACTIVE"
    }
    if not active_principals.intersection(allowed_principals):
        return assets, findings, {"status": "FAILED", "reason": "active_gcp_principal_not_in_explicit_scope", "operations": statuses}
    for project in projects:
        identity, meta = cli.json(["gcloud", "--quiet", "projects", "describe", project, "--format=json"])
        statuses.append({"operation": "identity", "project": project, **meta})
        if not isinstance(identity, dict) or str(identity.get("projectId", "")) != project:
            continue
        verified_projects += 1
        for operation, args in (
            ("iam_policy", ["projects", "get-iam-policy", project]),
            ("storage_buckets", ["storage", "buckets", "list", "--project", project]),
            ("compute_instances", ["compute", "instances", "list", "--project", project]),
            ("firewall_rules", ["compute", "firewall-rules", "list", "--project", project]),
            ("service_accounts", ["iam", "service-accounts", "list", "--project", project]),
            ("logging_sinks", ["logging", "sinks", "list", "--project", project]),
        ):
            data, result = cli.json(["gcloud", "--quiet", *args, "--format=json"])
            statuses.append({"operation": operation, "project": project, **result})
            if operation == "iam_policy" and isinstance(data, dict):
                for binding in data.get("bindings") or []:
                    role = str(binding.get("role") or "")
                    members = binding.get("members") or []
                    if role in {"roles/owner", "roles/editor"}:
                        for member in members:
                            resource = f"{project}:{role}:{member}"
                            assets.append(_asset("gcp", "iam_binding", resource, project,
                                {"role": role, "member": member}))
                            if member in {"allUsers", "allAuthenticatedUsers"}:
                                findings.append(_finding("gcp_public_primitive_role",
                                    "Public principal has a broad GCP project role", "CRITICAL", "gcp", resource,
                                    f"{member} is bound to {role} at project scope.",
                                    "Remove public principals and grant narrowly scoped roles to explicit identities.",
                                    evidence={"role": role, "member": member}))
            elif isinstance(data, list):
                for item in data:
                    rid = str(item.get("name") or item.get("selfLink") or item.get("email") or item.get("id") or "")
                    if operation == "storage_buckets":
                        iam = item.get("iamConfiguration") or {}
                        public_prevention = str(iam.get("publicAccessPrevention") or "")
                        bucket_name = str(item.get("name") or rid)
                        bucket_policy, policy_meta = cli.json(["gcloud", "storage", "buckets", "get-iam-policy",
                            f"gs://{bucket_name}", "--format=json", "--quiet"])
                        public_members = []
                        for binding in (bucket_policy or {}).get("bindings", []) if isinstance(bucket_policy, dict) else []:
                            for member in binding.get("members") or []:
                                if member in {"allUsers", "allAuthenticatedUsers"}:
                                    public_members.append({"member": member, "role": binding.get("role")})
                        assets.append(_asset("gcp", "storage_bucket", rid, project,
                            {"public_access_prevention": public_prevention,
                             "uniform_bucket_level_access": (iam.get("uniformBucketLevelAccess") or {}).get("enabled"),
                             "public_iam_members": public_members},
                            exposure="PUBLIC" if public_members else "UNKNOWN"))
                        if public_members:
                            findings.append(_finding("gcp_storage_bucket_public_iam",
                                "GCP Cloud Storage bucket grants access to a public principal", "HIGH", "gcp", rid,
                                "Bucket IAM policy grants a role to allUsers or allAuthenticatedUsers.",
                                "Remove public principals and enforce public access prevention.",
                                evidence={"public_bindings": public_members}))
                    elif operation == "compute_instances":
                        interfaces = item.get("networkInterfaces") or []
                        public_ips = []
                        for interface in interfaces:
                            for access in interface.get("accessConfigs") or []:
                                if access.get("natIP"):
                                    public_ips.append(access["natIP"])
                        assets.append(_asset("gcp", "compute_instance", rid, project,
                            {"status": item.get("status"), "public_ips": public_ips},
                            exposure="PUBLIC" if public_ips else "PRIVATE"))
                    elif operation == "firewall_rules":
                        ranges = item.get("sourceRanges") or []
                        ports = set()
                        for allowed in item.get("allowed") or []:
                            for port in allowed.get("ports") or []:
                                try:
                                    ports.add(int(port))
                                except (TypeError, ValueError):
                                    if port == "all":
                                        ports.add(-1)
                        sensitive = sorted(p for p in ports if p in {22, 3389, 3306, 5432, 6379, 9200, -1})
                        assets.append(_asset("gcp", "firewall_rule", rid, project,
                            {"source_ranges": ranges, "sensitive_ports": sensitive}))
                        if any(x in {"0.0.0.0/0", "::/0"} for x in ranges) and sensitive and str(item.get("direction", "INGRESS")) == "INGRESS":
                            findings.append(_finding("gcp_firewall_sensitive_port_public",
                                "GCP firewall exposes sensitive ports to the internet", "HIGH", "gcp", rid,
                                f"Ingress source ranges include a global range and ports {sensitive}.",
                                "Restrict source ranges and ports to approved network segments.",
                                evidence={"source_ranges": ranges, "ports": sensitive}))
                    elif operation == "service_accounts":
                        assets.append(_asset("gcp", "service_account", rid, project,
                            {"disabled": item.get("disabled"), "email": item.get("email")}))
                    elif operation == "logging_sinks":
                        assets.append(_asset("gcp", "logging_sink", rid, project,
                            {"destination": item.get("destination"), "disabled": item.get("disabled")}))
    return assets, findings, {
        "status": "SUCCESS" if verified_projects > 0 else "FAILED",
        "reason": "" if verified_projects else "gcp_project_scope_check_failed",
        "operations": statuses,
    }


def _wildcard_admin_policy(document: Any) -> bool:
    if not isinstance(document, dict):
        return False
    statements = document.get("Statement") or []
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if not isinstance(statement, dict) or str(statement.get("Effect", "")).lower() != "allow":
            continue
        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if "*" in actions and "*" in resources:
            return True
    return False


def _ports(permission: dict[str, Any]) -> set[int]:
    start, end = permission.get("FromPort"), permission.get("ToPort")
    if start is None or end is None:
        return set()
    try:
        if int(end) - int(start) > 2048:
            return set()
        return set(range(int(start), int(end) + 1))
    except (TypeError, ValueError):
        return set()

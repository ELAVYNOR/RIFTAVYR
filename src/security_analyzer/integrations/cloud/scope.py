from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


_ACCOUNT_ID = re.compile(r"^[0-9]{12}$")
_SUBSCRIPTION_ID = re.compile(r"^[0-9a-fA-F-]{36}$")
_PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_CONTEXT = re.compile(r"^[A-Za-z0-9._:/@+][A-Za-z0-9._:/@+-]{0,199}$")
_NAMESPACE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_REGION = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]+$")
_PRINCIPAL = re.compile(r"^[A-Za-z0-9._%+@-]{3,256}$")


@dataclass(frozen=True)
class CloudScope:
    """Explicit provider-level allowlist; empty lists authorize nothing."""

    raw: dict[str, Any]
    fingerprint: str

    @classmethod
    def load(cls, path: Path) -> "CloudScope":
        if path.is_symlink() or not path.is_file():
            raise ValueError("cloud scope file is missing, not a regular file, or is a symlink")
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        # Merged layout: cloud scope lives under the `cloud:` key of scope.yaml.
        if isinstance(raw, dict) and isinstance(raw.get("cloud"), dict) and "providers" not in raw:
            raw = raw["cloud"]
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: Any) -> "CloudScope":
        if not isinstance(raw, dict) or raw.get("schema_version", 1) != 1:
            raise ValueError("cloud scope must be a schema_version 1 YAML mapping")
        providers = raw.get("providers", {})
        if not isinstance(providers, dict):
            raise ValueError("cloud scope providers must be a mapping")

        normalized: dict[str, Any] = {"schema_version": 1, "providers": {}}
        for name in ("aws", "azure", "gcp", "kubernetes", "docker"):
            cfg = providers.get(name, {})
            if not isinstance(cfg, dict):
                raise ValueError(f"providers.{name} must be a mapping")
            enabled = cfg.get("enabled", False)
            if not isinstance(enabled, bool):
                raise ValueError(f"providers.{name}.enabled must be boolean")
            item: dict[str, Any] = {"enabled": enabled}
            if name == "aws":
                accounts = _string_list(cfg.get("account_ids", []), "aws.account_ids")
                regions = _string_list(cfg.get("regions", []), "aws.regions")
                if any(not _ACCOUNT_ID.fullmatch(x) for x in accounts):
                    raise ValueError("AWS account_ids must be 12-digit account IDs")
                if any(not _REGION.fullmatch(x) for x in regions):
                    raise ValueError("AWS regions must be canonical region identifiers")
                if enabled and (not accounts or not regions):
                    raise ValueError("enabled AWS assessment requires explicit account_ids and regions")
                profile = str(cfg.get("profile", "") or "").strip()
                principals = _string_list(cfg.get("principal_arns", []), "aws.principal_arns")
                if profile and not _CONTEXT.fullmatch(profile):
                    raise ValueError("AWS profile contains unsupported characters")
                if any(not x.startswith("arn:aws:") for x in principals):
                    raise ValueError("AWS principal_arns must be AWS IAM/STS ARNs")
                if enabled and not (profile or principals):
                    raise ValueError("enabled AWS assessment requires an explicit profile or principal_arns")
                item.update(account_ids=accounts, regions=regions, profile=profile, principal_arns=principals)
            elif name == "azure":
                ids = _string_list(cfg.get("subscription_ids", []), "azure.subscription_ids")
                if any(not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", x) for x in ids):
                    raise ValueError("Azure subscription_ids must be UUIDs")
                tenants = _string_list(cfg.get("tenant_ids", []), "azure.tenant_ids")
                if any(not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", x) for x in tenants):
                    raise ValueError("Azure tenant_ids must be UUIDs")
                if enabled and (not ids or not tenants):
                    raise ValueError("enabled Azure assessment requires explicit subscription_ids and tenant_ids")
                item["subscription_ids"] = [x.lower() for x in ids]
                item["tenant_ids"] = [x.lower() for x in tenants]
            elif name == "gcp":
                ids = _string_list(cfg.get("project_ids", []), "gcp.project_ids")
                if any(not _PROJECT_ID.fullmatch(x) for x in ids):
                    raise ValueError("GCP project_ids must be valid project IDs")
                principals = _string_list(cfg.get("principals", []), "gcp.principals")
                if any(not _PRINCIPAL.fullmatch(x) for x in principals):
                    raise ValueError("GCP principals contain unsupported characters")
                if enabled and (not ids or not principals):
                    raise ValueError("enabled GCP assessment requires explicit project_ids and principals")
                item["project_ids"] = ids
                item["principals"] = principals
            elif name == "kubernetes":
                contexts = _string_list(cfg.get("contexts", []), "kubernetes.contexts")
                namespaces = _string_list(cfg.get("namespaces", []), "kubernetes.namespaces")
                if any(not _CONTEXT.fullmatch(x) or x.startswith("-") for x in contexts):
                    raise ValueError("Kubernetes contexts contain unsupported characters")
                if any(not _NAMESPACE.fullmatch(x) for x in namespaces):
                    raise ValueError("Kubernetes namespaces must be DNS-label identifiers")
                cluster_scope = cfg.get("include_cluster_scoped", False)
                if not isinstance(cluster_scope, bool):
                    raise ValueError("kubernetes.include_cluster_scoped must be boolean")
                api_hosts = _string_list(cfg.get("api_server_hosts", []), "kubernetes.api_server_hosts")
                api_cidrs = _string_list(cfg.get("api_server_cidrs", []), "kubernetes.api_server_cidrs")
                if any("://" in x or "/" in x or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", x) for x in api_hosts):
                    raise ValueError("Kubernetes api_server_hosts must contain hostnames or IP literals only")
                import ipaddress
                for cidr in api_cidrs:
                    ipaddress.ip_network(cidr, strict=False)
                if enabled and (not contexts or not namespaces):
                    raise ValueError("enabled Kubernetes assessment requires explicit contexts and namespaces")
                if enabled and not (api_hosts or api_cidrs):
                    raise ValueError("enabled Kubernetes assessment requires api_server_hosts or api_server_cidrs for scoped egress")
                item.update(contexts=contexts, namespaces=namespaces,
                            include_cluster_scoped=cluster_scope,
                            api_server_hosts=api_hosts, api_server_cidrs=api_cidrs)
            elif name == "docker":
                contexts = _string_list(cfg.get("contexts", []), "docker.contexts")
                if any(not _CONTEXT.fullmatch(x) for x in contexts):
                    raise ValueError("Docker contexts contain unsupported characters")
                inspect_containers = cfg.get("inspect_containers", False)
                if not isinstance(inspect_containers, bool):
                    raise ValueError("docker.inspect_containers must be boolean")
                if enabled and not contexts:
                    raise ValueError("enabled Docker assessment requires explicit contexts")
                item.update(contexts=contexts, inspect_containers=inspect_containers)
            normalized["providers"][name] = item

        canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
        return cls(raw=normalized, fingerprint=hashlib.sha256(canonical.encode()).hexdigest())

    def provider(self, name: str) -> dict[str, Any]:
        value = self.raw["providers"].get(name, {})
        return value if isinstance(value, dict) else {}


def _string_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a list")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field} entries must be non-empty strings")
        clean = item.strip()
        if clean not in result:
            result.append(clean)
    if len(result) > 100:
        raise ValueError(f"{field} exceeds 100 entries")
    return result

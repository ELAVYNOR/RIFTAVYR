from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any

from security_analyzer.core.target_context import TargetContext, TargetDecision, TargetPolicy

ScopeDecision = TargetDecision


def _dns_delegated_to_proxy() -> bool:
    """Return whether DNS resolution is intentionally delegated to the egress proxy."""
    return os.environ.get("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", "") == "1"


@dataclass(frozen=True)
class ScopePolicy:
    """Deprecated compatibility input translated into the canonical TargetPolicy."""

    allowed_domains: tuple[str, ...] = ()
    include_subdomains: bool = True
    allowed_schemes: tuple[str, ...] = ("http", "https")
    allowed_ports: tuple[int, ...] = ()
    excluded_paths: tuple[str, ...] = ()
    allowed_cidrs: tuple[str, ...] = ()
    allow_private_ips: bool = False
    root_host: str = ""

    def __init__(
        self,
        allowed_domains: Any = None,
        include_subdomains: bool = True,
        allowed_schemes: Any = None,
        allowed_ports: Any = None,
        excluded_paths: Any = None,
        allowed_cidrs: Any = None,
        allow_private_ips: bool = False,
        root_host: str | None = None,
    ) -> None:
        domains = [allowed_domains] if isinstance(allowed_domains, str) else list(allowed_domains or ())
        root = str(root_host or (domains[0] if domains else "")).strip().lower().rstrip(".")
        if not root:
            raise ValueError("The CLI target hostname is required")
        object.__setattr__(self, "allowed_domains", (root,))
        object.__setattr__(self, "include_subdomains", bool(include_subdomains))
        scheme_values = (allowed_schemes or ("http", "https"))
        if isinstance(scheme_values, str):
            scheme_values = (scheme_values,)
        object.__setattr__(self, "allowed_schemes", tuple(
            str(item).strip().lower() for item in scheme_values if str(item).strip()
        ))
        object.__setattr__(self, "allowed_ports", tuple(int(item) for item in (allowed_ports or ())))
        object.__setattr__(self, "excluded_paths", tuple(str(item) for item in (excluded_paths or ())))
        object.__setattr__(self, "allowed_cidrs", tuple(str(item) for item in (allowed_cidrs or ())))
        object.__setattr__(self, "allow_private_ips", bool(allow_private_ips))
        object.__setattr__(self, "root_host", root)

    @classmethod
    def from_yaml(cls, *_args: Any, **_kwargs: Any) -> "ScopePolicy":
        raise RuntimeError(
            "YAML target-scope policies have been removed. "
            "Create the assessment from the explicit CLI target."
        )

    def _target_policy(self) -> TargetPolicy:
        return TargetPolicy(
            root_host=self.root_host,
            include_subdomains=self.include_subdomains,
            allowed_schemes=self.allowed_schemes,
            allowed_ports=self.allowed_ports,
            excluded_paths=self.excluded_paths,
            allowed_cidrs=self.allowed_cidrs,
            allow_private_ips=self.allow_private_ips,
        )

    def fingerprint(self) -> str:
        return self._target_policy().fingerprint()

    def to_dict(self) -> dict[str, Any]:
        return self._target_policy().to_dict()


class ScopeEngine(TargetContext):
    """Deprecated import adapter; TargetContext owns all target decisions."""

    def __init__(self, policy_or_target: Any) -> None:
        if isinstance(policy_or_target, str):
            super().__init__(policy_or_target)
            return
        if isinstance(policy_or_target, TargetPolicy):
            policy = policy_or_target
            root = policy.root_host
        else:
            root = str(getattr(policy_or_target, "root_host", "") or "").strip()
            if not root:
                domains = getattr(policy_or_target, "allowed_domains", ()) or ()
                root = str(next(iter(domains), "")).strip()
            if not root:
                raise ValueError("The CLI target hostname is required")
            policy = ScopePolicy(
                allowed_domains=(root,),
                root_host=root,
                include_subdomains=getattr(policy_or_target, "include_subdomains", True),
                allowed_schemes=getattr(policy_or_target, "allowed_schemes", ("http", "https")),
                allowed_ports=getattr(policy_or_target, "allowed_ports", ()),
                excluded_paths=getattr(policy_or_target, "excluded_paths", ()),
                allowed_cidrs=getattr(policy_or_target, "allowed_cidrs", ()),
                allow_private_ips=getattr(policy_or_target, "allow_private_ips", False),
            )._target_policy()
        authority = f"[{root}]" if ":" in root and not root.startswith("[") else root
        super().__init__(f"https://{authority}")
        self.policy = policy

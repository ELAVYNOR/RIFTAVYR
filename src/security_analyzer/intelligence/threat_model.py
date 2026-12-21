"""Deterministic threat-model workspace; generated hypotheses are never findings."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


class ThreatModel:
    def __init__(self, workspace) -> None:
        if workspace is None or not workspace.scan_id:
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace

    def generate(self, *, target: str, assets: list[dict[str, Any]],
                 entrypoints: list[dict[str, Any]], trust_boundaries: list[dict[str, Any]] | None = None,
                 assumptions: list[str] | None = None) -> dict[str, Any]:
        if not target.strip() or len(target) > 2048:
            raise ValueError("invalid target")
        for values in (assets, entrypoints, trust_boundaries or []):
            if not isinstance(values, list):
                raise ValueError("threat model inputs must be lists")
            if any(not isinstance(item, dict) for item in values):
                raise ValueError("threat model entries must be JSON objects")
        assumptions = assumptions or []
        if not isinstance(assumptions, list):
            raise ValueError("threat model assumptions must be a list")
        if any(not isinstance(item, str) or not item.strip() or len(item) > 2000 for item in assumptions):
            raise ValueError("invalid threat model assumption")
        model = {
            "schema_version": 1, "scan_id": self.workspace.scan_id, "target": target,
            "generated_at": datetime.now(UTC).isoformat(),
            "assets": assets, "entrypoints": entrypoints,
            "trust_boundaries": trust_boundaries or [],
            "assumptions": assumptions,
            "status": "hypothesis_only",
            "disclaimer": (
                "This is an analyst planning artifact, not a vulnerability finding. "
                "Validate every hypothesis using in-scope tests and RIFTAVYR evidence verification."
            ),
        }
        self.workspace.write_json_atomic("agent_runtime/threat_model.json", model)
        return model

    def load(self) -> dict[str, Any]:
        model = self.workspace.read_json("agent_runtime/threat_model.json")
        if model.get("scan_id") != self.workspace.scan_id:
            raise ValueError("threat model belongs to a different scan")
        return model

    def amend(self, section: str, item: dict[str, Any], *, source: str, confidence: float) -> dict[str, Any]:
        """Step 6.2: shared-model amendment; every change carries source + confidence."""
        if section not in ("assets", "entrypoints", "trust_boundaries", "assumptions",
                           "roles", "auth_methods", "tenant_boundaries", "sensitive_operations",
                           "vulnerabilities", "unresolved_hypotheses", "verified_attack_paths"):
            raise ValueError(f"unknown threat-model section {section!r}")
        if not source or not 0.0 <= confidence <= 1.0:
            raise ValueError("amendment requires source and confidence in [0,1]")
        model = self.load()
        entries = model.setdefault(section, [])
        entries.append({**item, "_source": source, "_confidence": confidence,
                        "_amended_at": datetime.now(UTC).isoformat()})
        model["updated_at"] = datetime.now(UTC).isoformat()
        self.workspace.write_json_atomic("agent_runtime/threat_model.json", model)
        return model

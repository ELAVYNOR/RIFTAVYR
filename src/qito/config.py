"""Unified QITO configuration: defaults, per-application overrides, named policies."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, fields, replace
from typing import Any, Mapping

from .contracts import QitoMode
from .policies import QitoConfig

_VALID = {f.name for f in fields(QitoConfig)}


@dataclass
class QitoSettings:
    default: QitoConfig = field(default_factory=QitoConfig.from_env)
    overrides: dict[str, dict[str, Any]] = field(default_factory=dict)   # application -> QitoConfig fields
    policies: dict[str, dict[str, Any]] = field(default_factory=dict)    # policy name -> QitoConfig fields

    def _apply(self, cfg: QitoConfig, ov: Mapping[str, Any]) -> QitoConfig:
        bad = set(ov) - _VALID
        if bad:
            raise ValueError(f"unknown QITO config fields: {sorted(bad)}")
        ov = dict(ov)
        if "mode" in ov:
            ov["mode"] = QitoMode(ov["mode"])
        return replace(cfg, **ov)

    def has_policy(self, name: str | None) -> bool:
        if not name or name == "default":
            return True
        return name in self.policies or name in {m.value for m in QitoMode}

    def for_app(self, app: str, policy: str | None = None) -> QitoConfig:
        cfg = self._apply(self.default, self.overrides.get(app, {}))
        if policy and policy != "default":
            cfg = self._apply(cfg, {"mode": policy} if policy in {m.value for m in QitoMode}
                              else self.policies[policy])
        if cfg.evidence_dir:  # isolate even when a named policy supplies the directory
            cfg = replace(cfg, evidence_dir=os.path.join(cfg.evidence_dir, app))
        return cfg

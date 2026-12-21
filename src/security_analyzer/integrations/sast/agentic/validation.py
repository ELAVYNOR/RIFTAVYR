from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from security_analyzer.integrations.sast.agentic.repository_inventory import sha256_file

CWE_BY_TAG = "cwe-"
SEV = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}


def safe_relpath(root: Path, rel: str) -> str | None:
    """Return a normalized repo-relative path or None if outside the authorized repository."""
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        return None
    rel = rel.replace("\\", "/")
    if rel.startswith("file://"):
        rel = rel[7:]
    p = Path(rel)
    try:
        resolved = (root / p).resolve(strict=True) if not p.is_absolute() else p.resolve(strict=True)
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    return resolved.relative_to(root.resolve()).as_posix()


def import_sarif(root: Path, sarif: dict[str, Any] | str | Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (findings, rejected). Paths outside the repo or lines that do not exist are rejected."""
    if isinstance(sarif, (str, Path)):
        try:
            sarif = json.loads(Path(sarif).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return [], [{"reason": "unreadable SARIF"}]
    findings, rejected = [], []
    for run in (sarif.get("runs") or []) if isinstance(sarif, dict) else []:
        tool = str(((run.get("tool") or {}).get("driver") or {}).get("name") or "sarif")
        rules = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or [] if isinstance(r, dict)}
        for res in run.get("results") or []:
            try:
                loc = res["locations"][0]["physicalLocation"]
                uri = loc["artifactLocation"]["uri"]
                line = int(loc.get("region", {}).get("startLine"))
            except (KeyError, IndexError, TypeError, ValueError):
                rejected.append({"reason": "missing physical location", "rule": res.get("ruleId")})
                continue
            rel = safe_relpath(root, uri)
            if rel is None:
                rejected.append({"reason": "path outside authorized repository", "path": str(uri)[:200]})
                continue
            rule = rules.get(res.get("ruleId"), {})
            tags = [str(t).lower() for t in (rule.get("properties") or {}).get("tags", [])]
            cwe = next((("CWE-" + t.split(CWE_BY_TAG)[-1].split(":")[0]) for t in tags if CWE_BY_TAG in t), "")
            findings.append({"rule_id": res.get("ruleId", ""), "scanner": tool, "path": rel, "line": line, "cwe": cwe,
                             "severity": SEV.get(str(res.get("level", "warning")).lower(), "MEDIUM"),
                             "message": str((res.get("message") or {}).get("text", ""))[:300]})
    return findings, rejected


def repo_unchanged(root: Path, before: dict[str, str]) -> bool:
    return all((root / rel).is_file() and sha256_file(root / rel) == digest for rel, digest in before.items())

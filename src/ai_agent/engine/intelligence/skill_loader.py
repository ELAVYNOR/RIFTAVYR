"""Bounded, deterministic security-skill discovery and compatibility validation.

Skill files remain inert Markdown. Selection is deterministic and advisory: it
never grants scope, permissions, or execution authority to an agent.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Iterable

_SKILL_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_TOKEN = re.compile(r"[^a-z0-9]+")

# Normalize common technology and vulnerability vocabulary to the names already
# present in the repository. This is a selector, not a second skill catalogue.
_ALIASES = {
    "k8s": "kubernetes",
    "kubernetes": "kubernetes",
    "spring": "springboot",
    "spring boot": "springboot",
    "graphql api": "graphql",
    "jwt": "authentication_jwt",
    "bola": "idor",
    "broken object level authorization": "idor",
    "ssrf": "ssrf",
    "server-side request forgery": "ssrf",
    "server side request forgery": "ssrf",
    "sqli": "sql_injection",
    "sql injection": "sql_injection",
    "xss": "xss",
    "cross site scripting": "xss",
    "rce": "rce",
    "remote code execution": "rce",
    "xxe": "xxe",
    "idor": "idor",
    "oauth2": "oauth",
    "oidc": "oauth",
    "aws": "aws",
    "gcp": "gcp",
    "azure": "azure",
}

_CLASS_SKILL_BUNDLES: dict[str, tuple[str, ...]] = {
    "idor": ("vulnerabilities/idor", "vulnerabilities/broken_function_level_authorization"),
    "idor_bola": ("vulnerabilities/idor", "vulnerabilities/broken_function_level_authorization"),
    "sql_injection": ("vulnerabilities/sql_injection", "vulnerabilities/query_language_injection"),
    "nosql_injection": ("vulnerabilities/nosql_injection",),
    "xss": ("vulnerabilities/xss",),
    "ssrf": ("vulnerabilities/ssrf",),
    "jwt_auth": ("vulnerabilities/authentication_jwt", "protocols/oauth"),
    "business_logic": ("vulnerabilities/business_logic", "vulnerabilities/race_conditions"),
    "graphql": ("protocols/graphql", "vulnerabilities/broken_function_level_authorization"),
    "mass_assignment": ("vulnerabilities/mass_assignment",),
    "oauth_sso_saml": ("protocols/oauth",),
    "file_upload": ("vulnerabilities/insecure_file_uploads",),
    "deserialization": ("vulnerabilities/insecure_deserialization",),
    "race_condition": ("vulnerabilities/race_conditions",),
    "subdomain_takeover": ("vulnerabilities/subdomain_takeover",),
    "graphql_depth": ("protocols/graphql",),
    "ssti": ("vulnerabilities/ssti",),
    "xxe": ("vulnerabilities/xxe",),
    "open_redirect": ("vulnerabilities/open_redirect",),
    "path_traversal": ("vulnerabilities/path_traversal_lfi_rfi",),
    "csrf": ("vulnerabilities/csrf",),
}


def _normalize(value: object) -> str:
    text = str(value or "").strip().casefold()
    return _TOKEN.sub("_", text).strip("_")


def bundle_for_hypothesis(category: str, technology_hints: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Select a bounded class-specific skill bundle plus known technology skills."""
    base = _CLASS_SKILL_BUNDLES.get(_normalize(category), ())
    tech = tuple(f"technologies/{_normalize(value)}" for value in technology_hints if _normalize(value))
    return tuple(dict.fromkeys((*base, *tech)))


class SkillLoader:
    MAX_SKILLS = 5
    MAX_BYTES = 48 * 1024
    MAX_CATALOG = 5000

    def __init__(self, skill_root: str | Path) -> None:
        root = Path(skill_root).expanduser()
        if root.is_symlink():
            raise ValueError("skill root cannot be a symlink")
        self.root = root.resolve()
        self.last_validation: dict[str, dict[str, object]] = {}
        if not self.root.is_dir():
            raise FileNotFoundError("configured RIFTAVYR skill root does not exist")

    def _candidate_paths(self) -> list[tuple[str, Path]]:
        candidates: list[tuple[str, Path]] = []
        try:
            entries = sorted(self.root.iterdir(), key=lambda p: p.name.casefold())
        except OSError as exc:
            raise ValueError("skill catalogue cannot be read") from exc
        for path in entries:
            if path.is_file() and not path.is_symlink() and path.suffix.casefold() == ".md":
                if _SKILL_NAME.fullmatch(path.stem):
                    candidates.append((path.stem, path))
            elif path.is_dir() and not path.is_symlink() and _SKILL_NAME.fullmatch(path.name):
                try:
                    children = sorted(path.iterdir(), key=lambda p: p.name.casefold())
                except OSError:
                    continue
                for child in children:
                    if (
                        child.is_file()
                        and not child.is_symlink()
                        and child.suffix.casefold() == ".md"
                        and _SKILL_NAME.fullmatch(child.stem)
                    ):
                        candidates.append((f"{path.name}/{child.stem}", child))
            if len(candidates) > self.MAX_CATALOG:
                raise ValueError("skill catalogue exceeds configured entry limit")
        return candidates

    def available(self) -> tuple[str, ...]:
        return tuple(sorted(name for name, _ in self._candidate_paths()))

    def validate_catalog(self) -> dict[str, object]:
        """Validate names, regular-file status, UTF-8, size and root containment."""
        valid: list[dict[str, object]] = []
        invalid: list[dict[str, object]] = []
        for name, path in self._candidate_paths():
            try:
                if path.is_symlink() or not path.is_file():
                    raise ValueError("not a regular file")
                resolved = path.resolve(strict=True)
                if not resolved.is_relative_to(self.root):
                    raise ValueError("skill path escapes configured root")
                size = resolved.stat().st_size
                if size <= 0:
                    raise ValueError("skill is empty")
                if size > self.MAX_BYTES:
                    raise ValueError(f"skill exceeds {self.MAX_BYTES} bytes")
                content = resolved.read_text(encoding="utf-8")
                if not content.strip():
                    raise ValueError("skill contains no usable text")
                from ai_agent.engine.agent_engine.skills.validate import validate_skill_contract
                contract = validate_skill_contract(content)
                if contract["status"] == "invalid":
                    raise ValueError(str(contract["reason"]))
                self.last_validation[name] = contract
                valid.append({
                    "name": name,
                    "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                    "contract_status": str(contract["status"]),
                    "missing_contract_sections": list(contract["missing_sections"]),
                })
            except (OSError, UnicodeError, ValueError) as exc:
                invalid.append({"name": name, "reason": str(exc)[:240]})
        return {
            "valid_count": len(valid),
            "invalid_count": len(invalid),
            "valid": valid,
            "invalid": invalid,
        }

    def load(self, names: list[str] | tuple[str, ...]) -> dict[str, str]:
        if (
            not isinstance(names, (list, tuple))
            or not names
            or len(names) > self.MAX_SKILLS
            or any(not isinstance(name, str) for name in names)
            or len(set(names)) != len(names)
        ):
            raise ValueError("request between 1 and 5 unique skill names")
        result: dict[str, str] = {}
        for name in names:
            if len(name) > 130 or ".." in name or name.startswith("/"):
                raise ValueError("invalid skill name")
            parts = name.split("/")
            if len(parts) not in (1, 2) or any(not _SKILL_NAME.fullmatch(part) for part in parts):
                raise ValueError("invalid skill path")
            path = self.root.joinpath(*parts).with_suffix(".md")
            if path.is_symlink() or not path.is_file():
                raise FileNotFoundError(f"skill not found: {name}")
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(self.root):
                raise ValueError("skill path escapes configured root")
            if resolved.stat().st_size > self.MAX_BYTES:
                raise ValueError(f"skill exceeds {self.MAX_BYTES} bytes")
            content = resolved.read_text(encoding="utf-8")
            if not content.strip():
                raise ValueError(f"skill is empty: {name}")
            from ai_agent.engine.agent_engine.skills.validate import validate_skill_contract
            contract = validate_skill_contract(content)
            self.last_validation[name] = contract
            if contract["status"] == "invalid":
                raise ValueError(f"skill {name} unavailable: {contract['reason']}")
            result[name] = content
        return result

    def load_for_hypothesis(self, category: str, technology_hints: tuple[str, ...] = ()) -> dict[str, str]:
        """Load only available skills selected for one class/technology context."""
        available = set(self.available())
        selected = [name for name in bundle_for_hypothesis(category, technology_hints)
                    if name in available][:self.MAX_SKILLS]
        return self.load(selected) if selected else {}

    def select(
        self,
        *,
        technologies: Iterable[str] = (),
        vulnerability_classes: Iterable[str] = (),
        tools: Iterable[str] = (),
        scan_mode: str | None = None,
        limit: int = MAX_SKILLS,
    ) -> dict[str, str]:
        """Select existing skills from observed technology/risk signals.

        Exact aliases and category membership are used; arbitrary LLM-provided
        paths are never accepted. The returned mapping is ready for ContextManager.
        """
        if type(limit) is not int or not 1 <= limit <= self.MAX_SKILLS:
            raise ValueError("skill selection limit must be between 1 and 5")

        def values(items: Iterable[str], label: str) -> list[str]:
            if isinstance(items, (str, bytes)):
                raise ValueError(f"{label} must be an iterable of names, not a string")
            output = []
            for item in items:
                if not isinstance(item, str) or not item.strip() or len(item) > 100:
                    continue
                normalized = _normalize(item)
                if normalized:
                    output.append(_ALIASES.get(item.strip().casefold(), normalized))
            return output[:100]

        tech_values = values(technologies, "technologies")
        vuln_values = values(vulnerability_classes, "vulnerability_classes")
        tool_values = values(tools, "tools")
        names = self.available()
        scores: dict[str, int] = {}

        def add(category: str, signals: list[str], weight: int) -> None:
            for name in names:
                if not name.startswith(category + "/"):
                    continue
                stem = name.split("/", 1)[1]
                if any(signal == stem or signal in stem or stem in signal for signal in signals):
                    scores[name] = scores.get(name, 0) + weight

        add("frameworks", tech_values, 100)
        add("technologies", tech_values, 100)
        add("protocols", tech_values, 90)
        add("vulnerabilities", vuln_values, 110)
        add("tooling", tool_values, 80)

        if scan_mode:
            mode = _normalize(scan_mode)
            if mode in {"quick", "standard", "deep", "diff"}:
                candidate = f"scan_modes/{mode}"
                if candidate in names:
                    scores[candidate] = scores.get(candidate, 0) + 120

        # Cross-domain skills are lower-priority fallbacks, not unconditional loads.
        if scores:
            ranked = sorted(scores, key=lambda name: (-scores[name], name))
        else:
            ranked = []
        return self.load(ranked[:limit]) if ranked else {}

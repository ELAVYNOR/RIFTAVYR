"""Load, hash-verify, validate and query the Q-AEE knowledge files (standard library only)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from ingest.schema_validator import validate

_CWE = re.compile(r"^CWE-[0-9]{1,5}$")


class KnowledgeError(ValueError):
    pass


def _canon(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def entry_hash(entry: dict[str, Any]) -> str:
    return hashlib.sha256(_canon({k: v for k, v in entry.items() if k != "hash"})).hexdigest()


def _load_json(path: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        raise KnowledgeError(f"{path.name} missing or not a regular file")
    try:
        return json.loads(path.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KnowledgeError(f"{path.name} is not valid JSON: {exc}") from exc


def validate_entries(doc: dict[str, Any], schema: dict[str, Any], taxonomy_classes: set[str] | None = None) -> None:
    errors = validate(doc, schema)
    if errors:
        raise KnowledgeError("; ".join(errors[:5]))
    seen: set[str] = set()
    for e in doc["entries"]:
        if e["id"] in seen:
            raise KnowledgeError(f"duplicate id {e['id']}")
        seen.add(e["id"])
        if not _CWE.match(e["cwe"]):
            raise KnowledgeError(f"{e['id']}: bad CWE format")
        if taxonomy_classes is not None and e["class"] not in taxonomy_classes:
            raise KnowledgeError(f"{e['id']}: unknown class {e['class']}")
        if entry_hash(e) != e["hash"]:
            raise KnowledgeError(f"{e['id']}: entry hash mismatch")
        for key in ("symptoms", "detection_signals", "weak_signals", "miss_causes", "false_positive_causes"):
            if any(not s.strip() for s in e[key]):
                raise KnowledgeError(f"{e['id']}: empty value in {key}")


class KnowledgeStore:
    def __init__(self, root: str | Path, verify: bool = True) -> None:
        self.root = Path(root)
        kdir = self.root / "knowledge"
        manifest = _load_json(kdir / "manifest.json")
        if manifest.get("schema_version") != "knowledge-manifest-v1":
            raise KnowledgeError("manifest schema_version mismatch")
        self.version = manifest["version"]
        self.file_hashes: dict[str, str] = dict(manifest["files"])
        docs: dict[str, Any] = {}
        for name, expected in self.file_hashes.items():
            path = kdir / name
            if path.is_symlink() or not path.is_file():
                raise KnowledgeError(f"{name} missing")
            data = path.read_bytes()
            if verify and hashlib.sha256(data).hexdigest() != expected:
                raise KnowledgeError(f"{name} hash mismatch")
            docs[name] = _load_json(path)
        kdoc = docs["vuln_knowledge.json"]
        if kdoc.get("version") != self.version:
            raise KnowledgeError("knowledge version differs from manifest version")
        schema = _load_json(self.root / "contracts" / "schemas" / "vuln-knowledge-v1.schema.json")
        from ingest.taxonomy import CLASSES
        validate_entries(kdoc, schema, set(CLASSES))
        self.entries: list[dict[str, Any]] = kdoc["entries"]
        self.families: list[dict[str, Any]] = docs["payload_families.json"]["families"]
        self.rules: list[dict[str, Any]] = docs["rule_library.json"]["rules"]
        self._by_id = {e["id"]: e for e in self.entries}
        self._by_class: dict[str, list[dict[str, Any]]] = {}
        self._by_cwe: dict[str, list[dict[str, Any]]] = {}
        for e in self.entries:
            self._by_class.setdefault(e["class"], []).append(e)
            self._by_cwe.setdefault(e["cwe"], []).append(e)

    def get(self, entry_id: str) -> dict[str, Any] | None:
        return self._by_id.get(entry_id)

    def for_class(self, vuln_class: str) -> list[dict[str, Any]]:
        return list(self._by_class.get(vuln_class, []))

    def for_cwe(self, cwe: str) -> list[dict[str, Any]]:
        return list(self._by_cwe.get(cwe, []))

    def confirming_signals(self, vuln_class: str) -> list[str]:
        return sorted({s for e in self._by_class.get(vuln_class, []) for s in e["detection_signals"]})

    def weak_signals(self, vuln_class: str) -> list[str]:
        return sorted({s for e in self._by_class.get(vuln_class, []) for s in e["weak_signals"]})

    def false_positive_causes(self, vuln_class: str) -> list[str]:
        return sorted({c for e in self._by_class.get(vuln_class, []) for c in e["false_positive_causes"]})

    def miss_cause_shares(self, vuln_class: str) -> dict[str, float]:
        entries = self._by_class.get(vuln_class, [])
        if not entries:
            return {}
        counts: dict[str, int] = {}
        for e in entries:
            for c in set(e["miss_causes"]):
                counts[c] = counts.get(c, 0) + 1
        return {c: round(n / len(entries), 6) for c, n in sorted(counts.items())}

    def families_for(self, vuln_class: str) -> list[dict[str, Any]]:
        return [f for f in self.families if f["class"] == vuln_class]

    def rules_for(self, vuln_class: str) -> list[dict[str, Any]]:
        return [r for r in self.rules if r["class"] == vuln_class]

    def summary(self) -> dict[str, Any]:
        return {"version": self.version, "entries": len(self.entries), "classes": len(self._by_class),
                "families": len(self.families), "rules": len(self.rules), "file_hashes": dict(sorted(self.file_hashes.items()))}

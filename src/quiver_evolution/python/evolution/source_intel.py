"""Task-focused source context built on the repository index."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from context.code_index import affected_by, config_links, disconnected, duplicated, symbol_source, tests_for

MAX_FILE_CHARS = 12000
_ENTRY = re.compile(r"__name__\s*==|^func main\(", re.M)


def read(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8", errors="replace")


def entry_points(root: Path, index: dict[str, Any]) -> list[str]:
    return sorted(r for r, i in index["files"].items() if not i["is_test"] and _ENTRY.search(read(root, r)))


def unused_dependencies(root: Path, index: dict[str, Any]) -> list[str]:
    gomod = root / "go.mod"
    if not gomod.is_file():
        return []
    used = {imp for i in index["files"].values() if i["language"] == "go" for imp in i["imports"]}
    direct = [line.split()[-2] for line in gomod.read_text(encoding="utf-8").splitlines()
              if re.match(r"^(require\s+|\t)\S+\.\S+/\S+\s+v", line) and "// indirect" not in line]
    return sorted(m for m in direct if not any(u == m or u.startswith(m + "/") for u in used))


def target_files(index: dict[str, Any], item: dict[str, Any], limit: int = 4) -> list[str]:
    target = item["target"]
    found = [t for t in target.split(",") if t in index["files"]]
    found += [e.split(":", 1)[1] for e in item.get("trace", {}).get("evidence", [])
              if e.startswith("code:") and e.split(":", 1)[1] in index["files"]]
    if not found:
        words = {w for w in re.findall(r"[a-z]+", f"{item['kind']} {target} {item['why']}".lower()) if len(w) > 4}
        scored = []
        for rel, info in index["files"].items():
            if info["is_test"]:
                continue
            names = (rel + " " + " ".join(s["name"] for s in info["symbols"])).lower()
            score = sum(1 for w in words if w in names)
            if score:
                scored.append((-score, rel))
        found = [rel for _, rel in sorted(scored)]
    return list(dict.fromkeys(found))[:limit]


def build_context(root: Path, index: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    files = target_files(index, item)
    items: list[dict[str, str]] = []
    dependents: set[str] = set()
    tests: set[str] = set()
    interfaces: dict[str, list[str]] = {}
    for rel in files:
        info = index["files"][rel]
        dependents.update(affected_by(index, rel))
        tests.update(tests_for(index, rel))
        interfaces[rel] = sorted(s["name"] for s in info["symbols"] if not s["name"].split(".")[-1].startswith("_"))
        text = read(root, rel)
        if len(text) > MAX_FILE_CHARS:
            text = "\n\n".join(symbol_source(root, rel, s["name"], index) for s in info["symbols"])[:MAX_FILE_CHARS]
        items.append({"id": f"code:{rel}", "text": text})
    for rel in sorted(tests)[:2]:
        items.append({"id": f"code:{rel}", "text": read(root, rel)[:3000]})
    links = config_links(root, index)
    duplicates = [g for g in duplicated(index) if set(g) & set(files)]
    return {
        "files": files,
        "hashes": {rel: index["files"][rel]["sha256"] for rel in files},
        "dependents": sorted(dependents),
        "tests": sorted(tests),
        "interfaces": interfaces,
        "config_links": {rel: links.get(rel, []) for rel in files},
        "duplicates": duplicates,
        "disconnected": [m for m in disconnected(index)["modules"] if m in files],
        "index_hash": index["root_hash"],
        "items": items,
        "evidence_ids": [i["id"] for i in items],
    }

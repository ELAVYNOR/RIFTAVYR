from __future__ import annotations

from typing import Any


def _module_file(module: str, analyses: dict[str, dict[str, Any]]) -> str | None:
    base = module.replace(".", "/")
    for candidate in (base + ".py", base + "/__init__.py"):
        if candidate in analyses:
            return candidate
    return None


def build_call_graph(analyses: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Resolve unique local calls, including explicit imported aliases across files."""
    defs: dict[str, list[tuple[str, str]]] = {}
    for rel, analysis in analyses.items():
        for name in (analysis.get("functions") or {}):
            defs.setdefault(name, []).append((rel, name))

    edges: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    for rel, analysis in sorted(analyses.items()):
        bindings = analysis.get("import_bindings") or {}
        symbols = bindings.get("symbols") or {}
        modules = bindings.get("modules") or {}
        for name, function in (analysis.get("functions") or {}).items():
            for call in function.get("calls", []):
                callee = str(call.get("callee") or "")
                target: tuple[str, str] | None = None
                imported = symbols.get(callee)
                if imported:
                    module, _, imported_name = imported.rpartition(".")
                    target_file = _module_file(module, analyses)
                    if target_file and imported_name in (analyses[target_file].get("functions") or {}):
                        target = (target_file, imported_name)
                elif "." in callee:
                    prefix, _, suffix = callee.partition(".")
                    module = modules.get(prefix)
                    target_file = _module_file(module, analyses) if module else None
                    if target_file and suffix in (analyses[target_file].get("functions") or {}):
                        target = (target_file, suffix)
                else:
                    candidates = defs.get(callee, [])
                    if len(candidates) == 1:
                        target = candidates[0]

                row = {"caller": f"{rel}:{name}", "callee": callee, "line": call.get("line")}
                if target:
                    edges.append({**row, "resolved_to": f"{target[0]}:{target[1]}",
                                  "resolution": "explicit_import" if imported or "." in callee else "unique_local"})
                else:
                    candidates = defs.get(callee.rsplit(".", 1)[-1], [])
                    reason = "ambiguous" if len(candidates) > 1 else "external_or_dynamic"
                    unresolved.append({**row, "reason": reason})

    return {
        "edges": sorted(edges, key=lambda item: (item["caller"], item.get("line") or 0, item["callee"])),
        "unresolved": unresolved,
    }

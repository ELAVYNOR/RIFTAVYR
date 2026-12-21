from __future__ import annotations

from typing import Any

BOUNDARY_BY_SINK = {"sql": "application->database", "command": "application->operating_system",
                    "file": "application->filesystem", "http": "application->external_network",
                    "code_eval": "application->interpreter", "deserialization": "application->deserializer",
                    "template": "application->browser", "redirect": "application->browser"}


def build_trust_boundaries(routes: list[dict[str, Any]], flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = [{"boundary": "internet->application", "crossing": f"{','.join(r['methods'])} {r['path']}",
            "file": r["file"], "line": r["line"],
            "enforcement": "authentication" if r["auth_required"] else "none",
            "authorization_checked": r["authz_checked"]} for r in routes]
    for f in flows:
        out.append({"boundary": BOUNDARY_BY_SINK.get(f["sink_type"], "application->other"), "crossing": f["sink_call"] if "sink_call" in f else f["sink_type"],
                    "file": f["file"], "line": f["line"],
                    "enforcement": "sanitized:" + ",".join(f["sanitizers"]) if f["status"] == "sanitized" else "none"})
    return out

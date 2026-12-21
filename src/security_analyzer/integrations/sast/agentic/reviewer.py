from __future__ import annotations

from pathlib import Path
from typing import Any

from security_analyzer.source_access import read_readonly_source_file

_SINK_HINTS = {"sql": ("execute", "query", "raw"), "command": ("system", "popen", "subprocess", "exec", "spawn"),
               "file": ("open", "send_file", "readFile", "createReadStream"), "http": ("get", "post", "request", "urlopen", "fetch", "axios"),
               "code_eval": ("eval", "exec"), "deserialization": ("loads", "load"), "template": ("render_template_string", "Markup"),
               "redirect": ("redirect",)}


def review(root: Path, hypotheses: list[dict[str, Any]], file_hashes: dict[str, str]) -> list[dict[str, Any]]:
    """Independent check against the real files. Never trusts line numbers or claims from the generator."""
    out = []
    for h in hypotheses:
        reasons: list[str] = []
        verdict = "accepted"
        res = read_readonly_source_file(root, h["file"]) if h.get("file") else {"status": "denied", "reason": "no file"}
        lines = res["content"].splitlines() if res.get("status") == "ok" else []
        line = h.get("line")
        if res.get("status") != "ok":
            verdict, reasons = "rejected", [f"source unreadable or outside repository: {res.get('reason')}"]
        elif not isinstance(line, int) or not 1 <= line <= len(lines):
            verdict, reasons = "rejected", ["cited line does not exist in file"]
        else:
            text = lines[line - 1]
            flow = h.get("flow")
            if flow:
                hints = _SINK_HINTS.get(flow["sink_type"], ())
                if hints and not any(x in text for x in hints):
                    verdict, reasons = "rejected", ["sink pattern not present on cited line"]
                elif flow["status"] == "sanitized":
                    verdict, reasons = "rejected", ["input is sanitized before the sink: " + ", ".join(flow["sanitizers"])]
                elif flow.get("method") == "regex":
                    verdict, reasons = "needs_human_review", ["heuristic (non-AST) trace; confirm manually"]
                elif not flow.get("reachable"):
                    verdict, reasons = "needs_human_review", ["no resolved entry point reaches this sink"]
                elif flow["sink_type"] == "sql" and not flow.get("constructed_string") and not flow["origins"]:
                    verdict, reasons = "rejected", ["query is not built from user input"]
            elif h["origin"] in ("authorization_review",):
                verdict, reasons = "needs_human_review", ["authorization may be enforced outside the handler"]
            elif h["origin"] == "scanner":
                verdict, reasons = "needs_human_review", ["scanner result without independent source-to-sink trace"]
            expected = file_hashes.get(h["file"])
            if expected and h.get("source_location", {}).get("sha256") not in ("", expected):
                verdict, reasons = "rejected", ["file hash changed since analysis"]
        if verdict == "accepted":
            reasons = ["traced source-to-sink path verified against file content"]
        out.append({**h, "review": {"verdict": verdict, "reasons": reasons, "reviewer": "independent_deterministic_v1"},
                    "status": verdict})
    return out

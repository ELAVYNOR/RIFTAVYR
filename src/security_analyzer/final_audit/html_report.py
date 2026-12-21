"""Static HTML acceptance report (all values escaped)."""
from __future__ import annotations

from html import escape
from typing import Any


def render_html(report: dict[str, Any]) -> str:
    rows = []
    for section, data in report["sections"].items():
        for c in data.get("checks", []):
            rows.append(f"<tr class='{escape(c['status'])}'><td>{escape(section)}</td><td>{escape(c['id'])}</td>"
                        f"<td>{escape(c['requirement'])}</td><td>{escape(c['status'])}</td>"
                        f"<td>{escape(str(c['detail']))}</td></tr>")
    v = report["verdict"]
    return ("<!doctype html><html><head><meta charset='utf-8'><title>RIFTAVYR Final Acceptance Report</title>"
            "<style>body{font-family:sans-serif;margin:2rem}table{border-collapse:collapse;width:100%}"
            "td,th{border:1px solid #ccc;padding:4px 8px;font-size:13px}.FAIL{background:#fdd}"
            ".NOT_TESTED{background:#ffd}.PASS{background:#dfd}</style></head><body>"
            f"<h1>RIFTAVYR Final Acceptance Report</h1><p>Scan: {escape(str(report['scan_id']))}</p>"
            f"<p><b>Readiness: {escape(str(v.get('state', '')))} (production_ready={escape(str(v['production_ready']))})</b> — {escape(v['reason'])}</p>"
            f"<p>Checks: {escape(str(v['counts']))}; tests: {escape(str(report['tests']))}</p>"
            "<table><tr><th>Section</th><th>ID</th><th>Requirement</th><th>Status</th><th>Detail</th></tr>"
            + "".join(rows) + "</table></body></html>")

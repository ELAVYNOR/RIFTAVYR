from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from security_analyzer.utils.redaction import scrub_text

_MD_ESCAPE_CHARS = str.maketrans({
    "\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_", "{": "\\{",
    "}": "\\}", "[": "\\[", "]": "\\]", "(": "\\(", ")": "\\)",
    "#": "\\#", "+": "\\+", "-": "\\-", "!": "\\!", "|": "\\|",
    "<": "&lt;", ">": "&gt;", "~": "\\~",
})


def _md_escape(value: Any) -> str:
    cleaned = str(value if value is not None else "").replace("\r", " ").replace("\n", " ").strip()
    return cleaned.translate(_MD_ESCAPE_CHARS)


def _md_cell(value: Any) -> str:
    return _md_escape(value)


def _safe_location(value: Any) -> str:
    raw = str(value or "")
    try:
        parsed = urlsplit(raw)
        if not parsed.scheme or not parsed.hostname:
            return scrub_text(raw)
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host + (f":{parsed.port}" if parsed.port else "")
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path, "", ""))
    except ValueError:
        return "[invalid-location]"


def _safe_risk(item: dict[str, Any]) -> str:
    assessment = item.get("risk_assessment") or (item.get("metadata") or {}).get("severity_assessment") or {}
    score = assessment.get("risk_score")
    band = assessment.get("risk_band")
    if score is None:
        return "Not assessed"
    try:
        return f"Internal ranking (not CVSS): {float(score):.2f}/10 ({_md_escape(band or 'unrated')})"
    except (TypeError, ValueError):
        return "Not assessed"


def render_markdown_report(report: dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    coverage = report.get("coverage") or report.get("coverage_summary") or {}
    endpoint_coverage_summary = coverage.get("endpoint_coverage") or {}
    verification_coverage_summary = endpoint_coverage_summary.get("evidence_verification_coverage") or {}
    target_policy = report.get("target_policy") or {}

    stages_raw = coverage.get("stages") or {}
    if isinstance(stages_raw, list):
        stages = [
            (str(item.get("stage_id", "unknown")), item)
            for item in stages_raw if isinstance(item, dict)
        ]
    elif isinstance(stages_raw, dict):
        stages = list(stages_raw.items())
    else:
        stages = []

    severity_counts = (
        summary.get("confirmed_by_severity")
        or summary.get("severity_counts")
        or {}
    )
    confirmed = report.get("confirmed_vulnerabilities")
    if confirmed is None:
        confirmed = report.get("confirmed_findings") or []
    review_queue = report.get("review_queue") or []
    potential_findings = report.get("potential_findings") or []
    needs_human_review = report.get("needs_human_review") or []
    human_review_items = needs_human_review if "needs_human_review" in report else review_queue
    suppressed = report.get("suppressed_false_positives") or []
    verified_count = summary.get(
        "evidence_verified_count",
        summary.get("evidence_artifacts_verified", 0),
    )
    invalid_count = summary.get(
        "evidence_invalid_count",
        summary.get("evidence_integrity_failures", 0),
    )
    run_quality = report.get("run_quality") if isinstance(report.get("run_quality"), dict) else {}
    quality_score = run_quality.get("score")
    quality_display = f"{quality_score}/100" if isinstance(quality_score, (int, float)) else "Not measured"

    lines: list[str] = [
        "# Security Assessment Report",
        "",
        f"- **Scan ID:** `{_md_escape(report.get('scan_id', ''))}`",
        f"- **Target:** `{_md_escape(_safe_location(report.get('target', '')))}`",
        f"- **Generated At:** `{_md_escape(report.get('generated_at', ''))}`",
        f"- **Overall Pipeline Status:** `{_md_escape(report.get('overall_pipeline_status', summary.get('overall_status', 'UNKNOWN')))}`",
        f"- **Target Fingerprint:** `{_md_escape(str(target_policy.get('fingerprint', ''))[:16])}`",
        "",
        "## 1. Executive Summary",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Total Assets | {coverage.get('total_assets', summary.get('total_assets', 0))} |",
        f"| Total Endpoints | {coverage.get('total_endpoints', summary.get('total_endpoints', 0))} |",
        f"| Unique URLs | {coverage.get('unique_urls', 0)} |",
        f"| Unprobed Endpoints | {coverage.get('unprobed_endpoints', 0)} |",
        f"| Confirmed Findings | {summary.get('confirmed_count', 0)} |",
        f"| Potential Findings (Not Confirmed) | {summary.get('potential_findings_count', 0)} |",
        f"| Findings Requiring Human Review | {summary.get('needs_human_review_count', summary.get('review_queue_count', 0))} |",
        f"| Suppressed False Positives | {summary.get('suppressed_false_positives_count', summary.get('false_positive_count', 0))} |",
        f"| Evidence Artifacts Verified | {verified_count} |",
        f"| Evidence Integrity Failures | {invalid_count} |",
        f"| Operational Run Quality (not detection accuracy) | {quality_display} |",
        f"| AI-confirmed findings | {(summary.get('ai_final_review') or {}).get('confirmed_count', 0)} |",
        f"| Needs human verification | {(summary.get('ai_final_review') or {}).get('low_confidence_count', 0)} |",
        f"| Filtered findings (audit only) | {(summary.get('ai_final_review') or {}).get('no_signal_count', 0)} |",
        f"| Restricted filtered audit reference | {_md_escape(report.get('filtered_findings_audit_log') or 'not available')} |",
        f"| AI reruns requested / executed / denied | {(summary.get('ai_reruns') or {}).get('requested', 0)} / {(summary.get('ai_reruns') or {}).get('approved_or_executed', 0)} / {(summary.get('ai_reruns') or {}).get('denied', 0)} |",
        f"| AI tokens (input / output / total) | {(summary.get('ai_usage') or {}).get('input_tokens', 0)} / {(summary.get('ai_usage') or {}).get('output_tokens', 0)} / {(summary.get('ai_usage') or {}).get('total_tokens', 0)} |",
        f"| Known AI cost (USD) | {(summary.get('ai_usage') or {}).get('known_cost_usd') if (summary.get('ai_usage') or {}).get('known_cost_usd') is not None else 'Not priced'} |",
        f"| Unknown-cost calls | {(summary.get('ai_usage') or {}).get('unknown_cost_calls', 0)} |",
        f"| Endpoint Execution Coverage | {endpoint_coverage_summary.get('execution_coverage', 'not available')} |",
        f"| Unresolved Threat Hypotheses | {verification_coverage_summary.get('hypotheses_unresolved', 0)} |",
        "",
        "### Severity Breakdown (Confirmed Findings)",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        (
            f"| {severity_counts.get('CRITICAL', 0)} | {severity_counts.get('HIGH', 0)} | "
            f"{severity_counts.get('MEDIUM', 0)} | {severity_counts.get('LOW', 0)} | "
            f"{severity_counts.get('INFO', 0)} |"
        ),
        "",
        "## 2. Scope and Coverage",
        "",
        f"- **Target host:** {_md_escape(target_policy.get('root_host') or 'Unknown')}",
        "",
        "| Stage | Status | Tested | Total | Skipped | Notes |",
        "|---|---|---:|---:|---:|---|",
    ]

    for stage_id, info in stages:
        lines.append(
            f"| `{_md_escape(stage_id)}` | {_md_cell(info.get('status'))} | "
            f"{info.get('targets_tested', 0)} | {info.get('targets_total', 0)} | "
            f"{info.get('targets_skipped', 0)} | {_md_cell(info.get('error') or info.get('summary') or info.get('reason', ''))} |"
        )
    lines.append("")
    endpoint_summary = coverage.get("endpoint_coverage") or {}
    if endpoint_summary:
        lines.extend([
            "### Endpoint-Level Coverage",
            "",
            "| Measure | Value |",
            "|---|---:|",
            f"| Discovered endpoints | {endpoint_summary.get('discovered_endpoints', 0)} |",
            f"| Eligible in-scope endpoints | {endpoint_summary.get('eligible_endpoints', 0)} |",
            f"| Endpoints with a tracked test plan | {endpoint_summary.get('endpoints_with_test_plan', 0)} |",
            f"| Endpoints with completed tests | {endpoint_summary.get('endpoints_with_completed_tests', 0)} |",
            f"| Endpoints with no completed tests | {endpoint_summary.get('endpoints_never_tested', 0)} |",
            f"| Threat hypotheses | { (endpoint_summary.get('evidence_verification_coverage') or {}).get('hypotheses_total', 0) } |",
            f"| Threat hypotheses independently resolved | { (endpoint_summary.get('evidence_verification_coverage') or {}).get('hypotheses_verified_or_rejected', 0) } |",
            f"| Threat hypotheses unresolved | { (endpoint_summary.get('evidence_verification_coverage') or {}).get('hypotheses_unresolved', 0) } |",
            f"| Test-plan coverage | {endpoint_summary.get('test_plan_coverage', 0)} |",
            f"| Execution coverage | {endpoint_summary.get('execution_coverage', 0)} |",
            "",
        ])
        class_rows = endpoint_summary.get("vulnerability_class_coverage") or {}
        if class_rows:
            lines.extend([
                "| Vulnerability class | Planned | Running | Completed | Failed | Skipped | Blocked | Not applicable | Not tested | Not completed |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ])
            for category, row in sorted(class_rows.items()):
                lines.append(
                    f"| `{_md_escape(category)}` | {row.get('planned', 0)} | {row.get('running', 0)} | "
                    f"{row.get('completed', 0)} | {row.get('failed', 0)} | "
                    f"{row.get('skipped', 0)} | {row.get('blocked', 0)} | "
                    f"{row.get('not_applicable', 0)} | {row.get('not_tested', 0)} | "
                    f"{row.get('not_completed', 0)} |"
                )
            lines.append("")
        identity_rows = endpoint_summary.get("identity_coverage") or {}
        if identity_rows:
            lines.extend([
                "| Identity | Role | Authenticated | Endpoints tested |",
                "|---|---|---:|---:|",
            ])
            for identity_id, row in sorted(identity_rows.items()):
                lines.append(
                    f"| `{_md_escape(identity_id)}` | {_md_escape(row.get('role', ''))} | "
                    f"{bool(row.get('authenticated'))} | {row.get('endpoints_tested', 0)} |"
                )
            lines.append("")
        endpoint_gaps = (report.get("endpoint_coverage") or {}).get("gaps") or []
        if endpoint_gaps:
            lines.extend(["**Endpoint coverage gaps (first 50):**", ""])
            for gap in endpoint_gaps:
                lines.append(
                    f"- **{_md_escape(gap.get('kind'))}** — "
                    f"`{_md_escape(gap.get('endpoint_id') or gap.get('task_id') or gap.get('stage_id') or '')}`: "
                    f"{_md_escape(gap.get('reason', ''))}"
                )
            lines.append("")

    lines.extend(["## 3. Confirmed Vulnerabilities", ""])
    if not confirmed:
        lines.extend(["No confirmed findings were recorded during this scan.", ""])
    else:
        for item in confirmed:
            meta = item.get("metadata") or {}
            location = _safe_location(meta.get("mutated_url") or meta.get("target_url") or meta.get("url") or item.get("endpoint_id", ""))
            description = scrub_text(str(item.get("description", item.get("summary", ""))))
            lines.extend([
                f"### [{_md_escape(item.get('severity'))}] {_md_escape(scrub_text(str(item.get('title') or '')))} (`{_md_escape(item.get('finding_id'))}`)",
                "",
                f"- **Verdict:** `{_md_escape(item.get('verdict'))}` (Confidence: `{item.get('confidence')}`)",
                f"- **Risk assessment:** {_safe_risk(item)}",
                f"- **Category:** `{_md_escape(item.get('category'))}`",
                f"- **Location:** `{_md_escape(location)}`",
                f"- **Description:** {_md_escape(description)}",
            ])
            badge = item.get("verification_badge")
            if badge:
                lines.append(f"- **Verification:** `{_md_escape(badge)}`")
            provenance = item.get("provenance")
            if isinstance(provenance, dict):
                digest = provenance.get("digest")
                if isinstance(digest, dict) and digest.get("path"):
                    lines.append(
                        "- **Final AI digest:** "
                        f"`{_md_escape(digest.get('path'))}` "
                        f"(SHA-256: `{_md_escape(digest.get('sha256'))}`)"
                    )
                if provenance.get("root_cause_id"):
                    lines.append(f"- **Root cause:** `{_md_escape(provenance.get('root_cause_id'))}`")
                for rerun in (provenance.get("rerun_events") or []):
                    if isinstance(rerun, dict):
                        lines.append(
                            "- **AI rerun:** "
                            f"`{_md_escape(rerun.get('tool'))}` — "
                            f"`{_md_escape(rerun.get('outcome'))}`"
                        )
            if item.get("severity_rationale"):
                lines.append(f"- **Severity rationale:** {_md_escape(scrub_text(str(item.get('severity_rationale'))))}")
            if item.get("cvss_assessment"):
                cvss = item.get("cvss_assessment")
                if isinstance(cvss, dict) and cvss.get("score_type") == "CVSS_BASE_SCORE":
                    cvss_label = f"CVSS v{cvss.get('version', '3.1')} Base Score"
                    cvss_value = f"{cvss.get('base_score')} ({cvss.get('base_severity')}) — `{cvss.get('vector', '')}`"
                else:
                    cvss_label = "CVSS source data (not independently calculated)"
                    cvss_value = json.dumps(cvss, sort_keys=True) if isinstance(cvss, (dict, list)) else str(cvss)
                lines.append(f"- **{cvss_label}:** `{_md_escape(cvss_value)}`")
            if item.get("reproduction_steps"):
                steps = item.get("reproduction_steps")
                lines.append(f"- **Reproduction:** {_md_escape(scrub_text(str(steps)))}")
            if item.get("remediation"):
                lines.append(f"- **Remediation:** {_md_escape(scrub_text(str(item.get('remediation'))))}")
            if item.get("fix_status"):
                lines.append(f"- **Fix status:** {_md_escape(str(item.get('fix_status')))}")
            if item.get("patch_path"):
                lines.append(f"- **Patch:** `{_md_escape(str(item.get('patch_path')))}`")
            if item.get("fix_explanation"):
                lines.append(f"- **Fix explanation:** {_md_escape(scrub_text(str(item.get('fix_explanation'))))}")
            evidence_items = item.get("resolved_evidence") or item.get("evidence") or []
            for evidence in evidence_items:
                digest = evidence.get("verified_sha256") or evidence.get("sha256", "")
                integrity = "VERIFIED" if evidence.get("integrity_verified") else evidence.get("integrity_reason", "UNVERIFIED")
                evidence_text = scrub_text(str(evidence.get("summary") or evidence.get("description") or ""))
                if evidence_text:
                    lines.append(f"- **Evidence details:** {_md_escape(evidence_text)}")
                lines.append(
                    f"- **Evidence:** `{_md_escape(scrub_text(str(evidence.get('artifact_path'))))}` "
                    f"(SHA-256: `{_md_escape(digest)}`, integrity: `{_md_escape(integrity)}`)"
                )
            lines.append("")

    candidates = report.get("candidates") or {}
    candidate_items = candidates.get("items") or []
    lines.extend(["## 3a. Candidates (Not Verified)", ""])
    lines.append("These items are leads for review and are not confirmed vulnerabilities.")
    lines.append("")
    if candidate_items:
        lines.extend(["| Origin | Status | Title | Endpoint |", "|---|---|---|---|"])
        for item in candidate_items:
            endpoint = _safe_location(item.get("endpoint") or "")
            lines.append(
                f"| {_md_escape(item.get('origin') or 'unknown')} | "
                f"{_md_escape(item.get('verification_status') or 'candidate')} | "
                f"{_md_escape(scrub_text(str(item.get('title') or item.get('summary') or item.get('finding_id') or 'Candidate')))} | "
                f"{_md_escape(endpoint)} |"
            )
        lines.append("")
    else:
        lines.extend(["No unverified candidates were recorded.", ""])

    config_items = report.get("confirmed_configuration_issues") or []
    lines.extend(["## 3b. Confirmed Configuration Issues", ""])
    if not config_items:
        lines.extend(["No confirmed configuration observations.", ""])
    for item in config_items:
        urls = ", ".join(_safe_location(url) for url in ((item.get("metadata") or {}).get("affected_urls") or []))
        lines.append(
            f"- **[{_md_escape(item.get('severity'))}]** {_md_escape(item.get('title'))} "
            f"(`{_md_escape(item.get('category'))}`)" + (f" — affected: {_md_escape(urls)}" if urls else "")
        )
    if config_items:
        lines.append("")

    incomplete = report.get("incomplete_coverage") or []
    if incomplete:
        lines.extend(["## 3c. Incomplete Coverage", ""])
        for row in incomplete:
            lines.append(
                f"- `{_md_escape(row.get('stage_id'))}`: {_md_escape(row.get('status'))} — "
                f"{_md_escape(scrub_text(str(row.get('reason', ''))))}"
            )
        lines.append("")

    lines.extend(["## 4. Potential Findings (Not Confirmed)", ""])
    if not potential_findings:
        lines.extend(["No findings currently carry a `LIKELY` verdict.", ""])
    else:
        for item in potential_findings:
            lines.append(
                f"- **[{_md_escape(item.get('severity'))}]** {_md_escape(item.get('title'))} "
                f"(`{_md_escape(item.get('finding_id'))}`) — "
                f"{_md_escape(item.get('category'))}; confidence `{item.get('confidence')}`"
            )
        lines.append("")

    lines.extend(["## 5. Findings Requiring Human Review", ""])
    if not human_review_items:
        lines.extend(["No findings are awaiting manual review.", ""])
    else:
        lines.extend([
            "| ID | Severity | Verdict | Confidence | Risk | Category | Title | Location |",
            "|---|---|---|---:|---|---|---|---|",
        ])
        for item in human_review_items:
            meta = item.get("metadata") or {}
            location = _safe_location(meta.get("mutated_url") or meta.get("target_url") or meta.get("url") or item.get("endpoint_id", ""))
            lines.append(
                f"| `{_md_escape(item.get('finding_id'))}` | {_md_cell(item.get('severity'))} | "
                f"{_md_cell(item.get('verdict'))} | {item.get('confidence')} | {_safe_risk(item)} | "
                f"{_md_cell(item.get('category'))} | {_md_cell(item.get('title'))} | "
                f"`{_md_cell(location)}` |"
            )
        lines.append("")

    lines.extend(["## 6. Suppressed False Positives", ""])
    if not suppressed:
        lines.extend(["No findings were suppressed as false positives.", ""])
    else:
        lines.append(
            f"{len(suppressed)} candidate finding(s) were not reproduced or were otherwise classified as false positives."
        )
        lines.append("")
        for item in suppressed:
            reason = ((item.get("metadata") or {}).get("verification") or {}).get("reason", "No reason recorded")
            lines.append(
                f"- `{_md_escape(item.get('finding_id'))}` — "
                f"{_md_escape(item.get('title'))}: {_md_escape(reason)}"
            )
        lines.append("")

    skipped_checks = coverage.get("skipped_checks") or []
    if skipped_checks:
        lines.extend(["## 7. Skipped Checks and Degraded Coverage", ""])
        for entry in skipped_checks:
            lines.append(
                f"- `{_md_escape(entry.get('stage_id'))}` / "
                f"`{_md_escape(entry.get('check_name'))}`: {_md_escape(entry.get('reason'))}"
            )
        lines.append("")

    coverage_ledger = report.get("coverage_ledger") or []
    if coverage_ledger:
        lines.extend(["## 8. Coverage Ledger", ""])
        for item in coverage_ledger:
            details = " / ".join(
                str(item.get(key, "")) for key in ("stage_id", "check_name", "tool")
                if item.get(key)
            )
            reason = scrub_text(str(item.get("reason", "")))
            lines.append(
                f"- **{_md_escape(item.get('kind'))}** {_md_escape(details)} — {_md_escape(reason)}"
            )
        lines.append("")

    adaptive = report.get("adaptive_investigation") or {}
    adaptive_summary = adaptive.get("summary") or {}
    adaptive_tasks = adaptive.get("tasks") or []
    if adaptive_summary or adaptive_tasks:
        lines.extend(["## 9. Adaptive Investigation", ""])
        lines.append(
            f"- **Created:** {adaptive_summary.get('dynamic_tasks_created', 0)}; "
            f"**Dispatched:** {adaptive_summary.get('dynamic_tasks_dispatched', 0)}; "
            f"**Pending:** {adaptive_summary.get('dynamic_tasks_pending', 0)}; "
            f"**Failed/blocked:** {adaptive_summary.get('dynamic_tasks_failed', 0)}"
        )
        if adaptive.get("stop_reason"):
            lines.append(f"- **Stop reason:** {_md_escape(scrub_text(str(adaptive.get('stop_reason'))))}")
        if adaptive_tasks:
            lines.extend(["", "| Task | Priority | Class | Status | Endpoint | Reason |",
                          "|---|---|---|---|---|---|"])
            for task in adaptive_tasks:
                lines.append(
                    f"| `{_md_cell(task.get('task_id'))}` | {_md_cell(task.get('priority'))} | "
                    f"{_md_cell(task.get('vulnerability_class'))} | {_md_cell(task.get('status'))} | "
                    f"`{_md_cell(_safe_location(task.get('endpoint_url')))}` | {_md_cell(scrub_text(str(task.get('reason') or '')))} |"
                )
        lines.append("")

    environment = report.get("environment") or {}
    tools = environment.get("tools") or {}
    lines.extend(["## 10. Scan Environment", ""])
    lines.append(f"- **Python:** `{_md_escape(environment.get('python', 'unknown'))}`")
    lines.append(f"- **Platform:** `{_md_escape(environment.get('platform', 'unknown'))}`")
    for tool_name, info in sorted(tools.items()):
        if isinstance(info, dict):
            lines.append(f"- **{_md_escape(tool_name)}:** `{_md_escape(info.get('version', 'unknown'))}`")
    if report.get("report_warnings"):
        lines.extend(["", "### Report input warnings", ""])
        for warning in report["report_warnings"]:
            lines.append(
                f"- `{_md_escape(warning.get('artifact'))}`: {_md_escape(warning.get('warning'))}"
            )
    lines.append("")

    return "\n".join(lines).rstrip() + "\n"


class MarkdownRenderer:
    """Object-oriented facade used by the reporting pipeline."""

    def render(self, report: dict[str, Any]) -> str:
        return render_markdown_report(report)

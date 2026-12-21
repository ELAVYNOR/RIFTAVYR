from __future__ import annotations

import html
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from security_analyzer.utils.redaction import scrub_text


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _safe_location(value: Any) -> str:
    """Hide URL credentials, query values and fragments in public report output."""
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


def _rerun_diff_summary(value: Any) -> str:
    if not isinstance(value, dict):
        return ""
    new_count = value.get("new_records_count")
    resolved_count = value.get("resolved_records_count")
    new_count = new_count if type(new_count) is int and new_count >= 0 else 0
    resolved_count = resolved_count if type(resolved_count) is int and resolved_count >= 0 else 0
    delta = value.get("record_count_delta")
    if value.get("has_prior_result") is True and type(delta) is int:
        return f"{delta:+d} records ({new_count} new, {resolved_count} resolved)"
    if value.get("has_prior_result") is False:
        return f"no prior result ({new_count} new, {resolved_count} resolved)"
    return f"record diff unavailable ({new_count} new, {resolved_count} resolved)"


class HtmlRenderer:
    """Renders a self-contained, XSS-safe single-file HTML assessment report with zero external assets."""

    SEVERITY_COLORS: dict[str, str] = {
        "CRITICAL": "#991b1b",
        "HIGH": "#c2410c",
        "MEDIUM": "#b45309",
        "LOW": "#1d4ed8",
        "INFO": "#374151",
    }

    def render(self, report: dict[str, Any]) -> str:
        summary = report.get("summary") or {}
        target_policy = report.get("target_policy") or {}
        coverage = report.get("coverage") or {}
        conf_sev = summary.get("confirmed_by_severity") or {}
        rev_sev = summary.get("needs_human_review_by_severity") or summary.get("review_queue_by_severity") or {}
        potential_sev = summary.get("potential_findings_by_severity") or {}
        target_display = _safe_location(report.get("target"))

        sev_rows = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            color = self.SEVERITY_COLORS[sev]
            sev_rows.append(
                f"<tr><td><span class='badge' style='background:{color}'>{_e(sev)}</span></td>"
                f"<td><strong>{int(conf_sev.get(sev, 0))}</strong></td>"
                f"<td>{int(potential_sev.get(sev, 0))}</td>"
                f"<td>{int(rev_sev.get(sev, 0))}</td></tr>"
            )

        stage_rows = []
        for st in coverage.get("stages") or []:
            note = st.get("error") or st.get("summary") or ""
            stage_rows.append(
                f"<tr><td><code>{_e(st.get('stage_id'))}</code></td>"
                f"<td><code>{_e(st.get('status'))}</code></td>"
                f"<td>{int(st.get('targets_tested', 0))} / {int(st.get('targets_total', 0))}</td>"
                f"<td>{_e(note)}</td></tr>"
            )

        endpoint_summary = coverage.get("endpoint_coverage") or {}
        class_coverage_rows = []
        for category, row in sorted((endpoint_summary.get("vulnerability_class_coverage") or {}).items()):
            class_coverage_rows.append(
                f"<tr><td><code>{_e(category)}</code></td>"
                f"<td>{int(row.get('planned', 0))}</td>"
                f"<td>{int(row.get('running', 0))}</td>"
                f"<td>{int(row.get('completed', 0))}</td>"
                f"<td>{int(row.get('failed', 0))}</td>"
                f"<td>{int(row.get('skipped', 0))}</td>"
                f"<td>{int(row.get('blocked', 0))}</td>"
                f"<td>{int(row.get('not_applicable', 0))}</td>"
                f"<td>{int(row.get('not_tested', 0))}</td>"
                f"<td>{int(row.get('not_completed', 0))}</td></tr>"
            )
        identity_coverage_rows = []
        for identity_id, row in sorted((endpoint_summary.get("identity_coverage") or {}).items()):
            identity_coverage_rows.append(
                f"<tr><td><code>{_e(identity_id)}</code></td>"
                f"<td>{_e(row.get('role', ''))}</td>"
                f"<td>{'Yes' if row.get('authenticated') else 'No'}</td>"
                f"<td>{int(row.get('endpoints_tested', 0))}</td></tr>"
            )
        endpoint_coverage_html = (
            "<h3>Endpoint-Level Coverage</h3>"
            "<table><thead><tr><th>Measure</th><th>Value</th></tr></thead><tbody>"
            f"<tr><td>Discovered endpoints</td><td>{int(endpoint_summary.get('discovered_endpoints', 0))}</td></tr>"
            f"<tr><td>Eligible in-scope endpoints</td><td>{int(endpoint_summary.get('eligible_endpoints', 0))}</td></tr>"
            f"<tr><td>Endpoints with tracked test plan</td><td>{int(endpoint_summary.get('endpoints_with_test_plan', 0))}</td></tr>"
            f"<tr><td>Endpoints with completed tests</td><td>{int(endpoint_summary.get('endpoints_with_completed_tests', 0))}</td></tr>"
            f"<tr><td>Endpoints with no completed tests</td><td>{int(endpoint_summary.get('endpoints_never_tested', 0))}</td></tr>"
            f"<tr><td>Threat hypotheses</td><td>{int((endpoint_summary.get('evidence_verification_coverage') or {}).get('hypotheses_total', 0))}</td></tr>"
            f"<tr><td>Threat hypotheses independently resolved</td><td>{int((endpoint_summary.get('evidence_verification_coverage') or {}).get('hypotheses_verified_or_rejected', 0))}</td></tr>"
            f"<tr><td>Threat hypotheses unresolved</td><td>{int((endpoint_summary.get('evidence_verification_coverage') or {}).get('hypotheses_unresolved', 0))}</td></tr>"
            f"<tr><td>Test-plan coverage</td><td>{_e(endpoint_summary.get('test_plan_coverage', 0))}</td></tr>"
            f"<tr><td>Execution coverage</td><td>{_e(endpoint_summary.get('execution_coverage', 0))}</td></tr>"
            "</tbody></table>"
            + (
                "<h3>Vulnerability-Class Coverage</h3><table><thead><tr>"
                "<th>Class</th><th>Planned</th><th>Running</th><th>Completed</th>"
                "<th>Failed</th><th>Skipped</th><th>Blocked</th><th>Not applicable</th>"
                "<th>Not tested</th><th>Not completed</th></tr></thead>"
                f"<tbody>{''.join(class_coverage_rows)}</tbody></table>"
                if class_coverage_rows else ""
            )
            + (
                "<h3>Authentication Identity Coverage</h3><table><thead><tr>"
                "<th>Identity</th><th>Role</th><th>Authenticated</th><th>Endpoints tested</th>"
                "</tr></thead>"
                f"<tbody>{''.join(identity_coverage_rows)}</tbody></table>"
                if identity_coverage_rows else ""
            )
        ) if endpoint_summary else "<p>No endpoint-level coverage registry was produced.</p>"

        _vulns = report.get("confirmed_vulnerabilities")
        confirmed_cards = self._render_finding_cards(_vulns if _vulns is not None else (report.get("confirmed_findings") or []), empty_msg="No confirmed vulnerabilities were identified within the authorized scope.")
        candidate_items = (report.get("candidates") or {}).get("items") or []
        candidate_rows = "".join(
            f"<tr><td>{_e(item.get('origin') or 'unknown')}</td>"
            f"<td>{_e(item.get('verification_status') or 'candidate')}</td>"
            f"<td>{_e(scrub_text(str(item.get('title') or item.get('summary') or item.get('finding_id') or 'Candidate')))}</td>"
            f"<td><code>{_e(_safe_location(item.get('endpoint') or ''))}</code></td></tr>"
            for item in candidate_items
        )
        run_quality = report.get("run_quality") if isinstance(report.get("run_quality"), dict) else {}
        run_quality_score = run_quality.get("score")
        run_quality_display = (
            f"{float(run_quality_score):.2f}/100"
            if isinstance(run_quality_score, (int, float)) and not isinstance(run_quality_score, bool)
            else "Not measured"
        )
        run_quality_dimensions = run_quality.get("dimensions") if isinstance(run_quality.get("dimensions"), dict) else {}
        run_quality_rows = "".join(
            f"<tr><td>{_e(name.replace('_', ' ').title())}</td>"
            f"<td>{_e((item or {}).get('score') if isinstance(item, dict) else 'Not measured')}</td></tr>"
            for name, item in run_quality_dimensions.items()
        )
        run_quality_html = (
            "<h3>Operational Run Quality</h3>"
            f"<p><strong>{_e(run_quality_display)}</strong> — operational run quality, not vulnerability detection accuracy.</p>"
            f"<table><thead><tr><th>Dimension</th><th>Score</th></tr></thead><tbody>{run_quality_rows}</tbody></table>"
        ) if run_quality else ""

        ai_final = summary.get("ai_final_review")
        ai_final = ai_final if isinstance(ai_final, dict) else {}
        ai_reruns = summary.get("ai_reruns")
        ai_reruns = ai_reruns if isinstance(ai_reruns, dict) else {}
        ai_usage = summary.get("ai_usage")
        ai_usage = ai_usage if isinstance(ai_usage, dict) else {}
        activity_summary = summary.get("agent_activity")
        activity_summary = activity_summary if isinstance(activity_summary, dict) else {}
        known_cost = ai_usage.get("known_cost_usd")
        cost_label = (
            f"${float(known_cost):.6f} known cost"
            if isinstance(known_cost, (int, float)) and not isinstance(known_cost, bool)
            else "Cost not priced"
        )
        if ai_usage.get("cost_is_partial"):
            cost_label += " (partial; some calls unpriced)"
        ai_transparency_html = (
            "<h3>AI Verification &amp; Cost Transparency</h3>"
            "<table><thead><tr><th>Metric</th><th>Value</th></tr></thead><tbody>"
            f"<tr><td>AI final review executed</td><td>{'Yes' if ai_final.get('executed', False) else 'No'}</td></tr>"
            f"<tr><td>AI-confirmed findings</td><td>{int(ai_final.get('confirmed_count', 0))}</td></tr>"
            f"<tr><td>Needs human verification</td><td>{int(ai_final.get('low_confidence_count', 0))}</td></tr>"
            f"<tr><td>Filtered findings</td><td>{int(ai_final.get('no_signal_count', 0))}</td></tr>"
            f"<tr><td>AI reruns requested</td><td>{int(ai_reruns.get('requested', 0))}</td></tr>"
            f"<tr><td>Approved / executed reruns</td><td>{int(ai_reruns.get('approved_or_executed', 0))}</td></tr>"
            f"<tr><td>Denied reruns</td><td>{int(ai_reruns.get('denied', 0))}</td></tr>"
            f"<tr><td>Pending human approval</td><td>{int(ai_reruns.get('pending_approval', 0))}</td></tr>"
            f"<tr><td>Model calls</td><td>{int(ai_final.get('model_calls', 0))}</td></tr>"
            f"<tr><td>Tokens (input / output / total)</td><td>{int(ai_usage.get('input_tokens', 0))} / {int(ai_usage.get('output_tokens', 0))} / {int(ai_usage.get('total_tokens', 0))}</td></tr>"
            f"<tr><td>Unknown-cost calls</td><td>{int(ai_usage.get('unknown_cost_calls', 0))}</td></tr>"
            f"<tr><td>Known model cost</td><td>{_e(cost_label)}</td></tr>"
            f"<tr><td>Agent events / errors</td><td>{int(activity_summary.get('event_total', 0))} / {int(activity_summary.get('error_event_total', 0))}</td></tr>"
            "</tbody></table>"
        )

        candidate_section = (
            "<p>These items are leads for review and are not confirmed vulnerabilities.</p>"
            + ("<table><thead><tr><th>Origin</th><th>Status</th><th>Title</th><th>Endpoint</th></tr></thead>"
               f"<tbody>{candidate_rows}</tbody></table>" if candidate_rows else "<p>No unverified candidates were recorded.</p>")
        )
        config_cards = self._render_finding_cards(report.get("confirmed_configuration_issues") or [], empty_msg="No confirmed configuration observations.")
        potential_cards = self._render_finding_cards(
            report.get("potential_findings") or [],
            empty_msg="No potential findings are currently classified as likely.",
        )
        review_items = report.get("needs_human_review") if "needs_human_review" in report else report.get("review_queue")
        review_cards = self._render_finding_cards(
            review_items or [],
            empty_msg="No unconfirmed items are queued for human review.",
        )
        coverage_rows = []
        for item in report.get("coverage_ledger") or []:
            detail = " / ".join(
                str(item.get(key, "")) for key in ("stage_id", "check_name", "tool")
                if item.get(key)
            )
            coverage_rows.append(
                f"<tr><td>{_e(item.get('kind'))}</td><td>{_e(detail)}</td><td>{_e(item.get('reason'))}</td></tr>"
            )
        coverage_ledger_html = (
            "<table><thead><tr><th>Type</th><th>Area</th><th>Reason</th></tr></thead>"
            f"<tbody>{''.join(coverage_rows)}</tbody></table>"
            if coverage_rows else "<p>No additional coverage gaps were recorded.</p>"
        )
        filtered_rows = []
        for item in (report.get("filtered_findings_audit_index") or []):
            if not isinstance(item, dict):
                continue
            filtered_rows.append(
                "<tr>"
                f"<td><code>{_e(item.get('finding_id'))}</code></td>"
                f"<td><span class='verification-badge filtered'>{_e(item.get('verification_badge'))}</span></td>"
                f"<td>{_e(item.get('final_confidence'))}</td>"
                "</tr>"
            )
        filtered_audit_html = (
            "<details class='filtered-audit'>"
            "<summary>Filtered findings — hidden by default "
            f"({len(filtered_rows)} record(s))</summary>"
            "<p>Only identifiers and confidence are shown here. Full filtered evidence "
            "remains in the restricted audit log.</p>"
            "<table><thead><tr><th>Finding ID</th><th>Final verification</th><th>Confidence</th></tr></thead>"
            f"<tbody>{''.join(filtered_rows)}</tbody></table>"
            f"<p>Restricted audit reference: <code>{_e(report.get('filtered_findings_audit_log') or 'not available')}</code></p>"
            "</details>"
            if filtered_rows else ""
        )
        adaptive = report.get("adaptive_investigation") or {}
        adaptive_summary = adaptive.get("summary") or {}
        adaptive_rows = []
        for task in (adaptive.get("tasks") or []):
            if not isinstance(task, dict):
                continue
            adaptive_rows.append(
                "<tr>"
                f"<td><code>{_e(task.get('task_id'))}</code></td>"
                f"<td>{_e(task.get('priority'))}</td>"
                f"<td>{_e(task.get('vulnerability_class'))}</td>"
                f"<td>{_e(task.get('status'))}</td>"
                f"<td><code>{_e(_safe_location(task.get('endpoint_url')))}</code></td>"
                f"<td>{_e(scrub_text(str(task.get('reason') or '')))}</td>"
                "</tr>"
            )
        adaptive_tasks_html = (
            "<table><thead><tr><th>Task</th><th>Priority</th><th>Class</th><th>Status</th><th>Endpoint</th><th>Reason</th></tr></thead>"
            f"<tbody>{''.join(adaptive_rows)}</tbody></table>"
            if adaptive_rows else "<p>No adaptive follow-up tasks were created.</p>"
        )
        adaptive_section_html = (
            f"<p>Created: {_e(adaptive_summary.get('dynamic_tasks_created', 0))} | "
            f"Dispatched: {_e(adaptive_summary.get('dynamic_tasks_dispatched', 0))} | "
            f"Pending: {_e(adaptive_summary.get('dynamic_tasks_pending', 0))} | "
            f"Failed/blocked: {_e(adaptive_summary.get('dynamic_tasks_failed', 0))}</p>"
            f"<p>Stop reason: {_e(scrub_text(str(adaptive.get('stop_reason') or 'not stopped')))}</p>"
            f"{adaptive_tasks_html}"
        )
        environment = report.get("environment") or {}
        tool_rows = []
        for name, info in sorted((environment.get("tools") or {}).items()):
            if isinstance(info, dict):
                tool_rows.append(f"<tr><td>{_e(name)}</td><td>{_e(info.get('version'))}</td></tr>")
        environment_html = (
            "<table><thead><tr><th>Tool</th><th>Detected version</th></tr></thead>"
            f"<tbody>{''.join(tool_rows)}</tbody></table>"
            if tool_rows else "<p>No external tool version metadata was captured.</p>"
        )

        fp_section = ""
        false_positives = report.get("suppressed_false_positives") or []
        if false_positives:
            fp_rows = []
            for fp in false_positives:
                reason = ((fp.get("metadata") or {}).get("verification") or {}).get("reason", "Did not reproduce on replay")
                fp_rows.append(
                    f"<tr><td><code>{_e(fp.get('finding_id'))}</code></td>"
                    f"<td><code>{_e(fp.get('category'))}</code></td>"
                    f"<td>{_e(scrub_text(str(fp.get('title') or '')))}</td>"
                    f"<td>{_e(scrub_text(str(reason)))}</td></tr>"
                )
            fp_section = f"""
            <section>
              <h2>5. Suppressed False Positives (Audit Appendix)</h2>
              <table>
                <thead><tr><th>Finding ID</th><th>Category</th><th>Title</th><th>Replay Rejection Reason</th></tr></thead>
                <tbody>{''.join(fp_rows)}</tbody>
              </table>
            </section>
            """

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Security Assessment Report — {_e(target_display)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #111827; background: #f9fafb; margin: 0; padding: 2rem; line-height: 1.5; }}
    .container {{ max-width: 1080px; margin: 0 auto; background: #ffffff; padding: 2rem 2.5rem; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
    h1 {{ margin-top: 0; font-size: 1.65rem; border-bottom: 2px solid #e5e7eb; padding-bottom: 0.75rem; }}
    h2 {{ margin-top: 2rem; font-size: 1.25rem; color: #1f2937; border-bottom: 1px solid #e5e7eb; padding-bottom: 0.4rem; }}
    .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.75rem; background: #f3f4f6; padding: 1rem; border-radius: 6px; font-size: 0.9rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.9rem; }}
    th, td {{ border: 1px solid #e5e7eb; padding: 0.55rem 0.75rem; text-align: left; vertical-align: top; }}
    th {{ background: #f3f4f6; font-weight: 600; }}
    code {{ background: #f3f4f6; padding: 0.12rem 0.35rem; border-radius: 4px; font-size: 0.85em; word-break: break-all; }}
    .badge {{ display: inline-block; color: #fff; font-weight: 600; font-size: 0.75rem; padding: 0.18rem 0.55rem; border-radius: 999px; }}
    .card {{ border: 1px solid #e5e7eb; border-radius: 6px; padding: 1rem 1.25rem; margin-top: 1rem; background: #fff; }}
    .card-header {{ display: flex; align-items: center; gap: 0.65rem; margin-bottom: 0.5rem; }}
    .card-title {{ font-weight: 600; font-size: 1.02rem; }}
    .kv {{ margin: 0.3rem 0; font-size: 0.9rem; }}
    .verification-badge {{ display: inline-block; border: 1px solid #64748b; border-radius: 4px; padding: 0.16rem 0.45rem; font-size: 0.76rem; font-weight: 700; color: #111827; background: #f1f5f9; }}
    .verification-badge.confirmed {{ border-color: #166534; color: #14532d; background: #dcfce7; }}
    .verification-badge.human {{ border-color: #92400e; color: #78350f; background: #fef3c7; }}
    .verification-badge.filtered {{ border-color: #475569; color: #334155; background: #e2e8f0; }}
    .filtered-audit summary {{ cursor: pointer; font-weight: 700; }}
    @media print {{ details.filtered-audit > *:not(summary) {{ display: block !important; }} details.filtered-audit {{ break-before: page; }} }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Security Assessment Report — <code>{_e(target_display)}</code></h1>
    <div class="meta-grid">
      <div><strong>Scan ID:</strong><br /><code>{_e(report.get('scan_id'))}</code></div>
      <div><strong>Generated (UTC):</strong><br /><code>{_e(report.get('generated_at'))}</code></div>
      <div><strong>Pipeline Status:</strong><br /><code>{_e(report.get('overall_pipeline_status'))}</code></div>
      <div><strong>Target Fingerprint:</strong><br /><code>{_e(target_policy.get('fingerprint'))}</code></div>
    </div>

    <section>
      <h2>1. Executive Summary</h2>
      <table>
        <thead><tr><th>Severity</th><th>Confirmed Findings</th><th>Potential</th><th>Needs Human Review</th></tr></thead>
        <tbody>
          {''.join(sev_rows)}
          <tr>
            <td><strong>Total</strong></td>
            <td><strong>{int(summary.get('confirmed_count', 0))}</strong></td>
            <td><strong>{int(summary.get('potential_findings_count', 0))}</strong></td>
            <td><strong>{int(summary.get('needs_human_review_count', summary.get('review_queue_count', 0)))}</strong></td>
          </tr>
        </tbody>
      </table>
      <p>Suppressed false positives: <strong>{int(summary.get('suppressed_false_positives_count', 0))}</strong> |
         Cryptographic evidence records: <strong>{int(summary.get('evidence_records_count', 0))}</strong> |
         Evidence verified: <strong>{int(summary.get('evidence_verified_count', 0))}</strong> |
         Integrity failures: <strong>{int(summary.get('evidence_invalid_count', 0))}</strong></p>
      {run_quality_html}
      {ai_transparency_html}
    </section>

    <section>
      <h2>2. Scope &amp; Assessment Coverage</h2>
      <p class="kv"><strong>Target Host:</strong> <code>{_e(target_policy.get('root_host') or 'Unknown')}</code></p>
      <p class="kv"><strong>Attack Surface Inventoried:</strong> {int(coverage.get('total_assets', 0))} asset(s),
         {int(coverage.get('total_endpoints', 0))} endpoint(s) ({int(coverage.get('reachable_endpoints', 0))} reachable,
         {int(coverage.get('authenticated_endpoints', 0))} authenticated; {int(coverage.get('unique_urls', 0))} unique URL(s),
         {int(coverage.get('unprobed_endpoints', 0))} unprobed)</p>
      <table>
        <thead><tr><th>Stage ID</th><th>Status</th><th>Tested / Total</th><th>Summary</th></tr></thead>
        <tbody>{''.join(stage_rows)}</tbody>
      </table>
      {endpoint_coverage_html}
    </section>

    <section>
      <h2>3. Confirmed Vulnerabilities</h2>
      {confirmed_cards}
    </section>

    <section>
      <h2>3a. Candidates (Not Verified)</h2>
      {candidate_section}
    </section>

    <section>
      <h2>3b. Confirmed Configuration Issues</h2>
      {config_cards}
    </section>

    <section>
      <h2>4. Potential Findings (Not Confirmed)</h2>
      {potential_cards}
    </section>

    <section>
      <h2>5. Findings Requiring Human Review</h2>
      {review_cards}
    </section>

    {filtered_audit_html}

    <section>
      <h2>6. Coverage Ledger</h2>
      {coverage_ledger_html}
    </section>

    <section>
      <h2>7. Adaptive Investigation</h2>
      {adaptive_section_html}
    </section>

    <section>
      <h2>8. Scan Environment</h2>
      <p class="kv"><strong>Python:</strong> {_e(environment.get('python', 'unknown'))} |
         <strong>Platform:</strong> {_e(environment.get('platform', 'unknown'))}</p>
      {environment_html}
    </section>

    {fp_section}
  </div>
</body>
</html>
"""

    def _render_finding_cards(self, items: list[dict[str, Any]], *, empty_msg: str) -> str:
        if not items:
            return f"<p>{_e(empty_msg)}</p>"

        cards: list[str] = []
        for item in items:
            sev = str(item.get("severity", "INFO")).upper()
            color = self.SEVERITY_COLORS.get(sev, "#374151")
            meta = item.get("metadata") or {}
            ver_info = meta.get("verification") or {}
            target_url = _safe_location(
                meta.get("mutated_url") or meta.get("target_url") or meta.get("url")
                or item.get("endpoint_id", "")
            )

            ev_lines = []
            for ev in item.get("resolved_evidence") or []:
                sha = ev.get("verified_sha256") or ev.get("sha256", "")
                evidence_text = scrub_text(str(ev.get("summary") or ev.get("description") or ""))
                if evidence_text:
                    ev_lines.append(f"<div class='kv'><strong>Evidence details:</strong> {_e(evidence_text)}</div>")
                ev_lines.append(
                    f"<div class='kv'><strong>Evidence:</strong> <code>{_e(scrub_text(str(ev.get('artifact_path'))))}</code> "
                    f"(SHA-256: <code>{_e(sha)}</code>; integrity: "
                    f"<strong>{'VERIFIED' if ev.get('integrity_verified') else _e(ev.get('integrity_reason', 'UNVERIFIED'))}</strong>)</div>"
                )

            proof_html = (
                f"<div class='kv'><strong>Verification Proof:</strong> {_e(scrub_text(str(ver_info['reason'])))}</div>"
                if ver_info.get("reason")
                else ""
            )
            risk = item.get("risk_assessment") or meta.get("severity_assessment") or {}
            risk_html = (
                f"<div class='kv'><strong>Internal ranking (not CVSS):</strong> "
                f"{float(risk.get('risk_score', 0.0)):.2f}/10 "
                f"({_e(risk.get('risk_band', 'UNASSESSED'))})</div>"
                if risk
                else ""
            )
            rationale_html = (
                f"<div class='kv'><strong>Severity rationale:</strong> {_e(scrub_text(str(item.get('severity_rationale'))))}</div>"
                if item.get("severity_rationale")
                else ""
            )
            cvss = item.get("cvss_assessment")
            if isinstance(cvss, dict) and cvss.get("score_type") == "CVSS_BASE_SCORE":
                cvss_html = (
                    f"<div class='kv'><strong>CVSS v{_e(cvss.get('version', '3.1'))} Base Score:</strong> "
                    f"{_e(cvss.get('base_score'))} ({_e(cvss.get('base_severity'))}) "
                    f"<code>{_e(cvss.get('vector'))}</code></div>"
                )
            else:
                cvss_html = (
                    f"<div class='kv'><strong>CVSS source data (not independently calculated):</strong> {_e(cvss)}</div>"
                    if cvss is not None
                    else ""
                )
            reproduction = item.get("reproduction_steps")
            reproduction_html = (
                f"<div class='kv'><strong>Reproduction:</strong> {_e(scrub_text(str(reproduction)))}</div>"
                if reproduction
                else ""
            )
            rem_html = (
                f"<div class='kv'><strong>Remediation:</strong> {_e(scrub_text(str(item.get('remediation'))))}</div>"
                if item.get("remediation")
                else ""
            )
            fix_html = ""
            if item.get("fix_status"):
                fix_html += f"<div class='kv'><strong>Fix status:</strong> {_e(item.get('fix_status'))}</div>"
            if item.get("patch_path"):
                fix_html += f"<div class='kv'><strong>Patch:</strong> <code>{_e(item.get('patch_path'))}</code></div>"
            if item.get("fix_explanation"):
                fix_html += f"<div class='kv'><strong>Fix explanation:</strong> {_e(scrub_text(str(item.get('fix_explanation'))))}</div>"

            verification_badge = str(item.get("verification_badge") or "")
            badge_class = (
                "confirmed" if verification_badge.startswith("AI-Confirmed")
                else "human" if verification_badge.startswith("AI-Flagged")
                else "filtered" if verification_badge.startswith("Filtered")
                else ""
            )
            verification_badge_html = (
                f"<span class='verification-badge {badge_class}'>{_e(verification_badge)}</span>"
                if verification_badge else ""
            )
            provenance = item.get("provenance")
            provenance = provenance if isinstance(provenance, dict) else {}
            digest = provenance.get("digest")
            digest = digest if isinstance(digest, dict) else {}
            source_location = provenance.get("source_location")
            source_location = source_location if isinstance(source_location, dict) else {}
            source_label = (
                f"{source_location.get('path')}:{source_location.get('line') or ''}"
                if source_location.get("available") else str(source_location.get("reason") or "not available")
            )
            artifact_rows = "".join(
                "<li><code>"
                f"{_e(row.get('tool'))}: {_e(row.get('path'))}"
                "</code></li>"
                for row in (provenance.get("tool_artifacts") or [])
                if isinstance(row, dict)
            )
            rerun_rows = "".join(
                "<li><code>"
                f"{_e(row.get('tool'))}</code> on {_e(_safe_location(row.get('target')))} — "
                f"{_e(row.get('outcome'))} ({_e(row.get('policy_verdict'))})"
                + (f" — {_e(_rerun_diff_summary(row.get('diff')))}" if row.get("diff") else "")
                + (f"<br>{_e(scrub_text(str(row.get('reason') or '')))}" if row.get("reason") else "")
                + "</li>"
                for row in (provenance.get("rerun_events") or [])
                if isinstance(row, dict)
            )
            provenance_html = (
                "<div class='kv'><strong>Final confidence:</strong> "
                f"{_e(provenance.get('final_confidence'))}</div>"
                "<div class='kv'><strong>Root cause:</strong> "
                f"<code>{_e(provenance.get('root_cause_id'))}</code></div>"
                "<div class='kv'><strong>Final digest:</strong> "
                f"<code>{_e(digest.get('path'))}</code> (SHA-256: "
                f"<code>{_e(digest.get('sha256'))}</code>)</div>"
                "<div class='kv'><strong>Source location:</strong> "
                f"<code>{_e(source_label)}</code></div>"
                + (f"<ul>{artifact_rows}</ul>" if artifact_rows else "")
                + (f"<div><strong>AI rerun history</strong><ul>{rerun_rows}</ul></div>" if rerun_rows else "")
            )

            cards.append(
                f"""
                <div class="card">
                  <div class="card-header">
                    <span class="badge" style="background:{color}">{_e(sev)}</span>
                    {verification_badge_html}
                    <span class="card-title">{_e(scrub_text(str(item.get('title') or '')))}</span>
                  </div>
                  <div class="kv"><strong>Finding ID:</strong> <code>{_e(item.get('finding_id'))}</code> |
                    <strong>Category:</strong> <code>{_e(item.get('category'))}</code> |
                    <strong>Verdict:</strong> <code>{_e(item.get('verdict'))}</code> ({float(item.get('confidence', 0.0)):.2f})</div>
                  <div class="kv"><strong>Target:</strong> <code>{_e(target_url)}</code> |
                    <strong>Identity:</strong> <code>{_e(item.get('identity_id', 'anonymous'))}</code></div>
                  <div class="kv"><strong>Description:</strong> {_e(scrub_text(str(item.get('description') or item.get('summary') or '')))}</div>
                  {proof_html}
                  {provenance_html}
                  {risk_html}
                  {rationale_html}
                  {cvss_html}
                  {reproduction_html}
                  {''.join(ev_lines)}
                  {rem_html}\n                  {fix_html}
                </div>
                """
            )
        return "\n".join(cards)

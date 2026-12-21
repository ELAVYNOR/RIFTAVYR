# Pipeline stages

Generated from `src/security_analyzer/core/stage_registry.py`. 30 stages are registered. `riftavyr stages` prints the set selected for your configuration.

**Selection rules** (`definitions_for_config`):

- `source_intake_analysis`, `source_runtime_correlation` run only with `--source` or `--apk`.
- `ai_agent_investigation` runs only when agents are enabled.
- `ai_triage`, `ai_final_review` run only when AI triage is enabled.
- `remediation` is on by default (`--no-fix` disables it).
- That gives 25 default stages. Optional-input stages that stay registered emit `SKIPPED` rather than disappearing.

Every stage declares artifacts; a stage is `SUCCESS` only if they exist and contain the required keys (`schema_version`, `scan_id`, `stage_id` plus stage-specific keys). Output folders keep historical names, so the folder number can differ from the stage number (for example stage 20 writes to `19_authorization_idor`, and stages 28-30 share `27_final_review_reporting_export`).

| # | Stage ID | Title | Output folder | Depends on (optional in *italics*) | Declared artifacts |
|--:|---|---|---|---|---|
| 1 | `assessment_preflight` | Assessment Preflight | `01_assessment_preflight` | — | `analysis/preflight.json` |
| 2 | `domain_enumeration` | Domain & Subdomain Enumeration | `02_domain_osint` | assessment_preflight | `discovery/subdomains.json`<br>`inventory/contributions/domain_enumeration.json` |
| 3 | `dns_intelligence_validation` | DNS Intelligence & Validation | `03_dns_intelligence_validation` | domain_enumeration | `analysis/dns_infrastructure.json` |
| 4 | `network_service_mapping` | Network Service Mapping | `04_network_service_mapping` | domain_enumeration, dns_intelligence_validation | `analysis/network_service_map.json`<br>`analysis/cloud_assessment.json` |
| 5 | `http_probing` | HTTP Service Probing | `05_http_service_discovery` | domain_enumeration, network_service_mapping | `discovery/http_probes.json`<br>`inventory/contributions/http_probing.json` |
| 6 | `source_intake_analysis` | Source Intake & Static Analysis | `06_source_mobile_analysis` | assessment_preflight | `analysis/source_intake.json` |
| 7 | `auth_session_lifecycle` | Authentication & Isolated Session Lifecycle | `07_authentication_security` | assessment_preflight, http_probing | `analysis/auth_sessions.json`<br>`analysis/auth_brute_force_audit.json` |
| 8 | `browser_capture` | Playwright Application & SPA Capture | `08_browser_spa_capture` | domain_enumeration, http_probing | `browser/input_manifest.json`<br>`browser/crawl_routes.json`<br>`browser/out_of_scope_observed.json`<br>`inventory/contributions/browser_capture.json`<br>`browser/proxy_history_summary.json` |
| 9 | `directory_discovery` | Directory & Content Discovery | `09_directory_content_discovery` | domain_enumeration, http_probing, *browser_capture* | `discovery/directories.json`<br>`inventory/contributions/directory_discovery.json` |
| 10 | `network_packet_analysis` | Network Packet Analysis | `10_network_packet_analysis` | *network_service_mapping*, *browser_capture* | `analysis/network_packet_analysis.json` |
| 11 | `redirect_analysis` | Redirect Chain & Boundary Analysis | `11_redirect_boundary_analysis` | http_probing, *browser_capture*, directory_discovery | `discovery/redirects.json`<br>`inventory/contributions/redirect_analysis.json` |
| 12 | `api_js_intelligence` | API Schema & JavaScript Intelligence | `12_api_javascript_intelligence` | *browser_capture*, directory_discovery, redirect_analysis | `analysis/api_catalog.json`<br>`analysis/javascript_intel.json`<br>`inventory/contributions/api_js_intelligence.json` |
| 13 | `security_review` | Configuration & Exposure Review | `13_server_cms_security` | http_probing, directory_discovery, redirect_analysis | `analysis/security_headers.json`<br>`analysis/cms_server_scan.json` |
| 14 | `online_security_checks` | TLS & Transport Security Posture | `14_tls_transport_security` | http_probing, redirect_analysis | `analysis/tls_posture.json` |
| 15 | `threat_model_planning` | Threat Model & Test Planning | `15_threat_model_planning` | dns_intelligence_validation, network_service_mapping, http_probing, auth_session_lifecycle, *browser_capture*, directory_discovery, redirect_analysis, api_js_intelligence, security_review, *online_security_checks*, *source_intake_analysis* | `analysis/threat_model.json`<br>`analysis/agent_plan.json`<br>`analysis/threat_model_coverage.json` |
| 16 | `sqlmap_assessment` | SQL Injection Assessment (SQLMap) | `16_sqlmap_assessment` | browser_capture, api_js_intelligence, threat_model_planning | `analysis/sqlmap_assessment.json`<br>`analysis/sqlmap_findings.json` |
| 17 | `zap_assessment` | OWASP ZAP Independent Security Assessment | `17_zap_assessment` | *browser_capture*, *api_js_intelligence*, *sqlmap_assessment* | `analysis/zap_assessment.json`<br>`analysis/zap_findings.json` |
| 18 | `nuclei_assessment` | Nuclei Template Vulnerability Scan | `18_nuclei_assessment` | http_probing, auth_session_lifecycle, api_js_intelligence, threat_model_planning | `analysis/nuclei_findings.json` |
| 19 | `metasploit_validation` | Metasploit Exploitation Validation | `19_metasploit_validation` | *sqlmap_assessment*, *zap_assessment*, *nuclei_assessment*, *network_service_mapping*, *http_probing*, *auth_session_lifecycle*, *browser_capture* | `analysis/metasploit_validation.json` |
| 20 | `authorization_idor` | Multi-Identity Authorization & IDOR Analysis | `19_authorization_idor` | auth_session_lifecycle, api_js_intelligence, threat_model_planning | `analysis/authorization_matrix.json` |
| 21 | `business_logic_checks` | Stateful Workflow & Business Logic Analysis | `20_business_logic` | auth_session_lifecycle, api_js_intelligence, threat_model_planning | `analysis/business_logic.json` |
| 22 | `source_runtime_correlation` | Source-to-Runtime Correlation | `21_source_runtime_correlation` | source_intake_analysis, api_js_intelligence | `analysis/source_runtime_correlation.json` |
| 23 | `credential_security_audit` | Credential Security Audit | `22_credential_security_audit` | assessment_preflight, *source_intake_analysis* | `analysis/credential_security_audit.json` |
| 24 | `evidence_verification` | Deterministic Replay & Evidence Verification | `23_evidence_verification` | *network_packet_analysis*, security_review, *online_security_checks*, *sqlmap_assessment*, *zap_assessment*, *nuclei_assessment*, *metasploit_validation*, *authorization_idor*, business_logic_checks, *source_runtime_correlation*, *credential_security_audit* | `verification/verified_findings.json` |
| 25 | `ai_agent_investigation` | AI Agent Investigation | `24_ai_agent_investigation` | threat_model_planning, evidence_verification | `analysis/agent_investigation.json`<br>`analysis/agent_engine_findings.json`<br>`analysis/adaptive_investigation.json`<br>`analysis/agent_memory_summary.json`<br>`inventory/unified_endpoints.json`<br>`inventory/contributions/ai_agent_investigation.json` |
| 26 | `ai_triage` | AI-Triage | `25_ai_triage` | evidence_verification, *ai_agent_investigation* | `analysis/ai_triage_decision.json` |
| 27 | `remediation` | Safe Patch Staging & Fix Verification | `26_remediation` | evidence_verification, ai_triage | `remediation/remediation.json` |
| 28 | `ai_final_review` | Final AI Evidence Review | `27_final_review_reporting_export` | ai_triage, *remediation* | `analysis/ai_final_review.json` |
| 29 | `consolidated_reporting` | Consolidated Assessment Reporting | `27_final_review_reporting_export` | evidence_verification, *ai_final_review* | `reports/security_report.json` |
| 30 | `report_export_history` | Report Export & Run History | `27_final_review_reporting_export` | consolidated_reporting | `reports/export_manifest.json` |

## Statuses

| Status | Meaning |
|---|---|
| `SUCCESS` | Required checks completed and declared artifacts passed schema validation. |
| `PARTIAL` | Valid artifacts, but coverage or optional capabilities were incomplete. |
| `FAILED` | Required execution failed, crashed, or required artifacts were missing or invalid. |
| `SKIPPED` | Deliberately bypassed because a prerequisite or optional capability was unavailable. |

Overall status: any `FAILED` → `FAILED`; otherwise any `PARTIAL`, `SKIPPED`, `PENDING` or `RUNNING` → `PARTIAL`; otherwise `SUCCESS`.

## Scan modes

`quick`, `standard`, `deep` and `diff` (`diff` requires a baseline scan). Each maps to a profile under `scan_modes/<name>`.

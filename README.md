<p align="center">
  <img src="assets/banner.svg" alt="RIFTAVYR by ELAVYNOR — Web and API Security" width="100%">
</p>

<h1 align="center">RIFTAVYR by ELAVYNOR</h1>

<p align="center">
  <b>Open-source, scope-enforced web application and API security scanner.</b><br>
  A 30-stage vulnerability assessment pipeline for bug bounty hunters, pentesters and AppSec teams:<br>
  recon → crawling → vulnerability scanning → deterministic verification → reports (JSON · HTML · PDF · SARIF).
</p>

<p align="center">
  <a href="https://github.com/ELAVYNOR/RIFTAVYR/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/ELAVYNOR/RIFTAVYR?style=flat&logo=github"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20Kali%20%C2%B7%20Ubuntu%20%C2%B7%20Debian-informational">
  <img alt="License" src="https://img.shields.io/badge/license-Apache%202.0-green">
  <img alt="Pipeline" src="https://img.shields.io/badge/pipeline-30%20stages%20%C2%B7%2025%20by%20default-6366f1">
  <img alt="SARIF" src="https://img.shields.io/badge/output-SARIF%20%C2%B7%20HTML%20%C2%B7%20PDF%20%C2%B7%20JSON-orange">
  <img alt="Status" src="https://img.shields.io/badge/version-0.2.0-blue">
</p>

> [!WARNING]
> **Authorised testing only.** Run RIFTAVYR only against systems you own or have **explicit written permission** to test. The authors accept no liability for misuse.

---

## Table of contents

[What is RIFTAVYR?](#what-is-riftavyr) · [Why RIFTAVYR](#why-riftavyr) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Pipeline stages](#pipeline-stages) · [Installation](#installation) · [Configuration](#configuration) · [Usage](#usage) · [Tools](#integrated-security-tools) · [Output](#output-and-reports) · [Safety model](#safety-model) · [Optional AI](#optional-ai-qito) · [CI/CD](#cicd-and-github-actions) · [Project layout](#project-layout) · [Development](#development) · [Troubleshooting](#troubleshooting) · [Documentation](#documentation) · [Contributing](#contributing) · [License](#license)

## What is RIFTAVYR?

**RIFTAVYR** (Python package `riftavyr-scanner`, import name `security_analyzer`) is an open-source **web application and API security assessment framework** for Linux. You give it a target URL and a scope file. It then runs a dependency-ordered pipeline of well-known security tools and its own checks: subdomain enumeration, DNS, port and service mapping, HTTP probing, browser/SPA crawling, directory discovery, API and JavaScript analysis, TLS review, threat modelling, SQL injection, ZAP, Nuclei, IDOR and business-logic tests. Every candidate finding is **replayed deterministically** before it is called confirmed, and a consolidated report is written.

RIFTAVYR is built around three ideas:

1. **Scope is a hard boundary, not a hint.** Every URL, redirect, host, port and resolved IP is checked, and in Docker the scanner has no direct internet route at all.
2. **Evidence beats noise.** A finding is only `confirmed` when deterministic replay proves it. Everything else is labelled *likely*, *needs human review* or *false positive*.
3. **Honest coverage.** Each stage ends as `SUCCESS`, `PARTIAL`, `FAILED` or `SKIPPED`, and the report lists what was **not** tested and which tools were unavailable.

## Why RIFTAVYR

| Capability | What it means for you |
|---|---|
| **Scope enforcement** | Scope engine, tool gateway and egress proxy all enforce the same allow-list. DNS answers are pinned, so DNS-rebinding cannot swap the target. `--target` never widens the scope file. |
| **Egress isolation (Docker)** | Scanner container has no direct route out. A scope proxy handles target traffic; a separate passive-intel proxy handles OSINT sources only. |
| **Governed tools** | Every tool has a risk class (`read_only`, `controlled_test`, `state_changing`, `active_probe`). Risky tools need a human approval; destructive actions are denied. |
| **Verified findings** | Deterministic replay and evidence verification, SHA-256 hashed evidence, CVSS v3.1 only from a complete vector. |
| **Multi-identity testing** | Two or more test users (user A / user B) for IDOR, broken access control and tenant-isolation checks. |
| **Browser-aware** | Playwright (Chromium) captures SPAs, HAR and screenshots; optional ZAP spiders and Katana fill coverage gaps. |
| **Source-aware (optional)** | `--source PATH` runs SAST, secret and dependency scanners and correlates routes with live endpoints. `--apk` adds mobile analysis. |
| **Optional AI (QITO)** | Agent investigation, triage and final review through a token-optimising layer. AI can re-prioritise and request re-runs; it **cannot confirm** a finding. |
| **CI/CD ready** | Severity gates, SARIF for GitHub code scanning, a composite GitHub Action and stable exit codes. |
| **Resume, diff, history** | Checkpointed runs, `riftavyr resume`, baseline comparison, export/import with integrity manifest. |
| **Self-improvement (opt-in)** | R-AEE (Go + Python) studies verified results and writes *review-only proposals*; nothing is auto-applied in review mode. |

## Quick start

**Full scanner (Docker):**

```bash
curl -fsSL https://github.com/ELAVYNOR/RIFTAVYR/releases/latest/download/install.sh | sh
```

Run the same command again to upgrade. `.env`, `riftavyr.yaml`, `config/` and `output/` are kept.

**Python package:**

```bash
pipx install riftavyr-scanner
```

The Python package does not include the external scanners; stages that need a missing tool are partial or skipped.

**From source:**

```bash
git clone https://github.com/ELAVYNOR/RIFTAVYR.git
cd RIFTAVYR
sh scripts/bootstrap.sh docker          # builds the image, prepares storage, starts the stack
sh scripts/riftavyr-docker.sh doctor      # verify tools and environment
sh scripts/riftavyr-docker.sh init        # configure an authorised target
riftavyr -u https://your-authorised-site.example/
```

Prefer a native install on Kali, Debian or Ubuntu?

```bash
python3 -m venv .venv && source .venv/bin/activate
python install.py                       # one command: Python deps, Chromium, scanner tools
riftavyr doctor --native --profile full-scanner
riftavyr -u https://your-authorised-site.example/ -s config/scope.yaml --mode standard
```

Want to try it on a deliberately vulnerable lab first? The compose file ships an optional OWASP Juice Shop service (`--profile lab`) on an isolated internal network. Details are in [docs/quickstart.md](docs/quickstart.md).

## How it works

```mermaid
flowchart LR
    A([Target + scope file]) --> B[Preflight and scope lock<br/>scope engine + egress proxy]
    B --> D[Discovery<br/>domains · DNS · ports · HTTP · auth · browser · directories · packets · redirects]
    D --> N[Analysis<br/>API/JS · config · TLS · threat model]
    S[[Source / APK analysis<br/>optional]] -.-> N
    N --> V1[Assessment<br/>SQLMap · ZAP · Nuclei · Metasploit validation]
    V1 --> K[Deep checks<br/>IDOR · business logic · credential audit]
    K --> E[Evidence verification<br/>deterministic replay]
    E --> AI[[AI investigation · triage · final review<br/>optional]]
    E --> F[[Safe patch staging<br/>remediation]]
    AI --> R[Reporting<br/>JSON · MD · HTML · PDF · SARIF]
    F --> R
    E --> R
    R --> X([output/SCAN_ID/reports])
```

A `PipelineOrchestrator` reads the stage registry (`core/stage_registry.py`), builds the dependency graph for your configuration, runs each stage's runner, validates the artifacts the stage declared (required JSON keys such as `schema_version`, `scan_id`, `stage_id`) and checkpoints `scan_state.json`. On `resume`, inputs and upstream fingerprints are re-checked so stale results are not silently reused.

## Pipeline stages

30 stages are registered and **25 run by default** (source, agent and AI-review stages are conditional). Run `riftavyr stages` to print the live list for your configuration.

| # | Stage | Phase | Runs when |
|--:|---|---|---|
| 1 | Assessment Preflight & Scope Lock | discovery | always |
| 2 | Domain & Subdomain Enumeration | discovery | always |
| 3 | DNS Intelligence & Validation | dns | always |
| 4 | Network Service Mapping (+ optional cloud/IaC) | network | always |
| 5 | HTTP Service Probing | discovery | always |
| 6 | Source Intake & Static Analysis | analysis | `--source` or `--apk` |
| 7 | Authentication & Isolated Session Lifecycle | discovery | always |
| 8 | Playwright Application & SPA Capture | discovery | always |
| 9 | Directory & Content Discovery | discovery | always |
| 10 | Network Packet Analysis | network | always |
| 11 | Redirect Chain & Boundary Analysis | discovery | always |
| 12 | API Schema & JavaScript Intelligence | analysis | always |
| 13 | Configuration & Exposure Review (server/CMS) | analysis | always |
| 14 | TLS & Transport Security Posture | analysis | always |
| 15 | Threat Model & Test Planning | analysis | always |
| 16 | SQL Injection Assessment (SQLMap) | assessment | always |
| 17 | OWASP ZAP Independent Assessment | analysis | always |
| 18 | Nuclei Template Vulnerability Scan | analysis | always |
| 19 | Metasploit Exploitation Validation (non-destructive) | assessment | always |
| 20 | Multi-Identity Authorization & IDOR Analysis | deep checks | always |
| 21 | Stateful Workflow & Business Logic Analysis | deep checks | always |
| 22 | Source-to-Runtime Correlation | analysis | `--source` or `--apk` |
| 23 | Credential Security Audit (offline hashes) | assessment | always |
| 24 | Deterministic Replay & Evidence Verification | verification | always |
| 25 | AI Agent Investigation | verification | agents enabled |
| 26 | AI Triage | verification | AI triage enabled |
| 27 | Safe Patch Staging & Fix Verification | remediation | on by default; `--no-fix` disables |
| 28 | Final AI Evidence Review | verification | AI triage enabled |
| 29 | Consolidated Assessment Reporting | reporting | always |
| 30 | Report Export & Run History | reporting | always |

Stage statuses: `SUCCESS`, `PARTIAL` (valid output, incomplete coverage), `FAILED`, `SKIPPED`. The overall status is `FAILED` if any stage failed, otherwise `PARTIAL` if any stage is partial, skipped, pending or running, otherwise `SUCCESS`. Dependencies, artifacts and folders per stage: [docs/stages.md](docs/stages.md).

## Installation

RIFTAVYR supports three paths. Docker is recommended because it also gives you network isolation.

| | Docker (recommended) | Native, Debian family | Portable native Python |
|---|---|---|---|
| Hosts | Linux with Docker Engine + Compose v2 | Kali, Debian, Ubuntu | macOS, Windows, other Linux |
| External scanners | provisioned in the image | provisioned by the installer (APT, Go, npm, release binaries) | not provisioned |
| Python + Chromium | yes | yes | yes |
| Network isolation | yes (two proxies) | depends on host | depends on host |

### Docker

```bash
git clone https://github.com/ELAVYNOR/RIFTAVYR.git && cd RIFTAVYR
sh scripts/bootstrap.sh docker
sh scripts/riftavyr-docker.sh doctor
```

Bootstrap prepares private bind-mounted storage, keeps existing config, creates `.env` without credentials, creates an empty deny-by-default scope on fresh checkouts, builds the image and waits for container health. It does **not** mount the Docker socket. Set `RIFTAVYR_DOCKER_USE_PUBLISHED=1` to prefer the published image (`ghcr.io/elavynor/riftavyr`) over a local build. Other bootstrap commands: `prepare-storage`, `native`, `verify`, `update`, `install-release`.

When you scan a new host the launcher asks before adding that exact host to `config/scope.yaml` and restarting the proxy.

### Native (Kali / Debian / Ubuntu)

```bash
python3 -m venv .venv && source .venv/bin/activate
python install.py                       # add --dry-run to preview
```

`install.py` runs from the repository root inside an active virtual environment, and works before the `riftavyr` command exists. Pick a profile with `--profile`:

| Profile | Installs |
|---|---|
| `core-only` | Base Python runtime and local assets |
| `browser-enabled` | Core + Playwright/Chromium |
| `python-runtime` | All Python extras + Chromium. **No** external scanners. Default off Debian-family Linux |
| `full-scanner` | Full Debian-family provisioning of scanner tools and readiness checks. Default on supported Linux |

Verify with `riftavyr doctor --native --profile full-scanner`. A portable `python-runtime` pass is not full-scanner readiness. On macOS/Windows PDF export needs Pango (Homebrew or MSYS2 UCRT64; set `RIFTAVYR_MSYS2_ROOT` for a custom path). Full details: [docs/installation.md](docs/installation.md).

### pip extras

```bash
pip install -e ".[agent,agents,browser,dev]"   # what `make install` runs
```

| Extra | Adds |
|---|---|
| *(core)* | cryptography, PyYAML, requests, httpx, urllib3, dnspython, jinja2 |
| `agents` | pydantic |
| `browser` | playwright, pydantic-settings, python-dotenv, keyring |
| `ui` | textual (live TUI) |
| `integrations` | mcp |
| `reporting` | reportlab, weasyprint |
| `agent` | openai-agents + litellm, docker SDK, boto3, cvss, rich and more |
| `dev` | pytest, ruff, mypy, bandit, hypothesis, yamllint, mkdocs-material |

## Configuration

| File | Purpose |
|---|---|
| `.env` | **Secrets only**: `RIFTAVYR_LLM_API_KEY`, `USER_A_*` / `USER_B_*`, tokens. Mode `600`; never commit. |
| `riftavyr.yaml` | Project defaults: scan mode, scope shortcuts, Burp, wordlist, limits |
| `config/scope.yaml` | Authorised scope and egress allow-list |
| `config/settings.yaml` | Timeouts, limits, scanner gateway, browser, ZAP, Nuclei, deep checks, sandbox, SAST, AI (QITO) block |
| `config/permissions.yaml` | Tool risk classes, approvals, per-agent risk ceilings |
| `config/auth_profiles.yaml` | Test identities (user A / user B) |
| `config/intel-scope.yaml` | Passive-intel allow-list (crt.sh, CertSpotter, urlscan, OTX, VirusTotal, HackerTarget and similar) |
| `config/example.yaml` | Copy-once template for `riftavyr.yaml` and `auth_profiles.yaml` |
| `config/mcp_servers.example.json` | Example allow-listed MCP servers |
| `config/tool_knowledge.json` | Cached `--help` knowledge for 32 tools, refreshed on fingerprint change |
| `config/scope.benchmark.yaml` | **Lab only** loopback scope (localhost:3000, :8081) |

Create the two mutable files from the template without overwriting anything: `python scripts/ops.py split-example` or `riftavyr doctor --fix`.

```yaml
# config/scope.yaml — list only what you are authorised to test
allowed_domains: ["example.com"]
include_subdomains: false
allowed_schemes: ["http", "https"]
allowed_ports: [80, 443]
excluded_paths: ["/logout", "/signout", "/admin/delete"]
allow_private_ips: false
```

Authenticated testing: give each identity its own `owned_resource_ids`, keep passwords in `.env`, and pass `--auth-profiles config/auth_profiles.yaml`. Every setting is documented in [docs/reference.md](docs/reference.md).

## Usage

```bash
riftavyr -u https://example.com/                          # scan with riftavyr.yaml defaults
riftavyr /u https://example.com/                          # scan + post-run verification
riftavyr -u https://example.com/ -s config/scope.yaml --mode standard
riftavyr -u https://example.com/ --source ./app --agents on --auth-profiles config/auth_profiles.yaml
riftavyr -u https://example.com/ --apk app.apk --pcap capture.pcap --fix

riftavyr stages                       # list stages and dependencies
riftavyr doctor --profile full-scanner
riftavyr status  --scan-id ID         # progress and coverage
riftavyr resume  --scan-id ID [--stage STAGE]
riftavyr report  --scan-id ID         # regenerate reports
riftavyr diff    --scan-id NEW --baseline OLD
riftavyr history | compare | export | import
riftavyr verify  --scan-id ID         # verify every stage and artifact
riftavyr verify-project               # repository verification
riftavyr fix --source ./app           # stage safe patches; `riftavyr apply ... --approve` applies one
riftavyr cleanup --older-than-days 30 [--execute]
riftavyr agent https://example.com --scope config/scope.yaml --mode deep
riftavyr-frontend                     # loopback, read-only dashboard preview (synthetic data)
riftavyr-audit run -u https://example.com/    # live strict watcher
```

`riftavyr`, `attack` and `security-analyzer` are the same command. Scan modes: `quick`, `standard`, `deep`, `diff`.

| Option | Meaning |
|---|---|
| `-u, --target` | Target URL |
| `-s, --scope` | Scope file (default: generated from `riftavyr.yaml` + target) |
| `--mode` | `quick`, `standard`, `deep`, `diff` |
| `--source`, `--apk`, `--pcap`, `--hash-inventory` | Optional source, mobile, packet and offline-hash inputs |
| `--agents on\|off\|auto` | AI investigation |
| `--fix` / `--no-fix` | Remediation staging (on by default) |
| `--auth-profiles`, `--baseline`, `--output-root`, `--settings` | Identities, comparison scan, output folder, settings file |
| `--preflight` | `off`, `core-only`, `browser-enabled`, `full-scanner` |
| `--ui auto\|tui\|plain\|off`, `-n` | Progress display; `-n` for CI |
| `--strict`, `--audit-level strict\|standard` | Live audit watcher |
| `--fail-on SEVERITY`, `--fail-on-include`, `--allow-partial` | CI gate |
| `--scope-mode auto\|diff\|full`, `--diff-base REF` | Source scope for CI |

**Exit codes:** `0` complete · `1` failed or not ready · `2` partial coverage · `3` severity gate failed · `4` blocked by strict watcher · `130` cancelled. Always read `scan_state.json` and `coverage_summary.json`; exit `0` alone does not prove full coverage.

## Integrated security tools

| Purpose | Tools |
|---|---|
| Subdomains & OSINT | subfinder, amass, assetfinder, findomain, BBOT, theHarvester, dnsrecon, crt.sh |
| Network | nmap, naabu, tcptraceroute, tshark |
| HTTP & crawling | httpx, WhatWeb, katana, Playwright (Chromium) |
| Content & parameters | ffuf, feroxbuster, dirsearch, gau, waybackurls, arjun |
| Vulnerability scanning | Nuclei (+ templates), nikto, wpscan, OWASP ZAP (baseline / active), sqlmap, Metasploit (non-destructive validation) |
| TLS | testssl.sh, openssl |
| Credentials (approval required) | hydra, john, hashcat, jwt_tool |
| Source & supply chain | opengrep, gitleaks, trufflehog, trivy, bandit, govulncheck, SBOM |
| Mobile | JADX, Apktool |

Risk class per tool lives in `config/permissions.yaml`. Tools marked `always_approve` (hydra, john, hashcat, jwt_tool, arjun, `active_probe_*`) pause for a human decision. SQLMap runs only inside the bounded, scope-validated `sqlmap_assessment` stage.

## Output and reports

```text
output/<scan_id>/
├── stages/NN_<name>/          # final_output.json + per-tool JSON per stage
├── inventory/  evidence/      # canonical endpoint inventory, SHA-256 evidence index
├── reports/
│   ├── security_report.json   # canonical
│   ├── security_report.md / .html / .pdf / .sarif.json
│   ├── coverage_summary.json  export_manifest.json
├── final_outputtxt/stage_NN/stage_NN.txt   # human-readable per-stage text (output only)
├── logs/execution.jsonl
└── scan_state.json  scope_snapshot.json  coverage_summary.json
```

Reports separate **confirmed vulnerabilities**, **confirmed configuration issues**, **likely findings**, **items needing human review** and **suppressed false positives**, and list every incomplete stage and unavailable tool. Output is redacted before it is written. Files are `0600`, directories `0700`, writes are atomic, and symlinked report paths are refused. Folder numbers under `stages/` keep historical names, so they can differ from the stage number.

## Safety model

- **Scope in three places:** scope engine, tool gateway, egress proxy. The proxy connects to the exact IP it validated.
- **Private, loopback, link-local and CGNAT addresses** are denied unless the scope explicitly allows them (lab use only).
- **Risk classes** with `deny_destructive: true` and a `max_risk` ceiling per agent role.
- **AI is advisory.** Only deterministic verification confirms a finding. HTTP 429 and 5xx responses are inconclusive.
- **Secrets stay in `.env`.** Logs, reports and history are redacted.
- **Hardened containers:** non-root, read-only filesystem, `cap_drop: ALL`; agent tools run in a separate `riftavyr-sandbox:py312` container with no network by default. Mounting the Docker socket for `--agents on` is host-administrator-equivalent, so use a rootless daemon or keep agents off.
- The Burp bridge is unauthenticated and loopback-only; never expose port 1338.

More: [docs/safety.md](docs/safety.md) and [SECURITY.md](SECURITY.md).

## Optional AI (QITO)

AI is **off unless configured**. The `ai:` block in `config/settings.yaml` is the single authority: `transport: api | browser`, provider, model, `base_url` and `api_key_env` (the *name* of an environment variable, never the key). **QITO** sits between every AI request and the model: it validates and compresses prompts, selects the transport, normalises replies and records usage. Supported providers include OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek, Groq, Mistral, Together, Fireworks, xAI, Meta, Cohere, Perplexity and custom OpenAI-compatible endpoints. AI stages: Agent Investigation, Triage, Final Review and Remediation. See [docs/integrations.md](docs/integrations.md).

## CI/CD and GitHub Actions

```yaml
- uses: ELAVYNOR/RIFTAVYR@v0
  with:
    target: https://staging.example.com
    mode: quick          # quick | standard | deep
    fail-on: high        # critical | high | medium | low | info
    # source: ./app  allow-private: "true"  allow-partial: "false"
```

Inputs also include `llm-api-key`, `llm-provider` and `llm-model` (all optional). Exit code `3` fails the job when a confirmed finding meets `fail-on`; upload `security_report.sarif.json` to GitHub code scanning. See [docs/usage.md](docs/usage.md#ci).

## Project layout

```text
.
├── src/
│   ├── security_analyzer/   # scanner: core, discovery, scanners, deep_checks, verification,
│   │                        #   governance, runtime, tools, intelligence, reporting, ci, ui, integrations
│   ├── ai_agent/            # AI agent engine (API, prompts, skills, sandbox tools)
│   ├── qito/                # AI transport + token optimisation layer
│   ├── browser/             # standalone authenticated-browser worker (riftavyr-browser-worker)
│   ├── frontend/            # loopback dashboard + recorded-run inspector (riftavyr-frontend)
│   ├── riftavyr_evolution/    # R-AEE: Go + Python self-improvement engine (review-only)
│   └── riftavyr_local/        # local helpers
├── riftavyr_audit/            # live and project verifiers (riftavyr-audit)
├── riftavyr-burp-extension/   # Burp Suite (Montoya API) bridge: [README](riftavyr-burp-extension/README.md)
├── deploy/                  # Dockerfile, compose overrides, sandbox image, systemd egress units
├── scripts/                 # bootstrap, installers, docker launcher, ops, benchmarks, checks
├── config/                  # settings, permissions, scope, auth, wordlists, nuclei templates, SAST rules
├── tests/                   # pytest suite (+ tests/frontend)
├── docs/  assets/  docker-compose.yml  action.yml  Makefile  pyproject.toml  install.py
```

## Development

```bash
make install        # editable install with dev tools
make test           # compile + pytest   (plain `pytest` also works)
make check          # ruff + mypy + yamllint + tests
make check-all      # check + version, marker, bandit, broad-except audits
make benchmark      # offline synthetic microbenchmarks
make wordlists      # build the SecLists directory wordlist
make docker-build   # hardened image
```

Tests never need an AI key; `integration` and `live_network` markers are excluded by default. See [docs/development.md](docs/development.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Troubleshooting

| Problem | Fix |
|---|---|
| `Destination denied` | If authorised, add the host to `config/scope.yaml`, then `docker compose restart egress-proxy` |
| Stage is `PARTIAL` / `SKIPPED` | A tool is missing. Run `riftavyr doctor --profile full-scanner` |
| `riftavyr: command not found` | Docker: `export PATH="$HOME/.local/bin:$PATH"`. Native: activate `.venv` |
| Permission errors on `output/`, `secrets/`, `QR upgradation/` | `sudo sh scripts/bootstrap.sh prepare-storage` (container UID 1000) |
| Browser capture disabled | Needs `SECURITY_ANALYZER_PROXY` and `SECURITY_ANALYZER_EGRESS_ENFORCED=1` (Compose sets both) |
| AI is off | Set `RIFTAVYR_LLM_API_KEY` in `.env`; set provider/model in `config/settings.yaml`; `--agents on` also needs the `agent` extra and Docker |
| Local lab target blocked | `allow_private_ips: true` in scope and `browser.lab_mode: true`. Lab only |

## Documentation

[Handbook index](docs/index.md) · [Quickstart](docs/quickstart.md) · [Installation](docs/installation.md) · [Usage & CI](docs/usage.md) · [Configuration reference](docs/reference.md) · [Stages](docs/stages.md) · [Architecture](docs/architecture.md) · [Safety](docs/safety.md) · [AI / QITO / integrations](docs/integrations.md) · [Dashboard](docs/dashboard.md) · [Evolution](docs/evolution.md) · [Development](docs/development.md)

## Contributing

Issues and pull requests are welcome, especially new stage checks, tool adapters, tests and docs. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Third-party attributions are in [NOTICE](NOTICE).

<sub>Keywords: web security scanner, API security testing, vulnerability scanner, penetration testing automation, bug bounty recon, DAST, OWASP, IDOR, SQL injection, subdomain enumeration, nuclei, ZAP, sqlmap, SARIF, DevSecOps, AppSec, Kali Linux.</sub>

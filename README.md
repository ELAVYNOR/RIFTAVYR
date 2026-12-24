<p align="center">
  <img src="assets/banner.svg" alt="RIFTAVYR by ELAVYNOR — Web and API Security" width="100%">
</p>

<h1 align="center">RIFTAVYR</h1>

<p align="center">
  <b>Scope-enforced web application and API security assessment, with evidence you can check.</b>
</p>

<p align="center">
  <a href="https://github.com/ELAVYNOR/RIFTAVYR/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ELAVYNOR/RIFTAVYR/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ELAVYNOR/RIFTAVYR/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/ELAVYNOR/RIFTAVYR"></a>
  <a href="https://pypi.org/project/riftavyr-scanner/"><img alt="PyPI" src="https://img.shields.io/pypi/v/riftavyr-scanner"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache%202.0-green"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#run-your-first-scan">First scan</a> ·
  <a href="#read-the-results">Results</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#safety-and-data-handling">Safety</a> ·
  <a href="#documentation">Docs</a>
</p>

RIFTAVYR takes a target you are authorised to test, runs a dependency-ordered pipeline of established security tools and its own checks, replays candidate findings, and writes a report in JSON, Markdown, HTML, PDF and SARIF.

- **Scope is a hard boundary.** URLs, redirects, hosts, ports and resolved IPs are checked. In Docker the scanner has no direct internet route.
- **Evidence before claims.** A finding is `confirmed` only when deterministic replay proves it.
- **Honest coverage.** Every stage reports `SUCCESS`, `PARTIAL`, `FAILED` or `SKIPPED`, and the report lists what was not tested.

> [!WARNING]
> **Authorised testing only.** Run RIFTAVYR only against systems you own or have **explicit written permission** to test. The authors accept no liability for misuse.

## Install

### Docker (recommended)

Needs Linux with Docker Engine, Compose v2, `curl` and Python 3.

```bash
curl -fsSL https://github.com/ELAVYNOR/RIFTAVYR/releases/latest/download/install.sh | sh
```

The installer verifies the release checksum, installs into `~/.riftavyr` and adds a `riftavyr` command in `~/.local/bin`.

### Python package

```bash
pipx install riftavyr-scanner
```

This does not include the external scanners or the browser. Stages that need a missing tool end `PARTIAL` or `SKIPPED`.

### From source

```bash
git clone https://github.com/ELAVYNOR/RIFTAVYR.git
cd RIFTAVYR
python3 -m venv .venv && source .venv/bin/activate
python install.py        # --dry-run to preview
```

Profiles, macOS and Windows, and the Docker build from source are covered in [Installation](docs/installation.md).

## Run your first scan

**Docker**

```bash
cd ~/.riftavyr
sh scripts/riftavyr-docker.sh init      # set the target you are authorised to test
riftavyr -u https://example.com/
```

**Native or Python package**

```bash
riftavyr init                           # writes riftavyr.yaml, config/scope.yaml and .env here
riftavyr -u https://example.com/ --mode quick
```

Replace `example.com` with your authorised target. If `riftavyr` is not found after the Docker install, add `~/.local/bin` to your `PATH`.

## Read the results

Each scan writes to `output/<SCAN_ID>/`. Start with `reports/security_report.html`.

```bash
riftavyr status --scan-id <SCAN_ID>     # progress and coverage
riftavyr report --scan-id <SCAN_ID>     # regenerate reports
```

Reports separate confirmed vulnerabilities, configuration issues, likely findings, items needing human review and suppressed false positives. Check `coverage_summary.json` before trusting a clean report.

## What it checks

| Area | Coverage |
|---|---|
| Discovery | Subdomains, DNS, ports and services, HTTP probing, browser and SPA crawling, content discovery |
| Analysis | API schemas, JavaScript, configuration and exposure, TLS, threat model |
| Assessment | SQL injection, OWASP ZAP, Nuclei, non-destructive Metasploit validation |
| Authorization and logic | Multi-identity IDOR, access control, stateful business logic |
| Source and mobile (optional) | SAST, secrets, dependencies, APK intake, route correlation |

30 stages are registered and 25 run by default. See [Stages](docs/stages.md) and [Integrated tools](docs/tools.md).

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

The orchestrator builds the dependency graph for your configuration, runs each stage, validates its artifacts and checkpoints the run, so an interrupted scan can be resumed. See [Architecture](docs/architecture.md).

## Usage

```bash
riftavyr -u https://example.com/ --mode standard          # quick | standard | deep | diff
riftavyr -u https://example.com/ --source ./app           # add source analysis
riftavyr -u https://example.com/ --auth-profiles config/auth_profiles.yaml   # multi-user checks
riftavyr resume --scan-id <SCAN_ID>                       # continue an interrupted scan
riftavyr diff --scan-id <NEW> --baseline <OLD>            # compare two scans
riftavyr doctor                                           # check tools and environment
riftavyr stages                                           # list stages
```

All commands, options and exit codes: [Usage](docs/usage.md). Run `riftavyr scan --help` for the full option list.

## Configuration

| File | Purpose |
|---|---|
| `.env` | Secrets only. Never commit it |
| `riftavyr.yaml` | Project defaults: scan mode, scope options, limits |
| `config/scope.yaml` | What you are authorised to test |
| `config/settings.yaml` | Pipeline settings, including the `ai:` block |
| `config/permissions.yaml` | Tool risk classes and approvals |

Every setting: [Configuration reference](docs/reference.md).

## Optional AI

AI is off unless you configure it. It can investigate, triage and re-prioritise, but **cannot confirm** a finding. Providers, transports and setup: [Integrations](docs/integrations.md).

## CI/CD

```yaml
- uses: ELAVYNOR/RIFTAVYR@v0
  with:
    target: https://staging.example.com
    mode: quick          # quick | standard | deep
    fail-on: high        # critical | high | medium | low | info
```

Exit code `3` fails the job when a confirmed finding meets `fail-on`. See [CI usage](docs/usage.md#ci).

## Safety and data handling

- The scope engine, tool gateway and egress proxy enforce the same allow-list.
- Private and loopback addresses are denied unless the scope explicitly allows them.
- Risky tools require approval and destructive actions are denied.
- Reports and logs are redacted, and output files are written with owner-only permissions.
- Passive reconnaissance sends the target domain to third-party intelligence sources.
- If you enable AI, data needed for analysis is sent to the provider you choose.

Details: [Safety model](docs/safety.md) and [Security policy](SECURITY.md).

## Update and uninstall

| Install | Update | Uninstall |
|---|---|---|
| Docker installer | Run the install command again. `.env`, `riftavyr.yaml`, `config/` and `output/` are kept | [Steps](docs/installation.md#uninstall) |
| Python package | `pipx upgrade riftavyr-scanner` | `pipx uninstall riftavyr-scanner` |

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

[Handbook](docs/index.md) · [Quickstart](docs/quickstart.md) · [Installation](docs/installation.md) · [Usage](docs/usage.md) · [Configuration](docs/reference.md) · [Stages](docs/stages.md) · [Tools](docs/tools.md) · [Architecture](docs/architecture.md) · [Safety](docs/safety.md) · [Integrations](docs/integrations.md) · [Dashboard](docs/dashboard.md) · [Evolution](docs/evolution.md)

## Contributing

Issues and pull requests are welcome. Set up with `make install`, run `make check`, and read [CONTRIBUTING.md](CONTRIBUTING.md) and [Development](docs/development.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Third-party attributions are in [NOTICE](NOTICE).

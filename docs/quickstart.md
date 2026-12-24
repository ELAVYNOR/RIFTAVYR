# Quickstart

Goal: your first authorised scan. All install options are in [Installation](installation.md).

## 1. Install

Docker (recommended, Linux):

```bash
curl -fsSL https://github.com/ELAVYNOR/RIFTAVYR/releases/latest/download/install.sh | sh
cd ~/.riftavyr
sh scripts/riftavyr-docker.sh doctor
```

Python package (no external scanners):

```bash
pipx install riftavyr-scanner
```

Native from source (Kali, Debian, Ubuntu):

```bash
git clone https://github.com/ELAVYNOR/RIFTAVYR.git && cd RIFTAVYR
python3 -m venv .venv && source .venv/bin/activate
python install.py
riftavyr doctor --native --profile full-scanner
```

## 2. Define scope

Run the wizard and confirm that you are authorised to test the target:

```bash
sh scripts/riftavyr-docker.sh init     # Docker
riftavyr init                          # native or Python package
```

It creates the configuration, including `config/scope.yaml`. Check that it lists only hosts you may test:

```yaml
allowed_domains: ["example.com"]
include_subdomains: false
allowed_schemes: ["http", "https"]
allowed_ports: [80, 443]
excluded_paths: ["/logout", "/signout"]
allow_private_ips: false
```

## 3. Scan

```bash
riftavyr -u https://example.com/ --mode quick
```

Modes: `quick`, `standard`, `deep`, `diff`. Add `--source ./app` for static analysis, `--auth-profiles config/auth_profiles.yaml` for multi-user IDOR checks, `--agents on` for AI investigation.

## 4. Read the result

```bash
riftavyr status --scan-id <ID>
ls output/<ID>/reports/        # security_report.html / .json / .md / .pdf / .sarif.json
```

Check `coverage_summary.json` before trusting a clean report. Exit codes: `0` complete, `1` failed, `2` partial, `3` severity gate failed, `4` strict watcher blocked, `130` cancelled.

## 5. Practise on a lab target (optional)

The compose file contains an OWASP Juice Shop service behind the `lab` profile on an isolated network. Lab targets use loopback addresses, so you need a lab scope (see `config/scope.benchmark.yaml`: `localhost`, `127.0.0.1/32`, ports 3000 and 8081, `allow_private_ips: true`) and `browser.lab_mode: true`. Never use these settings against real systems.

## 6. Preview the dashboard

`riftavyr-frontend` serves a read-only demo on `127.0.0.1:8765`. See [Dashboard](dashboard.md).

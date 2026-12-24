# Configuration reference

Different processes read different files. Find the owner of a setting first.

| File | Owner and purpose |
|---|---|
| `.env` | Secrets only. Read by the CLI loader (`core/env_loader.py`) and optionally Compose |
| `riftavyr.yaml` | Project defaults via `core/easy_config.py`: `scan`, `scope`, `burp`, `wordlist`, `limits` |
| `config/settings.yaml` | Pipeline settings and the authoritative `ai:` block |
| `config/scope.yaml` | Authorised scope and egress allow-list |
| `config/permissions.yaml` | Tool risk classes, approvals, per-agent ceilings |
| `config/auth_profiles.yaml` | Test identities (created from `config/example.yaml`) |
| `config/intel-scope.yaml` | Passive-intel domain allow-list for the intel proxy |
| `config/mcp_servers.example.json` | MCP server allow-list template |
| `config/tool_knowledge.json` | Generated `--help` cache for 32 tools; set `RIFTAVYR_REFRESH_TOOL_KNOWLEDGE` to refresh |
| `config/scope.benchmark.yaml` | Lab-only loopback scope |
| `src/browser/.env.example` | Separate example for the standalone browser worker |

Create the mutable files from the template without overwriting: `python scripts/ops.py split-example` or `riftavyr doctor --fix`.

## riftavyr.yaml

```yaml
scan:  {mode: deep, output_root: output}      # quick | standard | deep | diff
scope: {auto: true, include_subdomains: true, extra_domains: [],
        excluded_paths: [/logout, /signout, /admin/delete], allow_private_ips: false}
burp:  {enabled: auto, required: false}       # auto: use Burp if the loopback bridge answers
wordlist: {directories: config/wordlists/riftavyr-directories.txt}
limits: {max_concurrent_requests: 10, requests_per_host_per_sec: 10,
         max_total_requests: 120000, max_scan_duration_sec: 14400}
```

AI transport, provider and model are **not** configured here; they live in `config/settings.yaml`.

## config/scope.yaml

| Key | Meaning |
|---|---|
| `allowed_domains` | Exact domains in scope |
| `include_subdomains` | Whether subdomains are in scope |
| `allowed_schemes`, `allowed_ports` | Typically `http/https`, `80/443` |
| `excluded_paths` | Paths never touched (for example `/logout`) |
| `allowed_cidrs`, `allow_private_ips` | Private/loopback exceptions; lab only |
| `cloud:` | Optional cloud block |

## config/settings.yaml (sections)

| Section | Controls |
|---|---|
| `assessment` | Legacy mode flag (`inactive`); scope and egress controls are independent |
| `sqlmap_enabled` | Master switch for the SQLMap stage |
| `output_root`, `baseline_scan_id` | Output folder; scan to diff against |
| `ai` | `enabled`, `transport: api\|browser`, `api.{provider,model,base_url,api_key_env}`, `browser.{provider,profile,headless}` |
| `tls`, `durability` | Certificate verification; strict checkpointing |
| `riftavyr_evolution` | R-AEE: `enabled`, `required`, `autonomy_mode: off\|review`, artifact dir `QR upgradation`, resource caps |
| `timeouts` | HTTP defaults and per-tool limits (subfinder, amass, nuclei, sqlmap, ZAP, ...) |
| `limits` | Concurrency, per-host rate, response and process output caps, scan duration |
| `scanner_tools` | Gateway: concurrency, rate/thread/aggression caps, egress proxy requirement, wordlists, per-tool settings (naabu, ffuf, dirsearch, arjun, sqlmap, wpscan, nikto) |
| `agent_sandbox` | Docker sandbox for agent tools |
| `command_profiles` | Per-stage tool command profiles |
| `cloud_assessment` | Optional cloud/IaC assessment (off by default) |
| `sast` | Source analysis scanners: opengrep, gitleaks (+history), trufflehog, trivy, sbom, bandit, govulncheck |
| `auth_test_authorized`, `hydra_password_list` | Login-testing gates (disabled by default) |
| `browser` | Chromium, HAR, screenshots, Katana, ZAP crawl, proxy, agent sessions, `lab_mode` |
| `packet_capture`, `supplied_pcap_path` | tshark capture or supplied PCAP |
| `api_js_intelligence` | `arjun_auto_approve: on\|off` |
| `adaptive_intelligence` | Scan-scoped memory and TTLs |
| `zap_assessment`, `nuclei` | Independent ZAP and Nuclei engines |
| `deep_checks` | IDOR/business-logic switches; state-changing probes off by default |
| `metasploit_enabled`, `metasploit_non_destructive_only` | Exploit-validation gating |
| `proxy_intelligence` | Replay and history limits |
| `agent_limits`, `dynamic_planning`, `convergence`, `specialists` | AI investigation limits and convergence loops |

## config/auth_profiles.yaml

Per identity: `role`, `tenant_id`, `permissions` (policy context, not proof), `owned_resource_ids` (needed for reliable horizontal-IDOR attribution), `auth_method` (`api_login` or `bearer_token`), `login_url`, `whoami_url`, `refresh_url`, `logout_url`, `credentials` (`${ENV}` references), `token_json_path`, `header_name`, `header_prefix`, `browser_auth_origins`, `session_storage`. Top-level `verify_logout_invalidation`.

## config/permissions.yaml

`default_max_risk`, `deny_destructive`, per-tool `risk` and `always_approve`, and per-agent `max_risk` plus `allowed_capabilities` for `coordinator`, `recon`, `api`, `authentication`, `authorization`, `business-logic`, `verification`, `reporting` and `sast` agents.

## Environment variables

| Variable | Use |
|---|---|
| `RIFTAVYR_LLM_API_KEY` | Default model key (name referenced by `ai.api.api_key_env`) |
| `USER_A_*`, `USER_B_*` | Test-user credentials referenced by auth profiles |
| `RIFTAVYR_UI`, `RIFTAVYR_MONITOR` | Progress display; embedded monitor (default on) |
| `RIFTAVYR_ENV_FILE`, `RIFTAVYR_ENV_DEBUG` | Pick the env file; report skipped names |
| `RIFTAVYR_PROJECT_ROOT`, `RIFTAVYR_SETTINGS_FILE`, `RIFTAVYR_CONFIG_FILE`, `RIFTAVYR_CONFIG_DIR` | Locate project and settings |
| `RIFTAVYR_QITO_*` | QITO optimisation and accounting |
| `RIFTAVYR_REFRESH_TOOL_KNOWLEDGE` | Refresh learned tool help |
| `RIFTAVYR_DOCKER_USE_PUBLISHED`, `RIFTAVYR_VERSION`, `RIFTAVYR_CI_SOURCE_PATH` | Docker image and source mount |
| `SECURITY_ANALYZER_PROXY`, `SECURITY_ANALYZER_EGRESS_ENFORCED` | Set by Compose; required for browser capture |
| `RIFTAVYR_MSYS2_ROOT`, `WEASYPRINT_DLL_DIRECTORIES` | Windows PDF libraries |
| `BROWSER_*`, `BROWSER_ENV_FILE` | Standalone browser worker |

Process variables win over `.env`, including empty ones. `.env` parsing accepts comments, quotes and an optional `export`, executes nothing and is tightened to `0600` on POSIX. Create it exclusively: `(umask 077 && set -C && cat .env.example > .env)`.

## Why an edit seems to do nothing

QITO looks for settings in this order: explicit path, `RIFTAVYR_SETTINGS_FILE`, project root, then the working directory and its parents. A missing explicit path is an error. Compose can supply values both through `env_file` and explicit entries, so check the service definition if a key differs in a container.

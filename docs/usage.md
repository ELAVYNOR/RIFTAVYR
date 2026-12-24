# Usage

## Scanning

```bash
riftavyr -u https://example.com/
riftavyr /u https://example.com/                      # scan + post-run verification
riftavyr -u https://example.com/ --mode standard
riftavyr -u https://example.com/ --source ./app --agents on --auth-profiles config/auth_profiles.yaml
riftavyr -u https://example.com/ --apk app.apk --pcap capture.pcap --fix
```

## Subcommands

| Command | Purpose |
|---|---|
| `riftavyr init` | Create the scope and config files for an authorised target |
| `riftavyr view` | Open the agent dashboard for a scan |
| `riftavyr stages` | List stages and dependencies |
| `riftavyr doctor` | Check tools and environment (`--native`, `--profile`, `--fix`, `--dry-run`) |
| `riftavyr status --scan-id ID` | Progress and coverage |
| `riftavyr resume --scan-id ID [--stage S]` | Continue an interrupted scan |
| `riftavyr report --scan-id ID` | Regenerate reports |
| `riftavyr diff --scan-id NEW --baseline OLD` | Compare two scans |
| `riftavyr history`, `compare`, `export`, `import` | Run history; portable archives with integrity manifest |
| `riftavyr verify --scan-id ID` | Verify every stage and its artifacts |
| `riftavyr verify-project` | Deep repository verification (`--run-tests`) |
| `riftavyr fix` / `riftavyr apply ... --approve` | Stage safe patches / apply one after explicit approval |
| `riftavyr cleanup --older-than-days N [--execute]` | Remove old runs (dry run unless `--execute`) |
| `riftavyr agent URL --scope FILE --mode deep` | Standalone scoped agent engine |
| `riftavyr-audit project \| scan ID \| run ...` | Static repo audit, finished-run audit, strict live watcher |
| `riftavyr-frontend [inspect DIR]` | Dashboard preview or recorded-run inspector |

`riftavyr`, `attack` and `security-analyzer` are the same command.

## Options

`-u/--target`, `--mode quick|standard|deep|diff`, `--source`, `--apk`, `--pcap`, `--hash-inventory`, `--agents on|off|auto`, `--fix/--no-fix`, `--auth-profiles`, `--baseline`, `--output-root`, `--settings`, `--preflight off|core-only|browser-enabled|full-scanner`, `--ui auto|tui|plain|off`, `-n`, `--strict`, `--audit-level strict|standard`, `--fail-on`, `--fail-on-include`, `--allow-partial`, `--scope-mode auto|diff|full`, `--diff-base REF`.

A scan has no scope-file option. It uses the configuration in the folder you run it from; create it with `riftavyr init`. Only `riftavyr agent` takes `--scope FILE`.

## Output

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

## Exit codes

| Code | Meaning |
|--:|---|
| 0 | Complete |
| 1 | Failed or not ready |
| 2 | Partial coverage |
| 3 | Severity gate failed |
| 4 | Blocked by the strict watcher |
| 130 | Cancelled |

## Approvals

Tools with `always_approve: true` in `config/permissions.yaml` (hydra, john, hashcat, jwt_tool, arjun, `active_probe_*`) pause for a human decision. SQLMap runs only inside the bounded `sqlmap_assessment` stage.

## Reviewing a saved run

```bash
PYTHONPATH=src python3 -m frontend inspect output/RUN_ID     # or: riftavyr-frontend inspect output/RUN_ID
```

The inspector loads state once, never resumes work, and rejects symlinked run directories or state files, invalid JSON and state files over 8 MiB. Key files:

| File | Question it answers |
|---|---|
| `scan_state.json` | Which stages finished, with what status? |
| `coverage_summary.json` | What coverage was recorded? |
| `verification/verified_findings.json` | What did deterministic verification record? |
| `reports/security_report.json` | What is in the canonical report? |
| `reports/export_manifest.json` | Which exports were written or skipped, and why? |
| `reports/run_comparison.json` | What changed against the baseline? |

HTML can exist when PDF fails; check the manifest before concluding a run failed. Redact hostnames, identifiers, tokens and source fragments before sharing a report.

<a id="ci"></a>
## CI

```yaml
- uses: ELAVYNOR/RIFTAVYR@v0
  with:
    target: https://staging.example.com
    mode: quick            # quick | standard | deep
    fail-on: high          # critical | high | medium | low | info
    source: ""             # relative repo path for source findings
    allow-private: "false"
    allow-partial: "false" # treat exit 2 as success
    # llm-api-key / llm-provider / llm-model are optional
```

Output `scan-exit-code` carries the exit code. Locally: `riftavyr -n -u URL --fail-on high [--allow-partial]`. Upload `output/<id>/reports/security_report.sarif.json` to GitHub code scanning. Use `--scope-mode diff --diff-base origin/main` to limit source analysis to changed code.

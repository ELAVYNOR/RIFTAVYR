# Architecture

## Run lifecycle

1. **Config.** `cli.py` / `main.py` merge `riftavyr.yaml`, `config/settings.yaml`, `.env`, the scope file and CLI flags (`core/easy_config.py`, `core/config_validation.py`).
2. **Plan.** `definitions_for_config()` in `core/stage_registry.py` picks stages (see [Stages](stages.md)) and wires optional dependencies.
3. **Orchestrate.** `PipelineOrchestrator` (`core/orchestrator.py`) registers a runner per stage, runs stages when dependencies allow, validates declared artifacts, persists `scan_state.json` and publishes progress to the TUI and monitor.
4. **Govern.** Tools run through the gateway (`tools/`, `governance/`, `runtime/`): scope check, risk class, approval, concurrency and output caps, egress proxy.
5. **Verify.** `evidence_verification` replays candidates deterministically; reconciliation and correlation merge results from different tools.
6. **Report.** `reporting/report_builder.py` builds the canonical report; `reporting/export_stage.py` renders Markdown, HTML, PDF, SARIF and the export manifest.

## Resume

State and stage inputs are tracked. On resume the orchestrator checks interrupted commits, upstream fingerprints and prior artifacts; if an input changed the old result is not reused. Keep `scan_state.json` and artifacts together; do not hand-edit a live state file.

## Packages under `src/`

| Package | Role |
|---|---|
| `security_analyzer` | Scanner: `core`, `discovery`, `authentication`, `browser`, `scanners`, `deep_checks`, `verification`, `reconciliation`, `correlation`, `vulnerability_engine`, `exploitation`, `intelligence` (threat model, planner, attack graph, memory, skills), `governance`, `policy`, `runtime`, `tools`, `integrations` (SAST, cloud/IaC, mobile, Burp, MCP), `agent_engine`, `agents`, `agent_runtime`, `ai`, `reporting`, `ci`, `ui`, `final_audit`, `benchmarking`, `egress_proxy.py` |
| `ai_agent` | AI agent engine and public API |
| `qito` | AI transport, compression and accounting |
| `browser` | Standalone authenticated browser worker |
| `frontend` | Loopback dashboard and recorded-run reader |
| `riftavyr_evolution` | Q-AEE self-improvement engine (Go + Python) |
| `riftavyr_local` | Local helpers |

Outside `src/`: `riftavyr_audit` (verifiers), `riftavyr-burp-extension` (Java), `deploy`, `scripts`, `config`.

## Network design (Docker)

```mermaid
flowchart LR
    S[security-analyzer<br/>no direct internet] -->|target traffic| P[egress-proxy :3128<br/>scope + DNS pinning]
    S -->|OSINT sources| I[intel-egress-proxy :3129<br/>intel-scope.yaml]
    P --> T([authorised target])
    I --> O([crt.sh · CertSpotter · urlscan ...])
    S -.->|agent tools| X[riftavyr-sandbox<br/>network none]
```

## Output and frontend data path

Workspace layout is under [Usage](usage.md#reviewing-a-saved-run). The dashboard reads a projection of orchestrator state (`frontend/projection.py`) that selects display fields, bounds list sizes and sanitises text; the recorded reader gives the same view for a finished run. A disconnected live view never falls back to demo data.

## Source map

| Concern | Start here |
|---|---|
| Settings, workspace | `core/easy_config.py`, `core/workspace.py` |
| Stage graph and contracts | `core/stage_registry.py`, `core/stage_contracts.py` |
| State and recovery | `core/orchestrator.py`, `core/scan_state.py` |
| Scope | `core/scope_engine.py`, `egress_proxy.py` |
| Reports | `reporting/report_builder.py`, `reporting/export_stage.py` |
| Installer | `core/installer/` |
| Independent review | `riftavyr_audit/project_verifier.py`, `runtime_verifier.py` |

All paths are under `src/security_analyzer/` unless stated.

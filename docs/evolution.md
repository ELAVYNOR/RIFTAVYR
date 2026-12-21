# Evolution (Q-AEE)

Q-AEE, the RIFTAVYR Autonomous Evolution Engine in `src/riftavyr_evolution/`, studies verified scan results and proposes improvements. It is **optional**, uses no AI at runtime and writes only under the artifact directory (`QR upgradation`).

## Components

| Part | Detail |
|---|---|
| Go core | Go 1.23+, binaries in `cmd/`: `qaee-baseline`, `qaee-guard`, `qaee-index`, `qaee-loop`; orchestrator and protocol in `internal/` |
| Python worker | Standard library only; `python/` has ingest, evaluation, continuous, learning, memory, reasoning, optimisation, codegen, bridge |
| Contracts | Versioned schemas in `contracts/schemas/`, bridge contract in `contracts/bridge-contract.md` |
| Config | `config/settings.yml` (review mode, executable promotion off), `continuous.json` |
| Operator guide | `docs/OPERATOR.md` inside the package |

## Settings in `config/settings.yaml`

```yaml
riftavyr_evolution:
  enabled: true
  required: false            # true refuses to scan if Evolution cannot start
  autonomy_mode: review      # off | review (proposals only, never auto-applied)
  artifact_dir: "QR upgradation"
  max_cycles_per_day: 24
  max_candidates_per_cycle: 4
```

It starts after `http_probing`, runs in the background and is bounded by disk, CPU and memory caps.

## Reviewing a proposal

1. **Input.** Check run ID, timestamp and analyzer version against the source record.
2. **Evaluation.** Find the benchmark manifest and split; synthetic cases prove regressions, not field performance.
3. **Change.** Confirm candidate and baseline used comparable inputs; record cost and rejected cases.
4. **Decision.** The Python bridge (`python/bridge/analyzer_bridge.py`) checks persisted approval, reviewer and exact artifact hashes; if content changed, the approval is void.

Treat queues, logs, workspaces and reports as private run data.

# Bridge contract

The only link to the main analyzer is `python/bridge/analyzer_bridge.py`, configured by `config/bridge.json`.

| Direction | Command | Format |
|---|---|---|
| analyzer to R-AEE | `pull <target>` | stdout of `scan_command` plus target, one `scan-result-v1` JSON document |
| R-AEE to analyzer | `apply artifacts/active.json` | written to `<analyzer_dir>/raee_artifacts/thresholds.json` |

The analyzer must provide:

1. A command that takes one target and prints only `scan-result-v1` JSON, including `analyzer_version` and stage status.
2. Reading of `raee_artifacts/thresholds.json`: `{"confidence_cutoff": {"*": 0.6}}`. Findings below the cut-off are dropped. A missing file means no cut-off.

Before leaving `review` mode, verify:

- [ ] `status` reports `analyzer_found: true`
- [ ] A pulled scan appears in `state/inbox` and is not rejected in the cycle report
- [ ] A target outside `allowed_targets` is refused
- [ ] Removing `thresholds.json` restores the old analyzer behavior
- [ ] Several cycles of real proposals were reviewed by a person

# Operator guide

```
sudo apt install bubblewrap
go build -o bin/riftavyr-evolution .
go build -o bin/raee-loop ./cmd/raee-loop
./bin/raee-loop lock        # after every intentional change to a protected file
./bin/raee-loop once        # one cycle, report in reports/
./bin/raee-loop forever
./bin/raee-loop approve <id>
./bin/raee-loop stop        # kill switch; "resume" clears it
./bin/raee-loop scorecard
```

`raee-loop once` and `forever` delegate to the adjacent `riftavyr-evolution` binary. The analyzer setup builds both binaries. These delegated cycles use existing evidence only and do not start configured target scans.

## Modes (`config/settings.yml`)
`off` observes only, `review` writes proposals, `auto_low_risk` applies low-risk data changes, `auto_full` applies any change that passes the gate. An invalid file means `off`.

`config/settings.py` is still used by the older orchestrator and its `AUTO_APPLY_VALIDATED_UPGRADES` should stay `False`. The loop reads only `settings.yml`.

The loop audit chain is authenticated with a 32-byte key stored at `state/.audit.key` by default. Keep that key with the state data; if `RAEE_AUDIT_KEY` is set, the same value must be available to verify the chain.

## Grading real scans
Put the known answers in `state/inbox/truth/<target_id>.json` (`ground-truth-v1`). Scans without it are counted but not graded. Real data is never added to the holdout set.
Validate and write one truth document atomically with `python3 python/continuous/submit_truth.py state/inbox <truth.json>`.

## Known limitations
- The corpus is simulated, so the numbers do not describe a real analyzer.
- Offline replay can only test confidence cut-offs. They cannot raise recall, so the gate rejects them. Recall gains need new detection logic in the analyzer.
- Hash locking detects changes; it is not an operating system permission boundary.
- Without bubblewrap the analysis worker runs with resource limits but without filesystem isolation.

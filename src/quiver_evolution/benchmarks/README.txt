Q-AEE Phase 4 synthetic benchmark assets
========================================
synthetic-v1.json is the versioned synthetic fixture manifest. It contains
positive, negative, edge, malformed-input, and false-positive-trap cases.
Each case is preassigned to train or holdout; Phase 4 acceptance is computed
on holdout only. The expected_detection oracle is checked against ground_truth.

thresholds-v1.json contains versioned independent quality gates. A critical
metric cannot be offset by gains in another metric. The Go quality gate also
enforces non-configurable minimum floors, so a permissive file cannot disable
mandatory acceptance conditions. Undefined ratios and insufficient samples
are inconclusive, never treated as zero or success.

Candidate strategy data is interpreted by a closed allowlist. Candidate source
code is never executed by this Phase 4 implementation. Executable-code
experiments remain disabled because no verified OS sandbox is provided.

Metric provenance: runtime_ms and resource_units are deterministic modeled
costs from the synthetic fixture and strategy parameters. The Go scheduler
also records actual end-to-end experiment wall-clock duration_ms. This build
does not claim process CPU-time or peak-RSS measurements; those are reported
as unavailable rather than fabricated.

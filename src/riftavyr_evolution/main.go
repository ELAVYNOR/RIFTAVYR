package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"riftavyr_evolution/internal/runtimepath"
	"strconv"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	command := os.Args[1]
	if command == "-h" || command == "--help" || command == "help" {
		printUsage()
		os.Exit(0)
	}

	fs := flag.NewFlagSet(command, flag.ExitOnError)
	rootFlag := fs.String("root", detectProjectRoot(), "Path to riftavyr_evolution directory")
	pythonFlag := fs.String("python", "python3", "Python 3 executable path")
	strategyFlag := fs.String("strategy", "", "Filter by strategy_id")
	benchmarkFlag := fs.String("benchmark", "", "Filter by benchmark_id")
	envFlag := fs.String("environment", "", "Filter by environment")
	componentFlag := fs.String("component", "", "Filter by component")
	destFlag := fs.String("dest", "", "Destination path for backup")
	srcFlag := fs.String("src", "", "Source backup path for restore")
	candidateIDFlag := fs.String("candidate-id", "", "Exact persisted candidate identifier for Phase 5")
	candidateHashFlag := fs.String("candidate-hash", "", "Expected candidate hash (optional consistency check)")
	proposalIDFlag := fs.String("proposal-id", "", "Hash-bound proposal identifier (also used by proposal inspection)")
	approvedByFlag := fs.String("approved-by", "", "Human approver identity for explicit approval")
	versionFlag := fs.String("version", "", "Target release version for rollback")
	expectedActiveFlag := fs.String("expected-active", "", "Expected current active version for compare-and-swap rollback")
	autoEligibleFlag := fs.Bool("auto-eligible", false, "Explicitly mark this low-risk strategy as eligible for policy-controlled automatic promotion")
	seedFlag := fs.Int("seed", -1, "Deterministic search seed override (>= 0)")
	minSamplesFlag := fs.Int("min-samples", -1, "Minimum evidence sample size override (>= 1)")
	targetFlag := fs.String("target", "", "Target ID filter for history")
	classFlag := fs.String("class", "", "Vulnerability class filter for history")
	queryFlag := fs.String("query", "", "Memory search text for memory-search")
	noScanTargetsFlag := fs.Bool("no-scan-targets", false, "Use only existing evidence during continuous cycles")
	limitFlag := fs.Int("limit", 100, "Maximum history rows")
	_ = fs.Parse(os.Args[2:])

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := map[string]string{
		"strategy":        *strategyFlag,
		"benchmark":       *benchmarkFlag,
		"environment":     *envFlag,
		"component":       *componentFlag,
		"dest":            *destFlag,
		"src":             *srcFlag,
		"candidate_id":    *candidateIDFlag,
		"candidate_hash":  *candidateHashFlag,
		"proposal_id":     *proposalIDFlag,
		"approved_by":     *approvedByFlag,
		"no_scan_targets": strconv.FormatBool(*noScanTargetsFlag),
		"version":         *versionFlag,
		"expected_active": *expectedActiveFlag,
		"auto_eligible":   strconv.FormatBool(*autoEligibleFlag),
	}
	opts["target"], opts["class"], opts["limit"], opts["query"] = *targetFlag, *classFlag, strconv.Itoa(*limitFlag), *queryFlag
	if *seedFlag >= 0 {
		opts["seed"] = strconv.Itoa(*seedFlag)
	}
	if *minSamplesFlag >= 1 {
		opts["min_samples"] = strconv.Itoa(*minSamplesFlag)
	}

	runtimeRoot, rootErr := runtimepath.Root(*rootFlag)
	if rootErr != nil {
		fmt.Fprintln(os.Stderr, rootErr)
		os.Exit(1)
	}
	sourceRoot, rootErr := runtimepath.Source(*rootFlag)
	if rootErr != nil {
		fmt.Fprintln(os.Stderr, rootErr)
		os.Exit(1)
	}
	controller := NewOrchestrator(sourceRoot, *pythonFlag, os.Stderr)
	controller.RuntimeRoot = runtimeRoot
	summary, err := controller.ExecuteUnified(ctx, command, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(summary)
}

func detectProjectRoot() string {
	if envRoot := os.Getenv("RIFTAVYR_EVOLUTION_ROOT"); envRoot != "" {
		return envRoot
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	if _, err := os.Stat(filepath.Join(cwd, "orchestrator.go")); err == nil {
		return cwd
	}
	candidate := filepath.Join(cwd, "src", "riftavyr_evolution")
	if _, err := os.Stat(filepath.Join(candidate, "orchestrator.go")); err == nil {
		return candidate
	}
	return cwd
}

func printUsage() {
	fmt.Println(`RIFTAVYR Autonomous Evolution Engine (Q-AEE) — Standalone CLI

Usage:
  riftavyr-evolution <command> [flags]

Commands:
  version        Print engine version
  run            Execute the complete standalone observe→learn→benchmark→promotion workflow
  profile        Run self-check + full synthetic workflow and capture CPU/memory/I/O/throughput metrics
  self-check     Validate standalone layout, fail-closed settings, SQLite store, and Python worker
  observe-demo   Execute standalone synthetic observations and cross-run telemetry aggregation
  discover       Run weakness discovery, coverage/capability analysis, and deterministic candidate generation
  benchmark      Evaluate pending strategy candidates against versioned local fixtures and mandatory quality gates
  experiment     Alias for benchmark candidate experimentation
  candidates     Query isolated candidate strategy hypotheses and strategy memory
  query          Query persistent observations and classified knowledge records
  backup         Create an integrity-verified SQLite snapshot
  restore        Verify and restore a SQLite snapshot
  proposals      List generated Phase 5 review proposals
  proposal       Inspect one integrity-verified proposal (--proposal-id required)
  release-check  Verify release invariants and write RELEASE_READINESS.txt
  dry-run-promote Preview candidate eligibility and activation without mutation
  approve        Record explicit approval bound to a proposal and candidate hash
  promote        Generate a proposal or promote an approved/auto-eligible candidate
  rollback       Restore a previous immutable strategy snapshot
  ingest         Store analyzer evidence from an inbox (--src dir)
  cycle          Run one closed-loop cycle under the unified lifecycle
  history        Query past evidence (--target, --class, --limit)
  capabilities   List registered component contracts
  scan           Pull an allowlisted analyzer target (--target) and ingest its evidence
  index          Build the Python and Go AST code index and call graph
  reason         Run grounded AI root-cause reasoning over stored evidence
  assess         Assess capabilities and rank improvement opportunities
  plan           Produce a traceable improvement plan
  run            index + reason + assess + plan in one pass
  bench          Run the intelligence benchmarks
  memory-search  Search long-term memory (--query)
  memory-maintain Age and consolidate long-term memory
  evolve         Generate, sandbox-test and record code improvement candidates
  evolve-history List Step 3 code candidates (--query <candidate id>)
  source-map     Show entry points and unused dependencies
  dataset-import Add graded analyzer results to the benchmark dataset (--src <inbox>)
  evaluate       Benchmark a validated code candidate (--candidate-id)
  code-release   Release an improved candidate (--candidate-id, --approved-by)
  code-rollback  Restore the source before the latest release
  releases       List code releases
  monitor        Check live performance and recover from regressions
  continuous     Run one continuous evolution cycle
  watch          Run continuous cycles until stopped
  scorecard      Long-term intelligence measurements

Flags:
  --root <path>        Path to src/riftavyr_evolution (auto-detected by default)
  --python <bin>       Python interpreter (default: python3)
  --strategy <id>      Filter query by strategy_id
  --benchmark <id>     Filter query by benchmark_id
  --environment <env>  Filter query by environment
  --component <name>   Filter query by component
  --query <text>       Memory search text
  --seed <int>         Deterministic search seed override
  --min-samples <int>  Minimum sample size override
  --dest <path>        Backup destination path
  --src <path>         Backup source path for restore
  --candidate-id <id>  Exact Phase 3 candidate identifier
  --candidate-hash <h> Expected candidate content hash
  --proposal-id <id>   Proposal ID for approval or proposal inspection
  --approved-by <id>   Human approver identity
  --auto-eligible      Explicitly mark a low-risk candidate auto-eligible
  --no-scan-targets    Use existing evidence during continuous cycles
  --version <id>       Target release version for rollback
  --expected-active <id> Refuse rollback if active version changed`)
}

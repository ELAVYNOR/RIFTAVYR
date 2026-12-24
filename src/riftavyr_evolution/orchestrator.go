package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	runtimeMetrics "runtime/metrics"
	"strconv"
	"strings"
	"time"

	"riftavyr_evolution/internal/config"
	"riftavyr_evolution/internal/experiments"
	"riftavyr_evolution/internal/observer"
	"riftavyr_evolution/internal/promotion"
	"riftavyr_evolution/internal/protocol"
	"riftavyr_evolution/internal/storage"
)

const EngineVersion = "0.6.0"

// RunSummary is the deterministic structured output produced by the single lifecycle controller.
type RunSummary struct {
	RunID                      string                            `json:"run_id"`
	Version                    string                            `json:"version"`
	Command                    string                            `json:"command"`
	Status                     string                            `json:"status"`
	Degraded                   bool                              `json:"degraded"`
	DegradedReasons            []string                          `json:"degraded_reasons,omitempty"`
	AutoApplyValidatedUpgrades bool                              `json:"auto_apply_validated_upgrades"`
	DBPath                     string                            `json:"db_path"`
	SchemaVersion              int                               `json:"schema_version"`
	WorkerResult               map[string]any                    `json:"worker_result,omitempty"`
	CrossRunSummary            *storage.CrossRunSummary          `json:"cross_run_summary,omitempty"`
	QueryObservations          []storage.ObservationRecord       `json:"query_observations,omitempty"`
	QueryKnowledge             []storage.KnowledgeRecord         `json:"query_knowledge,omitempty"`
	CandidateStrategies        []storage.CandidateStrategyRecord `json:"candidate_strategies,omitempty"`
	StrategyMemory             []storage.StrategyMemoryRecord    `json:"strategy_memory,omitempty"`
	ExperimentReport           *experiments.Report               `json:"experiment_report,omitempty"`
	ExperimentRecords          []storage.ExperimentRecord        `json:"experiment_records,omitempty"`
	QuarantinedRecords         int                               `json:"quarantined_records"`
	BackupPath                 string                            `json:"backup_path,omitempty"`
	PromotionResult            *promotion.Result                 `json:"promotion_result,omitempty"`
	ProposalPaths              []string                          `json:"proposal_paths,omitempty"`
	ProposalContent            string                            `json:"proposal_content,omitempty"`
	SubRuns                    []RunSummary                      `json:"sub_runs,omitempty"`
	ReleaseReportPath          string                            `json:"release_report_path,omitempty"`
	PerformanceReportPath      string                            `json:"performance_report_path,omitempty"`
	DurationMS                 int64                             `json:"duration_ms"`
	HeapAllocBytes             uint64                            `json:"heap_alloc_bytes"`
	HeapSysBytes               uint64                            `json:"heap_sys_bytes"`
	Goroutines                 int                               `json:"goroutines"`
}

// Orchestrator is the ONLY authoritative top-level lifecycle controller for R-AEE.
type Orchestrator struct {
	ProjectRoot string
	RuntimeRoot string
	PythonBin   string
	LogWriter   io.Writer
}

// NewOrchestrator constructs the single top-level lifecycle controller.
func NewOrchestrator(projectRoot, pythonBin string, logWriter io.Writer) *Orchestrator {
	if absoluteRoot, err := filepath.Abs(projectRoot); err == nil {
		projectRoot = absoluteRoot
	}
	if pythonBin == "" {
		pythonBin = "python3"
	}
	if logWriter == nil {
		logWriter = os.Stderr
	}
	return &Orchestrator{
		ProjectRoot: projectRoot,
		RuntimeRoot: projectRoot,
		PythonBin:   pythonBin,
		LogWriter:   logWriter,
	}
}

func (o *Orchestrator) logEvent(runID, component, level, msg string) {
	cleanMsg, _ := storage.SanitizeString(msg)
	entry := map[string]any{
		"ts":        time.Now().UTC().Format(time.RFC3339),
		"run_id":    runID,
		"component": component,
		"level":     level,
		"msg":       cleanMsg,
	}
	raw, _ := json.Marshal(entry)
	_, _ = fmt.Fprintln(o.LogWriter, string(raw))
}

// installationInstructionsPath supports both the documented repository layout
// (INSTALLATION.txt beside src/) and a standalone extracted project archive.
func (o *Orchestrator) installationInstructionsPath() string {
	candidates := []string{
		filepath.Join(o.ProjectRoot, "..", "..", "INSTALLATION.txt"),
		filepath.Join(o.ProjectRoot, "INSTALLATION.txt"),
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return candidates[0]
}

var forbiddenPythonImport = regexp.MustCompile(
	`(?m)^\s*(?:from\s+` + "security" + `_analyzer(?:\.|\s+import\b)|import\s+` +
		"security" + `_analyzer(?:\.|\s|$))`,
)

// VerifyLayout ensures required standalone files exist and no forbidden static sibling imports exist.
func (o *Orchestrator) VerifyLayout() error {
	required := []string{
		filepath.Join(o.ProjectRoot, "orchestrator.go"),
		filepath.Join(o.ProjectRoot, "main.go"),
		o.installationInstructionsPath(),
		filepath.Join(o.ProjectRoot, "config", "settings.py"),
		filepath.Join(o.ProjectRoot, "python", "worker.py"),
		filepath.Join(o.ProjectRoot, "python", "evaluation", "benchmark.py"),
		filepath.Join(o.ProjectRoot, "python", "evaluation", "metrics.py"),
		filepath.Join(o.ProjectRoot, "internal", "experiments", "scheduler.go"),
		filepath.Join(o.ProjectRoot, "internal", "promotion", "manager.go"),
		filepath.Join(o.ProjectRoot, "internal", "observer", "observer.go"),
		filepath.Join(o.ProjectRoot, "contracts", "schemas", "experiment-v1.schema.json"),
		filepath.Join(o.ProjectRoot, "benchmarks", "manifests", "synthetic-v1.json"),
		filepath.Join(o.ProjectRoot, "benchmarks", "manifests", "thresholds-v1.json"),
	}
	for _, p := range required {
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("missing required file %s: %w", p, err)
		}
	}

	forbiddenDuplicate := filepath.Join(o.ProjectRoot, "python", "settings.py")
	if _, err := os.Stat(forbiddenDuplicate); err == nil {
		return fmt.Errorf("forbidden duplicate configuration detected at %s", forbiddenDuplicate)
	}

	forbiddenSibling := "security" + "_" + "analyzer"

	return filepath.Walk(o.ProjectRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".go" && ext != ".py" {
			return nil
		}
		if strings.Contains(filepath.ToSlash(path), "/tests/") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if ext == ".py" && forbiddenPythonImport.Match(raw) {
			return fmt.Errorf("isolation violation: %s statically imports %s", path, forbiddenSibling)
		}
		if ext == ".go" {
			file, parseErr := parser.ParseFile(token.NewFileSet(), path, raw, parser.ImportsOnly)
			if parseErr != nil {
				return fmt.Errorf("parse imports in %s: %w", path, parseErr)
			}
			for _, imported := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(imported.Path.Value)
				if unquoteErr != nil {
					return fmt.Errorf("parse import path in %s: %w", path, unquoteErr)
				}
				for _, segment := range strings.Split(importPath, "/") {
					if segment == forbiddenSibling {
						return fmt.Errorf("isolation violation: %s statically imports %s", path, forbiddenSibling)
					}
				}
			}
		}
		return nil
	})
}

// ExecuteLifecycle runs the requested standalone command under single-controller supervision.
func (o *Orchestrator) ExecuteLifecycle(ctx context.Context, command string, opts map[string]string) (RunSummary, error) {
	startedAt := time.Now()
	runID := newRunID()
	summary := RunSummary{
		RunID:   runID,
		Version: EngineVersion,
		Command: command,
		Status:  "failed",
	}

	if command == "version" {
		summary.Status = "ok"
		summary.DurationMS = time.Since(startedAt).Milliseconds()
		return summary, nil
	}

	// 1. Verify standalone repository layout and isolation boundaries
	if err := o.VerifyLayout(); err != nil {
		o.logEvent(runID, "orchestrator", "ERROR", err.Error())
		return summary, err
	}

	// 2. Load and validate configuration (always fails closed on error)
	cfg := config.Load(ctx, o.ProjectRoot, o.PythonBin)
	summary.AutoApplyValidatedUpgrades = cfg.AutoApplyValidatedUpgrades
	if cfg.ConfigDegraded {
		summary.Degraded = true
		summary.DegradedReasons = append(summary.DegradedReasons, cfg.LoadWarning)
		o.logEvent(runID, "config", "WARN", cfg.LoadWarning)
	}

	dbPath := filepath.Join(o.RuntimeRoot, cfg.StateDir, cfg.DBFilename)
	summary.DBPath = dbPath

	// "profile" runs a clean self-check followed by the complete synthetic
	// lifecycle and captures process-level metrics where the OS exposes them.
	if command == "profile" {
		wallStart := time.Now()
		cpuStart, cpuStartOK := processCPUSeconds()
		readStart, writeStart, ioStartOK := processIOBytes()
		selfCheck, checkErr := o.ExecuteLifecycle(ctx, "self-check", opts)
		if checkErr != nil {
			return summary, fmt.Errorf("profile startup self-check: %w", checkErr)
		}
		run, runErr := o.ExecuteLifecycle(ctx, "run", opts)
		if runErr != nil {
			return summary, fmt.Errorf("profile normal workflow: %w", runErr)
		}
		summary.SubRuns = []RunSummary{selfCheck, run}
		summary.Degraded = selfCheck.Degraded || run.Degraded
		summary.DegradedReasons = append(summary.DegradedReasons, selfCheck.DegradedReasons...)
		summary.DegradedReasons = append(summary.DegradedReasons, run.DegradedReasons...)
		summary.CrossRunSummary = run.CrossRunSummary
		summary.Status = run.Status
		summary.DurationMS = time.Since(wallStart).Milliseconds()
		mem := runtime.MemStats{}
		runtime.ReadMemStats(&mem)
		summary.HeapAllocBytes, summary.HeapSysBytes, summary.Goroutines = mem.HeapAlloc, mem.HeapSys, runtime.NumGoroutine()
		cpuEnd, cpuEndOK := processCPUSeconds()
		readEnd, writeEnd, ioEndOK := processIOBytes()
		rss, peakRSS, rssOK := processRSSBytes()
		evaluations := 0
		for _, child := range run.SubRuns {
			if child.ExperimentReport != nil {
				evaluations += len(child.ExperimentReport.Results)
			}
		}
		throughput := float64(0)
		if summary.DurationMS > 0 {
			throughput = float64(evaluations) / (float64(summary.DurationMS) / 1000.0)
		}
		cpuText, ioText, rssText := "unavailable", "unavailable", "unavailable"
		if cpuStartOK && cpuEndOK {
			cpuText = fmt.Sprintf("%.6f", cpuEnd-cpuStart)
		}
		if ioStartOK && ioEndOK && readEnd >= readStart && writeEnd >= writeStart {
			ioText = fmt.Sprintf("read=%d bytes, write=%d bytes", readEnd-readStart, writeEnd-writeStart)
		}
		if rssOK {
			rssText = fmt.Sprintf("current=%d bytes, peak=%d bytes", rss, peakRSS)
		}
		perfPath := filepath.Join(o.RuntimeRoot, "PERFORMANCE_PROFILE.txt")
		perf := fmt.Sprintf("R-AEE SYNTHETIC WORKFLOW PERFORMANCE PROFILE\nGenerated: %s\nPlatform: %s/%s\nGo: %s\nSelf-check startup duration: %d ms\nEnd-to-end workflow wall time: %d ms\nProcess CPU seconds: %s\nProcess I/O delta: %s\nProcess RSS: %s\nGo heap allocation: %d bytes\nGo heap system: %d bytes\nGoroutines at completion: %d\nCandidate benchmark evaluations: %d\nCandidate evaluations per wall-clock second: %.6f\n\nScope: process CPU/I/O/RSS values cover the Go controller process; Python worker subprocess resource use is not included. I/O/RSS depend on Linux /proc. This is a synthetic local workload, not a production throughput claim.\n",
			time.Now().UTC().Format(time.RFC3339Nano), runtime.GOOS, runtime.GOARCH, runtime.Version(),
			selfCheck.DurationMS, summary.DurationMS, cpuText, ioText, rssText, mem.HeapAlloc, mem.HeapSys,
			runtime.NumGoroutine(), evaluations, throughput)
		if err := os.WriteFile(perfPath, []byte(perf), 0o600); err != nil {
			return summary, fmt.Errorf("write performance profile: %w", err)
		}
		summary.PerformanceReportPath = perfPath
		summary.WorkerResult = map[string]any{
			"self_check_startup_ms":            selfCheck.DurationMS,
			"workflow_wall_ms":                 summary.DurationMS,
			"process_cpu_seconds":              cpuText,
			"process_io":                       ioText,
			"process_rss":                      rssText,
			"candidate_evaluations":            evaluations,
			"candidate_evaluations_per_second": throughput,
		}
		return summary, nil
	}

	// "run" is the normal standalone workflow. Each bounded sub-operation is
	// invoked through this same authoritative controller and closes its store
	// before the next operation begins.
	if command == "run" {
		for _, step := range []string{"observe-demo", "discover"} {
			child, childErr := o.ExecuteLifecycle(ctx, step, opts)
			summary.SubRuns = append(summary.SubRuns, child)
			if child.Degraded {
				summary.Degraded = true
				summary.DegradedReasons = append(summary.DegradedReasons, child.DegradedReasons...)
			}
			if childErr != nil {
				return summary, fmt.Errorf("normal run step %s: %w", step, childErr)
			}
		}
		discovery := summary.SubRuns[1]
		summary.CrossRunSummary = discovery.CrossRunSummary
		if len(discovery.CandidateStrategies) == 0 {
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, "learning pipeline abstained or produced no candidate; no benchmark or promotion was appropriate")
			summary.Status = "degraded"
			summary.DurationMS = time.Since(startedAt).Milliseconds()
			memStats := runtime.MemStats{}
			runtime.ReadMemStats(&memStats)
			summary.HeapAllocBytes, summary.HeapSysBytes, summary.Goroutines = memStats.HeapAlloc, memStats.HeapSys, runtime.NumGoroutine()
			return summary, nil
		}
		benchmark, benchmarkErr := o.ExecuteLifecycle(ctx, "benchmark", opts)
		summary.SubRuns = append(summary.SubRuns, benchmark)
		if benchmark.Degraded {
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, benchmark.DegradedReasons...)
		}
		if benchmarkErr != nil {
			return summary, fmt.Errorf("normal run benchmark: %w", benchmarkErr)
		}
		candidates, candidateErr := o.ExecuteLifecycle(ctx, "candidates", opts)
		summary.SubRuns = append(summary.SubRuns, candidates)
		if candidates.Degraded {
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, candidates.DegradedReasons...)
		}
		if candidateErr != nil {
			return summary, fmt.Errorf("normal run candidate query: %w", candidateErr)
		}
		passed := make(map[string]bool)
		for _, rec := range benchmark.ExperimentRecords {
			if rec.Decision == "passed" {
				passed[rec.CandidateID] = true
			}
		}
		promotedOrProposed := 0
		for _, candidate := range candidates.CandidateStrategies {
			if !passed[candidate.CandidateID] {
				continue
			}
			childOpts := map[string]string{
				"candidate_id":   candidate.CandidateID,
				"candidate_hash": candidate.CandidateHash,
				"auto_eligible":  strconv.FormatBool(cfg.AutoApplyValidatedUpgrades && candidate.RiskClassification == "low"),
			}
			child, childErr := o.ExecuteLifecycle(ctx, "promote", childOpts)
			summary.SubRuns = append(summary.SubRuns, child)
			if childErr != nil {
				return summary, fmt.Errorf("normal run promotion decision for %s: %w", candidate.CandidateID, childErr)
			}
			if child.PromotionResult != nil && (child.PromotionResult.Promoted || child.PromotionResult.ProposalPath != "") {
				promotedOrProposed++
			} else if child.PromotionResult != nil && !child.PromotionResult.Eligible {
				summary.Degraded = true
				summary.DegradedReasons = append(summary.DegradedReasons,
					fmt.Sprintf("candidate %s was rejected by promotion policy: %s", candidate.CandidateID, strings.Join(child.PromotionResult.Reasons, "; ")))
			}
		}
		if promotedOrProposed == 0 {
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, "no candidate passed the mandatory benchmark gate; no promotion or proposal was created")
		}
		summary.Status = "ok"
		if summary.Degraded {
			summary.Status = "degraded"
		}
		summary.DurationMS = time.Since(startedAt).Milliseconds()
		memStats := runtime.MemStats{}
		runtime.ReadMemStats(&memStats)
		summary.HeapAllocBytes, summary.HeapSysBytes, summary.Goroutines = memStats.HeapAlloc, memStats.HeapSys, runtime.NumGoroutine()
		return summary, nil
	}

	if command == "restore" {
		srcPath := opts["src"]
		if srcPath == "" {
			return summary, errors.New("restore requires --src backup path")
		}
		if err := storage.Restore(ctx, srcPath, dbPath); err != nil {
			o.logEvent(runID, "storage", "ERROR", err.Error())
			return summary, err
		}
		o.logEvent(runID, "storage", "INFO", fmt.Sprintf("restored database from %s", srcPath))
	}

	// 3. Open SQLite persistence store and apply versioned migrations (up to v4)
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		o.logEvent(runID, "storage", "ERROR", err.Error())
		return summary, err
	}
	defer store.Close()

	if err := store.VerifyIntegrity(ctx); err != nil {
		o.logEvent(runID, "storage", "ERROR", err.Error())
		return summary, err
	}
	promotionManager, promotionErr := promotion.New(o.RuntimeRoot)
	if promotionErr != nil {
		return summary, promotionErr
	}
	if promotionErr = promotionManager.Recover(ctx); promotionErr != nil {
		o.logEvent(runID, "promotion", "ERROR", promotionErr.Error())
		return summary, fmt.Errorf("promotion recovery: %w", promotionErr)
	}

	schemaVer, err := store.SchemaVersion(ctx)
	if err != nil {
		return summary, err
	}
	summary.SchemaVersion = schemaVer

	cfgBytes, _ := json.Marshal(cfg)
	configHash := storage.ComputeSHA256(cfgBytes)
	if err := store.RecordRunStart(ctx, runID, command, configHash); err != nil {
		return summary, err
	}

	obs := observer.New(store, runID, runtime.GOOS)
	workerScript := filepath.Join(o.ProjectRoot, "python", "worker.py")
	workerTimeout := time.Duration(cfg.WorkerTimeoutSeconds) * time.Second

	// 4. Execute command workflow
	switch command {
	case "self-check":
		start := time.Now()
		req := protocol.Request{
			Version:   protocol.Version,
			RequestID: runID + "-hc",
			Operation: "health_check",
			Payload:   map[string]any{"db_path": dbPath, "schema_version": schemaVer},
		}
		resp, wErr := protocol.Execute(ctx, o.PythonBin, workerScript, o.ProjectRoot, req, workerTimeout, cfg.MaxProtocolMessageBytes)
		dur := time.Since(start)
		if wErr != nil || resp.Status != "ok" {
			reason := fmt.Sprintf("python analytical worker degraded: %v", wErr)
			if resp.Error != nil {
				reason = fmt.Sprintf("python worker error [%s]: %s", resp.Error.Code, resp.Error.Message)
			}
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, reason)
			o.logEvent(runID, "worker", "WARN", reason)
			_, _, _ = obs.RecordEvent(ctx, "python_worker", "health_check", "degraded", dur, []byte("health_check"), []byte(reason), "", "", runID+":hc", map[string]any{"reason": reason})
			_ = store.RecordRunFinish(ctx, runID, "degraded", true)
			summary.Status = "degraded"
			return summary, nil
		}
		summary.WorkerResult = resp.Result
		_, _, _ = obs.RecordEvent(ctx, "python_worker", "health_check", "success", dur, []byte("health_check"), []byte("ok"), "", "", runID+":hc", resp.Result)

	case "observe-demo":
		_, _, err1 := obs.RecordEvent(
			ctx, "scheduler", "synthetic_probe_baseline", "success", 12*time.Millisecond,
			[]byte("fixture:v1:alpha"), []byte("matched:14/15"),
			"strat_baseline_v1", "bench_synthetic_v1", runID+":probe_ok",
			map[string]any{"fixture": "synthetic_alpha", "tier": "raw_observation"},
		)
		if err1 != nil {
			return summary, err1
		}

		_, _, err2 := obs.RecordEvent(
			ctx, "scheduler", "synthetic_probe_timeout_edge", "failed", 50*time.Millisecond,
			[]byte("fixture:v1:edge_timeout"), []byte("timeout_exceeded"),
			"strat_aggressive_v1", "bench_synthetic_v1", runID+":probe_fail",
			map[string]any{"fixture": "synthetic_edge", "failure_class": "timeout"},
		)
		if err2 != nil {
			return summary, err2
		}
		// Deterministic controlled fixtures provide a useful sample for a first
		// standalone run. These are observations of local synthetic work only.
		for i := 0; i < 8; i++ {
			status := "success"
			failureClass := ""
			output := []byte("fixture_completed")
			if i%2 == 1 {
				status = "failed"
				failureClass = "timeout"
				output = []byte("timeout_exceeded")
			}
			key := fmt.Sprintf("%s:fixture:%02d", runID, i)
			_, _, recordErr := obs.RecordEvent(ctx, "scheduler", "controlled_fixture_timeout", status,
				time.Duration(40+i*15)*time.Millisecond, []byte(fmt.Sprintf("synthetic-input-%02d", i)), output,
				"strat_baseline_v1", "bench_synthetic_v1", key,
				map[string]any{"fixture": "phase6_local_synthetic", "failure_class": failureClass, "fixture_index": i})
			if recordErr != nil {
				return summary, recordErr
			}
		}

		req := protocol.Request{
			Version:   protocol.Version,
			RequestID: runID + "-analyze",
			Operation: "analyze_observations",
			Payload: map[string]any{
				"db_path": dbPath,
				"run_id":  runID,
			},
		}
		start := time.Now()
		resp, wErr := protocol.Execute(ctx, o.PythonBin, workerScript, o.ProjectRoot, req, workerTimeout, cfg.MaxProtocolMessageBytes)
		dur := time.Since(start)

		if wErr != nil || resp.Status != "ok" {
			reason := fmt.Sprintf("analytical worker unavailable; continuing in Go-only degraded mode: %v", wErr)
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, reason)
			o.logEvent(runID, "worker", "WARN", reason)
			_, _, _ = obs.RecordEvent(ctx, "python_worker", "analyze_observations", "degraded", dur, []byte(dbPath), []byte(reason), "", "", runID+":analyze_deg", map[string]any{"degraded": true})
		} else {
			summary.WorkerResult = resp.Result
			_, _, _ = obs.RecordEvent(ctx, "python_worker", "analyze_observations", "success", dur, []byte(dbPath), []byte("analyzed"), "", "", runID+":analyze_ok", resp.Result)
		}

	case "discover":
		seed := cfg.DefaultSearchSeed
		if rawSeed, ok := opts["seed"]; ok && rawSeed != "" {
			if parsedSeed, convErr := strconv.Atoi(rawSeed); convErr == nil && parsedSeed >= 0 {
				seed = parsedSeed
			}
		}
		minSamples := cfg.MinEvidenceSampleSize
		if rawMin, ok := opts["min_samples"]; ok && rawMin != "" {
			if parsedMin, convErr := strconv.Atoi(rawMin); convErr == nil && parsedMin >= 1 {
				minSamples = parsedMin
			}
		}

		req := protocol.Request{
			Version:   protocol.Version,
			RequestID: runID + "-discover",
			Operation: "discover_and_generate",
			Payload: map[string]any{
				"db_path":                  dbPath,
				"seed":                     seed,
				"min_evidence_sample_size": minSamples,
				"max_candidates_per_run":   cfg.MaxCandidatesPerRun,
				"max_search_evaluations":   cfg.MaxSearchEvaluations,
				"max_strategy_parameters":  cfg.MaxStrategyParameters,
				"holdout_split_percent":    cfg.HoldoutSplitPercent,
			},
		}
		start := time.Now()
		resp, wErr := protocol.Execute(ctx, o.PythonBin, workerScript, o.ProjectRoot, req, workerTimeout, cfg.MaxProtocolMessageBytes)
		dur := time.Since(start)

		if wErr != nil || resp.Status != "ok" {
			reason := fmt.Sprintf("discovery worker error: %v", wErr)
			if resp.Error != nil {
				reason = fmt.Sprintf("discovery worker error [%s]: %s", resp.Error.Code, resp.Error.Message)
			}
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, reason)
			o.logEvent(runID, "discovery", "WARN", reason)
			_, _, _ = obs.RecordEvent(ctx, "python_worker", "discover_and_generate", "degraded", dur, []byte(dbPath), []byte(reason), "", "", runID+":disc_deg", map[string]any{"reason": reason})
			break
		}

		summary.WorkerResult = resp.Result
		if err := persistDiscoveryOutput(ctx, store, runID, resp.Result); err != nil {
			o.logEvent(runID, "storage", "ERROR", err.Error())
			return summary, err
		}

		cands, q1, _ := store.QueryCandidateStrategies(ctx, "", cfg.MaxCandidatesPerRun)
		mems, q2, _ := store.QueryStrategyMemory(ctx, "")
		summary.CandidateStrategies = cands
		summary.StrategyMemory = mems
		summary.QuarantinedRecords = q1 + q2

		_, _, _ = obs.RecordEvent(
			ctx, "python_worker", "discover_and_generate", "success", dur,
			[]byte(dbPath), []byte(fmt.Sprintf("candidates=%d", len(cands))),
			"", "", runID+":disc_ok",
			map[string]any{"abstained": resp.Result["abstained"], "candidates_stored": len(cands)},
		)

	case "benchmark", "experiment":
		candidateRows, quarantined, queryErr := store.QueryCandidateStrategies(ctx, opts["strategy"], cfg.MaxCandidatesPerRun)
		if queryErr != nil {
			return summary, queryErr
		}
		summary.QuarantinedRecords += quarantined
		if len(candidateRows) == 0 {
			return summary, errors.New("no candidate strategies are available; run discover first")
		}
		candidates := make([]experiments.Candidate, 0, len(candidateRows))
		for _, row := range candidateRows {
			candidates = append(candidates, experiments.Candidate{
				CandidateID: row.CandidateID, CandidateHash: row.CandidateHash, StrategyID: row.StrategyID,
				Version: row.Version, TemplateName: row.TemplateName, Parameters: row.Parameters,
				Prerequisites: row.Prerequisites, IntendedScope: row.IntendedScope,
				RiskClassification: row.RiskClassification,
				SearchSeed:         row.SearchSeed, SearchParams: row.SearchParams,
			})
		}
		scheduler, schedulerErr := experiments.New(experiments.Config{
			ProjectRoot:     o.ProjectRoot,
			WorkspaceRoot:   filepath.Join(o.RuntimeRoot, "workspaces", "experiments"),
			PythonBin:       o.PythonBin,
			WorkerScript:    workerScript,
			ManifestPath:    filepath.Join(o.ProjectRoot, "benchmarks", "manifests", "synthetic-v1.json"),
			ThresholdsPath:  filepath.Join(o.ProjectRoot, "benchmarks", "manifests", "thresholds-v1.json"),
			MaxConcurrency:  cfg.MaxConcurrentWorkers,
			WorkerTimeout:   workerTimeout,
			MaxMessageBytes: cfg.MaxProtocolMessageBytes,
			MinimumSamples:  cfg.MinEvidenceSampleSize,
		})
		if schedulerErr != nil {
			return summary, schedulerErr
		}
		experimentReport, runErr := scheduler.Run(ctx, runID, candidates)
		if runErr != nil {
			return summary, runErr
		}
		summary.ExperimentReport = &experimentReport
		for _, result := range experimentReport.Results {
			decision := result.Gate.Decision
			if decision == "" {
				decision = "inconclusive"
			}
			status := "passed"
			if decision == "rejected" {
				status = "rejected"
			}
			if decision == "inconclusive" {
				status = "inconclusive"
			}
			benchmarkHash := result.Candidate.BenchmarkHash
			if benchmarkHash == "" {
				benchmarkHash = experimentReport.BenchmarkHash
			}
			reportJSON, marshalErr := json.Marshal(result)
			if marshalErr != nil {
				return summary, marshalErr
			}
			candidatePrefix := result.CandidateHash
			if len(candidatePrefix) > 16 {
				candidatePrefix = candidatePrefix[:16]
			}
			experimentID := fmt.Sprintf("exp_%s_%s", candidatePrefix, runID)
			record := storage.ExperimentRecord{
				ID: experimentID, RunID: runID, CandidateID: result.CandidateID,
				CandidateHash: result.CandidateHash, BenchmarkID: experimentReport.BenchmarkID,
				BenchmarkHash: benchmarkHash, Status: status,
				Decision: decision, ReportJSON: string(reportJSON),
			}
			if _, err := store.InsertExperimentRecord(ctx, &record); err != nil {
				return summary, err
			}
			reasons := strings.Join(result.Gate.Reasons, "; ")
			if reasons == "" {
				reasons = "all mandatory benchmark gates passed"
			}
			knowledgeTier := storage.TierVerifiedBenchmarkFact
			if decision == "inconclusive" {
				knowledgeTier = storage.TierHypothesis
			}
			knowledge := storage.KnowledgeRecord{
				ID: experimentID + "_knowledge", Tier: knowledgeTier,
				StrategyID: result.StrategyID, BenchmarkID: experimentReport.BenchmarkID,
				Environment: runtime.GOOS + "/" + runtime.GOARCH, Component: "phase4_quality_gate",
				Summary:          fmt.Sprintf("Candidate %s: %s. %s", result.CandidateID, decision, reasons),
				NegativeEvidence: !result.Gate.Passed,
				Confidence:       0.0, SampleSize: result.Candidate.Metrics.SampleCount,
				DedupKey: experimentID + "_knowledge",
				Provenance: map[string]any{
					"experiment_id": experimentID, "candidate_hash": result.CandidateHash,
					"benchmark_hash":       benchmarkHash,
					"thresholds_version":   result.Gate.ThresholdsVersion,
					"baseline_metrics":     result.Baseline.Metrics,
					"candidate_metrics":    result.Candidate.Metrics,
					"quality_gate_reasons": result.Gate.Reasons,
					"execution_model":      result.Candidate.ExecutionModel,
				},
			}
			if err := store.UpsertKnowledgeRecord(ctx, &knowledge); err != nil {
				return summary, err
			}
			_, _, _ = obs.RecordEvent(ctx, "experiments", "candidate_benchmark", status, time.Duration(result.DurationMS)*time.Millisecond,
				[]byte(result.CandidateHash), []byte(decision), result.CandidateID, experimentReport.BenchmarkID,
				experimentID, map[string]any{"decision": decision, "reasons": result.Gate.Reasons, "workspace": result.Workspace})
		}
		if experimentReport.Inconclusive > 0 {
			summary.Degraded = true
			summary.DegradedReasons = append(summary.DegradedReasons, fmt.Sprintf("%d benchmark experiment(s) were incomplete or inconclusive", experimentReport.Inconclusive))
		}
		experimentRecords, quarantinedExperiments, queryExpErr := store.QueryExperimentRecords(ctx, len(experimentReport.Results))
		if queryExpErr != nil {
			return summary, queryExpErr
		}
		summary.ExperimentRecords = experimentRecords
		summary.QuarantinedRecords += quarantinedExperiments

	case "candidates":
		cands, q1, err := store.QueryCandidateStrategies(ctx, opts["strategy"], cfg.MaxCandidatesPerRun)
		if err != nil {
			return summary, err
		}
		mems, q2, err := store.QueryStrategyMemory(ctx, opts["strategy"])
		if err != nil {
			return summary, err
		}
		summary.CandidateStrategies = cands
		summary.StrategyMemory = mems
		summary.QuarantinedRecords = q1 + q2

	case "query":
		filter := storage.QueryFilter{
			StrategyID:  opts["strategy"],
			BenchmarkID: opts["benchmark"],
			Environment: opts["environment"],
			Component:   opts["component"],
			Since:       opts["since"],
			Until:       opts["until"],
			Limit:       100,
		}
		obsRows, q1, err := store.QueryObservations(ctx, filter)
		if err != nil {
			return summary, err
		}
		knowRows, q2, err := store.QueryKnowledge(ctx, filter)
		if err != nil {
			return summary, err
		}
		summary.QueryObservations = obsRows
		summary.QueryKnowledge = knowRows
		summary.QuarantinedRecords = q1 + q2

	case "proposals":
		paths, listErr := promotionManager.ListProposals()
		if listErr != nil {
			return summary, listErr
		}
		summary.ProposalPaths = paths

	case "proposal":
		proposalID := opts["proposal_id"]
		if proposalID == "" {
			return summary, errors.New("proposal requires --proposal-id")
		}
		content, readErr := promotionManager.ReadProposal(proposalID)
		if readErr != nil {
			return summary, readErr
		}
		summary.ProposalContent = content

	case "release-check":
		if err := store.VerifyIntegrity(ctx); err != nil {
			return summary, fmt.Errorf("release check database integrity: %w", err)
		}
		if err := promotionManager.VerifyAudit(); err != nil {
			return summary, fmt.Errorf("release check promotion audit: %w", err)
		}
		if _, err := os.Stat(o.installationInstructionsPath()); err != nil {
			return summary, fmt.Errorf("release check installation instructions: %w", err)
		}
		if _, err := os.Stat(workerScript); err != nil {
			return summary, fmt.Errorf("release check Python worker: %w", err)
		}
		healthReq := protocol.Request{Version: protocol.Version, RequestID: runID + "-release-health", Operation: "health_check", Payload: map[string]any{}}
		healthResp, healthErr := protocol.Execute(ctx, o.PythonBin, workerScript, o.ProjectRoot, healthReq, workerTimeout, cfg.MaxProtocolMessageBytes)
		if healthErr != nil {
			return summary, fmt.Errorf("release check Python worker health failed: %w", healthErr)
		}
		if healthResp.Status != "ok" {
			return summary, fmt.Errorf("release check Python worker returned status %q", healthResp.Status)
		}
		mem := runtime.MemStats{}
		runtime.ReadMemStats(&mem)
		profileStatus := "NOT RUN"
		if _, profileErr := os.Stat(filepath.Join(o.RuntimeRoot, "PERFORMANCE_PROFILE.txt")); profileErr == nil {
			profileStatus = "PRESENT"
		}
		reportPath := filepath.Join(o.RuntimeRoot, "RELEASE_READINESS.txt")
		report := fmt.Sprintf("RIFTAVYR AUTONOMOUS EVOLUTION ENGINE — RELEASE READINESS\nVersion: %s\nGenerated: %s\nPlatform: %s/%s\nGo: %s\nPython executable: %s\nDatabase integrity: PASS\nPromotion audit chain: PASS\nInstallation instructions: PRESENT\nPython worker protocol health: PASS\nPerformance profile artifact: %s\nApproval policy default: fail-closed; effective auto-apply=%t\nHeap allocation at check: %d bytes\nHeap system memory: %d bytes\nGoroutines: %d\n\nLimitations: This command does not claim that the full test suite passed. The optional synthetic profile measures the Go controller process only; Python worker resource consumption and production workload generalization are not claimed. Executable-code promotion remains disabled unless a separately verified sandbox is implemented.\nAnalyzer integration: verified scan evidence can be ingested through the explicit bridge. Delegated continuous cycles use existing evidence only; target scans remain an explicit allowlisted action.\n",
			EngineVersion, time.Now().UTC().Format(time.RFC3339Nano), runtime.GOOS, runtime.GOARCH, runtime.Version(), o.PythonBin, profileStatus, cfg.AutoApplyValidatedUpgrades, mem.HeapAlloc, mem.HeapSys, runtime.NumGoroutine())
		if err := os.WriteFile(reportPath, []byte(report), 0o600); err != nil {
			return summary, fmt.Errorf("write release-readiness report: %w", err)
		}
		summary.ReleaseReportPath = reportPath

	case "approve", "promote", "dry-run-promote", "rollback":
		candidateID := opts["candidate_id"]
		if command != "rollback" && candidateID == "" {
			return summary, errors.New("promotion command requires --candidate-id")
		}
		var candidateRow *storage.CandidateStrategyRecord
		if command != "rollback" {
			rows, quarantined, queryErr := store.QueryCandidateStrategies(ctx, "", 0)
			if queryErr != nil {
				return summary, queryErr
			}
			summary.QuarantinedRecords += quarantined
			for i := range rows {
				if rows[i].CandidateID == candidateID {
					if candidateRow != nil {
						return summary, errors.New("candidate ID is not unique")
					}
					candidateRow = &rows[i]
				}
			}
			if candidateRow == nil {
				return summary, fmt.Errorf("candidate %q not found or failed integrity verification", candidateID)
			}
			if opts["candidate_hash"] != "" && opts["candidate_hash"] != candidateRow.CandidateHash {
				return summary, errors.New("supplied candidate hash does not match persisted candidate")
			}
		}
		if command == "rollback" {
			active, activeErr := promotionManager.Active()
			if activeErr != nil {
				return summary, activeErr
			}
			expected := opts["expected_active"]
			if expected == "" && active != nil {
				expected = active.VersionID
			}
			target, rollbackErr := promotionManager.Rollback(ctx, opts["version"], expected)
			if rollbackErr != nil {
				return summary, rollbackErr
			}
			summary.PromotionResult = &promotion.Result{Promoted: true, Active: target, VersionID: target.VersionID}
			break
		}
		candidate := experiments.Candidate{
			CandidateID: candidateRow.CandidateID, CandidateHash: candidateRow.CandidateHash,
			StrategyID: candidateRow.StrategyID, Version: candidateRow.Version, TemplateName: candidateRow.TemplateName,
			Parameters: candidateRow.Parameters, Prerequisites: candidateRow.Prerequisites,
			IntendedScope: candidateRow.IntendedScope, RiskClassification: candidateRow.RiskClassification,
			SearchSeed: candidateRow.SearchSeed, SearchParams: candidateRow.SearchParams,
		}
		candidateBytes, marshalErr := json.Marshal(candidate)
		if marshalErr != nil {
			return summary, marshalErr
		}
		records, quarantinedExperiments, expErr := store.QueryExperimentRecords(ctx, 0)
		if expErr != nil {
			return summary, expErr
		}
		summary.QuarantinedRecords += quarantinedExperiments
		var evidence *experiments.Result
		evidenceRecordID := ""
		for i := range records {
			if records[i].CandidateID != candidateRow.CandidateID || records[i].CandidateHash != candidateRow.CandidateHash || records[i].Decision != "passed" {
				continue
			}
			var parsed experiments.Result
			if json.Unmarshal([]byte(records[i].ReportJSON), &parsed) != nil {
				continue
			}
			if parsed.Gate.Passed && parsed.Gate.Decision == "passed" && parsed.CandidateHash == candidateRow.CandidateHash {
				evidence = &parsed
				evidenceRecordID = records[i].ID
			}
		}
		if evidence == nil {
			return summary, errors.New("candidate has no integrity-verified, passing Phase 4 experiment; promotion denied")
		}
		evBytes, marshalErr := json.Marshal(evidence)
		if marshalErr != nil {
			return summary, marshalErr
		}
		var ev promotion.ExperimentEvidence
		if err := json.Unmarshal(evBytes, &ev); err != nil {
			return summary, err
		}
		proposed := []string{fmt.Sprintf("Activate validated declarative strategy %s (%s) with parameters %v", candidateRow.StrategyID, candidateRow.Version, candidateRow.Parameters)}
		artifact := promotion.Candidate{
			ID: candidateRow.CandidateID, Hash: candidateRow.CandidateHash, Artifact: candidateBytes,
			Kind: promotion.KindStrategy, StrategyID: candidateRow.StrategyID, RiskClassification: candidateRow.RiskClassification, Version: candidateRow.Version,
			Problem:         "A measurable weakness was identified by Phase 3 and evaluated against the controlled Phase 4 benchmark.",
			ProposedChanges: proposed, AffectedFiles: []string{"versioned strategy snapshot (not existing analyzer source)"},
			EvidenceProvenance: map[string]any{"run_id": candidateRow.RunID, "candidate_record_hash": candidateRow.RecordHash, "experiment_id": evidenceRecordID, "benchmark_id": ev.Candidate.BenchmarkID, "benchmark_hash": ev.Candidate.BenchmarkHash},
			Eligible:           true, AutoEligible: opts["auto_eligible"] == "true",
		}
		req := promotion.Request{Candidate: artifact, Evidence: ev, AutoApply: cfg.AutoApplyValidatedUpgrades && artifact.AutoEligible, DryRun: command == "dry-run-promote"}
		req.HealthCheck = func(checkCtx context.Context) error {
			active, checkErr := promotionManager.Active()
			if checkErr != nil {
				return checkErr
			}
			if active == nil || active.CandidateHash != artifact.Hash {
				return errors.New("active pointer health check mismatch")
			}
			return nil
		}
		if command == "approve" {
			approver := opts["approved_by"]
			proposalID := opts["proposal_id"]
			if proposalID == "" || approver == "" {
				return summary, errors.New("approve requires --proposal-id and --approved-by")
			}
			approval, approveErr := promotionManager.Approve(ctx, proposalID, artifact, approver)
			if approveErr != nil {
				return summary, approveErr
			}
			summary.WorkerResult = map[string]any{"approval": approval, "status": "approved_for_exact_candidate_hash"}
			break
		}
		if proposalID := opts["proposal_id"]; proposalID != "" {
			approval, loadErr := promotionManager.LoadApproval(proposalID)
			if loadErr != nil {
				return summary, loadErr
			}
			req.Approval = approval
		}
		result, promoteErr := promotionManager.Promote(ctx, req)
		if promoteErr != nil {
			return summary, promoteErr
		}
		summary.PromotionResult = &result

	case "restore":
		// Restore was completed before opening this store. Reaching this point
		// means the replacement database has also opened and passed integrity_check.
		if err := store.VerifyIntegrity(ctx); err != nil {
			return summary, fmt.Errorf("post-restore integrity verification: %w", err)
		}
		if _, _, err := obs.RecordEvent(ctx, "storage", "sqlite_restore", "success", time.Millisecond,
			[]byte(opts["src"]), []byte(dbPath), "", "", runID+":restore",
			map[string]any{"restored_from": opts["src"], "integrity_verified": true}); err != nil {
			return summary, fmt.Errorf("record verified restore event: %w", err)
		}

	case "backup":
		destPath := opts["dest"]
		if destPath == "" {
			destPath = filepath.Join(o.RuntimeRoot, cfg.BackupDir, fmt.Sprintf("r_aee_backup_%s.db", time.Now().UTC().Format("20060102T150405Z")))
		}
		if err := store.Backup(ctx, destPath); err != nil {
			return summary, err
		}
		summary.BackupPath = destPath
		_, _, _ = obs.RecordEvent(ctx, "storage", "sqlite_backup", "success", time.Millisecond, []byte(dbPath), []byte(destPath), "", "", runID+":backup", map[string]any{"backup_path": destPath})

	default:
		return summary, fmt.Errorf("unknown command %q", command)
	}

	// 5. Enforce retention budgets & collect cross-run persistent summary
	if _, retentionErr := store.EnforceResourceRetention(ctx, cfg.RawObservationRetentionDays, cfg.MaxRawObservationsRetained, cfg.MaxDBSizeMB); retentionErr != nil {
		summary.Degraded = true
		summary.DegradedReasons = append(summary.DegradedReasons, retentionErr.Error())
		o.logEvent(runID, "storage", "WARN", retentionErr.Error())
	}
	crossSummary, err := store.GetCrossRunSummary(ctx)
	if err == nil {
		summary.CrossRunSummary = &crossSummary
	}

	finalStatus := "ok"
	if summary.Degraded {
		finalStatus = "degraded"
	}
	if err := store.RecordRunFinish(ctx, runID, finalStatus, summary.Degraded); err != nil {
		return summary, fmt.Errorf("persist run completion: %w", err)
	}
	summary.Status = finalStatus
	summary.DurationMS = time.Since(startedAt).Milliseconds()
	memStats := runtime.MemStats{}
	runtime.ReadMemStats(&memStats)
	summary.HeapAllocBytes = memStats.HeapAlloc
	summary.HeapSysBytes = memStats.HeapSys
	summary.Goroutines = runtime.NumGoroutine()
	o.logEvent(runID, "orchestrator", "INFO", fmt.Sprintf("completed command=%s status=%s auto_apply=%t", command, finalStatus, cfg.AutoApplyValidatedUpgrades))
	return summary, nil
}

func persistDiscoveryOutput(ctx context.Context, store *storage.Store, runID string, result map[string]any) error {
	if rawMem, ok := result["strategy_memory"]; ok && rawMem != nil {
		encoded, err := json.Marshal(rawMem)
		if err != nil {
			return err
		}
		var memRecords []storage.StrategyMemoryRecord
		if err := json.Unmarshal(encoded, &memRecords); err != nil {
			return err
		}
		for i := range memRecords {
			if err := store.UpsertStrategyMemory(ctx, &memRecords[i]); err != nil {
				return err
			}
		}
	}

	if rawCands, ok := result["candidates"]; ok && rawCands != nil {
		encoded, err := json.Marshal(rawCands)
		if err != nil {
			return err
		}
		var candRecords []storage.CandidateStrategyRecord
		if err := json.Unmarshal(encoded, &candRecords); err != nil {
			return err
		}
		for i := range candRecords {
			candRecords[i].RunID = runID
			if _, err := store.InsertCandidateStrategy(ctx, &candRecords[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func newRunID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("run_%s_%s", time.Now().UTC().Format("20060102T150405"), hex.EncodeToString(b[:]))
}

// processCPUSeconds reads Go's process CPU accounting metric when supported.
func processCPUSeconds() (float64, bool) {
	samples := []runtimeMetrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	runtimeMetrics.Read(samples)
	if samples[0].Value.Kind() != runtimeMetrics.KindFloat64 {
		return 0, false
	}
	return samples[0].Value.Float64(), true
}

// processIOBytes returns actual process read/write bytes on Linux.
func processIOBytes() (uint64, uint64, bool) {
	raw, err := os.ReadFile("/proc/self/io")
	if err != nil {
		return 0, 0, false
	}
	var readBytes, writeBytes uint64
	foundRead, foundWrite := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		value, parseErr := strconv.ParseUint(fields[1], 10, 64)
		if parseErr != nil {
			continue
		}
		switch strings.TrimSuffix(fields[0], ":") {
		case "read_bytes":
			readBytes, foundRead = value, true
		case "write_bytes":
			writeBytes, foundWrite = value, true
		}
	}
	return readBytes, writeBytes, foundRead && foundWrite
}

// processRSSBytes returns current and high-water RSS values on Linux.
func processRSSBytes() (uint64, uint64, bool) {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0, false
	}
	var current, peak uint64
	foundCurrent, foundPeak := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[2] != "kB" {
			continue
		}
		value, parseErr := strconv.ParseUint(fields[1], 10, 64)
		if parseErr != nil {
			continue
		}
		switch strings.TrimSuffix(fields[0], ":") {
		case "VmRSS":
			current, foundCurrent = value*1024, true
		case "VmHWM":
			peak, foundPeak = value*1024, true
		}
	}
	return current, peak, foundCurrent && foundPeak
}

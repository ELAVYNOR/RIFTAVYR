package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"riftavyr_evolution/internal/config"
	"riftavyr_evolution/internal/loop"
	"riftavyr_evolution/internal/storage"
)

const maxBundleBytes = 64 << 20

type evidenceBundle struct {
	Contract   string              `json:"contract"`
	Executions []storage.Execution `json:"executions"`
	Hypotheses []bundleHypothesis  `json:"hypotheses"`
	Rejected   []componentError    `json:"rejected"`
}

type bundleHypothesis = storage.HypothesisRecord

type componentError struct {
	File    string `json:"file"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Capability declares the contract of one registered component.
type Capability struct {
	Command string `json:"command"`
	Input   string `json:"input"`
	Output  string `json:"output"`
}

var capabilityRegistry = []Capability{
	{"ingest", "scan-result-v1 inbox", "executions, evidence, root causes, hypotheses"},
	{"cycle", "benchmark corpus and graded inbox", "cycle report and gated decision"},
	{"history", "target and class filters", "indexed past evidence"},
	{"scan", "allowlisted --target via analyzer bridge", "pulled analyzer evidence ingested into memory"},
	{"index", "repository tree", "Python and Go AST index, call graph, disconnected code"},
	{"reason", "stored root causes and memory", "grounded AI root-cause analyses"},
	{"assess", "code index and analyses", "capability status and ranked opportunities"},
	{"plan", "assessment and analyses", "traceable improvement plan"},
	{"run", "unified database", "index, reasoning, assessment and plan in one pass"},
	{"bench", "benchmark corpus", "intelligence benchmark report"},
	{"memory-search", "--query", "ranked long-term memories"},
	{"memory-maintain", "memory database", "aged and consolidated memories"},
	{"evolve", "improvement plan and source index", "validated or rejected code candidates in workspaces"},
	{"evolve-history", "--query candidate id (optional)", "candidate history and evidence"},
	{"source-map", "repository tree", "entry points and unused dependencies"},
	{"dataset-import", "graded analyzer inbox (--src)", "versioned real benchmark dataset"},
	{"evaluate", "--candidate-id", "statistical original-versus-candidate report"},
	{"code-release", "--candidate-id and --approved-by", "journaled release with health check"},
	{"code-rollback", "--version release id (optional)", "verified restore of the previous source"},
	{"releases", "release history", "releases and component versions"},
	{"monitor", "live code and datasets", "regression check and automatic recovery"},
	{"continuous", "config/continuous.json", "one full continuous evolution cycle"},
	{"watch", "config/continuous.json", "repeated cycles until stopped"},
	{"scorecard", "recorded history", "long-term intelligence measurements"},
}

// ExecuteUnified is the single entry point: unified commands run here, the rest keep their existing path.
func (o *Orchestrator) ExecuteUnified(ctx context.Context, command string, opts map[string]string) (summary RunSummary, err error) {
	switch command {
	case "capabilities":
		return RunSummary{Version: EngineVersion, Command: command, Status: "ok",
			WorkerResult: map[string]any{"capabilities": capabilityRegistry}}, nil
	case "ingest", "cycle", "history", "scan", "index", "reason", "assess", "plan", "run", "bench", "memory-search", "memory-maintain", "evolve", "evolve-history", "source-map",
		"dataset-import", "evaluate", "code-release", "code-rollback", "releases", "monitor", "continuous", "scorecard":
	case "watch":
		return o.watch(ctx, opts)
	default:
		return o.ExecuteLifecycle(ctx, command, opts)
	}

	started := time.Now()
	runID := newRunID()
	summary = RunSummary{RunID: runID, Version: EngineVersion, Command: command, Status: "failed"}
	if err = o.VerifyLayout(); err != nil {
		return summary, err
	}
	cfg := config.Load(ctx, o.ProjectRoot, o.PythonBin)
	if cfg.ConfigDegraded {
		summary.Degraded = true
		summary.DegradedReasons = append(summary.DegradedReasons, cfg.LoadWarning)
	}
	stateDir := filepath.Join(o.RuntimeRoot, cfg.StateDir)
	if err = os.MkdirAll(stateDir, 0o700); err != nil {
		return summary, err
	}
	lock, err := os.OpenFile(filepath.Join(stateDir, "unified.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return summary, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return summary, errors.New("another unified execution is running")
	}

	summary.DBPath = filepath.Join(stateDir, cfg.DBFilename)
	store, err := storage.Open(ctx, summary.DBPath)
	if err != nil {
		return summary, err
	}
	defer store.Close()
	if err = store.VerifyIntegrity(ctx); err != nil {
		return summary, err
	}
	if err = store.EnsureEvidenceSchema(ctx); err != nil {
		return summary, err
	}
	recovered, err := store.RecoverInterrupted(ctx)
	if err != nil {
		return summary, err
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return summary, err
	}
	if err = store.RecordRunStart(ctx, runID, command, storage.ComputeSHA256(encoded)); err != nil {
		return summary, err
	}
	for _, state := range []string{"initialized", "running"} {
		if err = store.RecordLifecycle(ctx, runID, state, command); err != nil {
			return summary, err
		}
	}
	defer func() {
		state, detail := "completed", command
		if err != nil {
			state, detail = "failed", err.Error()
			summary.Status = "failed"
		}
		done := context.WithoutCancel(ctx)
		err = errors.Join(err,
			store.RecordRunFinish(done, runID, state, summary.Degraded),
			store.RecordLifecycle(done, runID, state, detail))
		summary.DurationMS = time.Since(started).Milliseconds()
	}()

	switch command {
	case "ingest":
		summary.WorkerResult, err = o.ingest(ctx, store, runID, opts["src"], time.Duration(cfg.WorkerTimeoutSeconds)*time.Second*4)
	case "scan":
		summary.WorkerResult, err = o.scan(ctx, store, runID, opts["target"], time.Hour+time.Minute)
	case "index", "reason", "assess", "plan", "run", "bench", "memory-search", "memory-maintain":
		summary.WorkerResult, err = o.runIntelligence(ctx, store, runID, command, opts["query"], time.Duration(cfg.WorkerTimeoutSeconds)*time.Second*40)
	case "evolve", "evolve-history", "source-map":
		summary.WorkerResult, err = o.evolution(ctx, store, runID, command, opts["query"], "state/KILL", 6*time.Hour)
	case "dataset-import", "evaluate", "code-release", "code-rollback", "releases", "monitor", "continuous", "scorecard":
		summary.WorkerResult, err = o.step4(ctx, store, runID, command, opts)
	case "cycle":
		var engine *loop.Engine
		if engine, err = loop.NewWithRuntimeRoot(o.ProjectRoot, o.RuntimeRoot); err == nil {
			var report string
			if report, err = engine.RunCycle(ctx); err == nil {
				summary.WorkerResult = map[string]any{"report": report}
			}
		}
	case "history":
		limit, _ := strconv.Atoi(opts["limit"])
		var history []storage.EvidenceHistory
		if history, err = store.QueryEvidenceHistory(ctx, opts["target"], opts["class"], limit); err == nil {
			summary.WorkerResult = map[string]any{"history": history}
		}
	}
	if err != nil {
		return summary, err
	}
	if summary.WorkerResult != nil {
		summary.WorkerResult["recovered_runs"] = recovered
	}
	summary.Status = "ok"
	if summary.Degraded {
		summary.Status = "degraded"
	}
	return summary, nil
}

func (o *Orchestrator) readBundle(ctx context.Context, inbox string, timeout time.Duration) (*evidenceBundle, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.PythonBin, "-B",
		filepath.Join(o.ProjectRoot, "python", "ingest", "evidence_pipeline.py"),
		"--root", o.ProjectRoot, "--inbox", inbox)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		message, _ := storage.SanitizeString(stderr.String())
		return nil, fmt.Errorf("evidence pipeline: %w: %.500s", err, message)
	}
	if len(out) > maxBundleBytes {
		return nil, errors.New("evidence bundle exceeds size limit")
	}
	var bundle evidenceBundle
	decoder := json.NewDecoder(bytes.NewReader(out))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return nil, fmt.Errorf("evidence bundle: %w", err)
	}
	if bundle.Contract != "evidence-bundle-v1" {
		return nil, fmt.Errorf("unsupported evidence contract %q", bundle.Contract)
	}
	return &bundle, nil
}

func (o *Orchestrator) ingest(ctx context.Context, store *storage.Store, runID, inbox string, timeout time.Duration) (map[string]any, error) {
	if inbox == "" {
		inbox = filepath.Join(o.RuntimeRoot, "state", "inbox")
	}
	inbox, err := filepath.Abs(inbox)
	if err != nil {
		return nil, err
	}
	bundle, err := o.readBundle(ctx, inbox, timeout)
	if err != nil {
		return nil, err
	}
	added := 0
	for i := range bundle.Executions {
		execution := &bundle.Executions[i]
		for j := range execution.RootCauses {
			cause := &execution.RootCauses[j]
			cause.RunID = runID
			if err := store.RecordRootCause(ctx, cause); err != nil {
				return nil, err
			}
		}
		inserted, err := store.SaveExecution(ctx, runID, execution)
		if err != nil {
			return nil, err
		}
		if inserted {
			added++
		}
	}
	closed, err := store.FailedHypothesisIDs(ctx)
	if err != nil {
		return nil, err
	}
	closedSet := make(map[string]bool, len(closed))
	for _, id := range closed {
		closedSet[id] = true
	}
	skipped := 0
	for i := range bundle.Hypotheses {
		if closedSet[bundle.Hypotheses[i].HypothesisID] {
			skipped++
			continue
		}
		bundle.Hypotheses[i].RunID = runID
		if err := store.UpsertHypothesis(ctx, &bundle.Hypotheses[i]); err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"executions_seen": len(bundle.Executions), "executions_added": added,
		"hypotheses": len(bundle.Hypotheses) - skipped, "hypotheses_skipped_closed": skipped, "rejected": bundle.Rejected,
	}, nil
}

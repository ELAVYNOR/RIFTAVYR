package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"

	"riftavyr_evolution/internal/intelligence"
	"riftavyr_evolution/internal/storage"
)

func (o *Orchestrator) runIntelligence(ctx context.Context, store *storage.Store, runID, command, query string, timeout time.Duration) (map[string]any, error) {
	failed, err := store.FailedHypothesisIDs(ctx)
	if err != nil {
		return nil, err
	}
	runner := intelligence.Runner{Root: o.ProjectRoot, PythonBin: o.PythonBin}
	if command == "index" || command == "run" || command == "reason" || command == "assess" || command == "plan" {
		if err := runner.BuildIndex(ctx); err != nil {
			return nil, fmt.Errorf("code index build: %w", err)
		}
	}
	result, err := runner.Run(ctx, command, store.DBPath(), query, failed, timeout)
	if err != nil {
		return nil, err
	}
	if id := result.PlanID(); id != "" {
		if err := store.RecordLifecycle(ctx, runID, "plan_recorded", id); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (o *Orchestrator) scan(ctx context.Context, store *storage.Store, runID, target string, timeout time.Duration) (map[string]any, error) {
	if target == "" {
		return nil, fmt.Errorf("scan requires --target")
	}
	pullCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(pullCtx, o.PythonBin, "-B", filepath.Join(o.ProjectRoot, "python", "bridge", "analyzer_bridge.py"), "pull", target).Output()
	if err != nil {
		return nil, fmt.Errorf("analyzer bridge: %w", err)
	}
	var pulled struct {
		ExitCode   int              `json:"exit_code"`
		Inbox      string           `json:"inbox"`
		Executions []map[string]any `json:"executions"`
	}
	if err := json.Unmarshal(out, &pulled); err != nil {
		return nil, fmt.Errorf("analyzer bridge output: %w", err)
	}
	result, err := o.ingest(ctx, store, runID, pulled.Inbox, timeout)
	if err != nil {
		return nil, err
	}
	result["analyzer_exit_code"] = pulled.ExitCode
	result["provenance_records"] = len(pulled.Executions)
	return result, nil
}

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
	"strings"
	"time"

	"riftavyr_evolution/internal/killswitch"
	"riftavyr_evolution/internal/loop"
	"riftavyr_evolution/internal/storage"
)

type continuousSettings struct {
	IntervalSeconds int  `json:"interval_seconds"`
	ScanTargets     bool `json:"scan_targets"`
}

func (o *Orchestrator) continuousSettings() (continuousSettings, error) {
	var settings continuousSettings
	data, err := os.ReadFile(filepath.Join(o.ProjectRoot, "config", "continuous.json"))
	if err != nil {
		return settings, err
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return settings, err
	}
	if settings.IntervalSeconds < 60 {
		return settings, errors.New("interval_seconds must be at least 60")
	}
	return settings, nil
}

func (o *Orchestrator) watch(ctx context.Context, opts map[string]string) (RunSummary, error) {
	ctx, stop := killswitch.Context(ctx, filepath.Join(o.RuntimeRoot, "state", "KILL"))
	defer stop()
	last := RunSummary{Version: EngineVersion, Command: "watch", Status: "ok"}
	for {
		settings, err := o.continuousSettings()
		if err != nil {
			return last, err
		}
		if ctx.Err() != nil {
			return last, nil
		}
		summary, err := o.ExecuteUnified(ctx, "continuous", opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "continuous cycle:", err)
		}
		last.WorkerResult = summary.WorkerResult
		select {
		case <-ctx.Done():
			return last, nil
		case <-time.After(time.Duration(settings.IntervalSeconds) * time.Second):
		}
	}
}

func (o *Orchestrator) scanAllowlisted(ctx context.Context, store *storage.Store, runID string) (string, []string) {
	var bridge struct {
		AnalyzerDir string   `json:"analyzer_dir"`
		EvidenceDir string   `json:"evidence_dir"`
		Targets     []string `json:"allowed_targets"`
	}
	data, err := os.ReadFile(filepath.Join(o.ProjectRoot, "config", "bridge.json"))
	if err == nil {
		err = json.Unmarshal(data, &bridge)
	}
	if err != nil {
		return "", []string{err.Error()}
	}
	inbox, failures := "", []string{}
	for _, target := range bridge.Targets {
		if _, err := o.scan(ctx, store, runID, target, time.Hour+time.Minute); err != nil {
			failures = append(failures, target+": "+err.Error())
			continue
		}
		inbox = filepath.Join(o.ProjectRoot, bridge.AnalyzerDir, bridge.EvidenceDir, "state", "inbox")
	}
	return inbox, failures
}

func (o *Orchestrator) step4(ctx context.Context, store *storage.Store, runID, command string, opts map[string]string) (map[string]any, error) {
	kill := filepath.Join(o.RuntimeRoot, "state", "KILL")
	if command != "code-rollback" {
		if killswitch.Engaged(kill) {
			return nil, errors.New("kill switch engaged")
		}
		var stop context.CancelFunc
		ctx, stop = killswitch.Context(ctx, kill)
		defer stop()
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Hour)
	defer cancel()

	switch command {
	case "evaluate", "code-release", "monitor", "continuous":
		binary := filepath.Join(o.RuntimeRoot, "bin", "raee-guard")
		if err := os.MkdirAll(filepath.Dir(binary), 0o700); err != nil {
			return nil, err
		}
		build := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/raee-guard")
		build.Dir = o.ProjectRoot
		if out, err := build.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("build raee-guard: %w: %.300s", err, out)
		}
	}
	inbox := opts["src"]
	extra := map[string]any{}
	if command == "continuous" {
		settings, err := o.continuousSettings()
		if err != nil {
			return nil, err
		}
		if settings.ScanTargets && opts["no_scan_targets"] != "true" {
			scanned, failures := o.scanAllowlisted(ctx, store, runID)
			extra["scan_failures"] = failures
			if scanned != "" {
				inbox = scanned
			}
		}
		engine, err := loop.NewWithRuntimeRoot(o.ProjectRoot, o.RuntimeRoot)
		if err == nil {
			extra["threshold_cycle"], err = engine.RunCycle(ctx)
		}
		if err != nil {
			extra["threshold_cycle_error"] = err.Error()
		}
	}
	failed, err := store.FailedHypothesisIDs(ctx)
	if err != nil {
		return nil, err
	}
	if failed == nil {
		failed = []string{}
	}
	encoded, err := json.Marshal(failed)
	if err != nil {
		return nil, err
	}
	args := []string{"-B", filepath.Join(o.ProjectRoot, "python", "step4_cli.py"), command,
		"--root", o.ProjectRoot, "--db", store.DBPath(), "--failed", string(encoded),
		"--candidate", opts["candidate_id"], "--approver", opts["approved_by"],
		"--release", opts["version"], "--inbox", inbox}
	cmd := exec.CommandContext(ctx, o.PythonBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("step4 %s: %w: %.500s", command, err, strings.TrimSpace(stderr.String()))
	}
	var result map[string]any
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("step4 output: %w", err)
	}
	for key, value := range extra {
		result[key] = value
	}
	if err := store.RecordLifecycle(ctx, runID, "step4_recorded", command); err != nil {
		return nil, err
	}
	if result["status"] == "failed" {
		return nil, fmt.Errorf("continuous cycle failed: %v", result["error"])
	}
	return result, nil
}

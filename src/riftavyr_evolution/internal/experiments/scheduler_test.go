package experiments

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func ptr(v float64) *float64 { return &v }

func TestQualityGateRejectsFalsePositiveRegression(t *testing.T) {
	dir := t.TempDir()
	workerPath := filepath.Join(dir, "worker.py")
	if err := os.WriteFile(workerPath, []byte("# test worker"), 0600); err != nil {
		t.Fatal(err)
	}
	thresholdsPath := filepath.Join(dir, "thresholds.json")
	raw := `{"thresholds_version":"test-v1","minimum_holdout_samples":8,"minimum_precision":0.9,"minimum_recall":0.75,"maximum_false_positive_rate":0.05,"minimum_coverage":0.95,"minimum_evidence_quality":0.8,"minimum_reliability":0.95,"maximum_precision_regression":0,"maximum_recall_regression":0.05,"maximum_false_positive_rate_increase":0,"require_candidate_hash_match":true,"require_complete_evaluation":true,"require_reproducible_metrics":true}`
	if err := os.WriteFile(thresholdsPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{ProjectRoot: dir, WorkspaceRoot: dir, PythonBin: "python3", WorkerScript: workerPath,
		ManifestPath: "manifest.json", ThresholdsPath: thresholdsPath, MaxConcurrency: 1, WorkerTimeout: 1,
		MaxMessageBytes: 4096, MinimumSamples: 8})
	if err != nil {
		t.Fatal(err)
	}
	base := Evaluation{BenchmarkHash: "bench", CandidateHash: "base", CandidateArtifactHash: "base-artifact", Metrics: Metrics{
		SampleCount: 10, CompletedCount: 10, Precision: ptr(1), Recall: ptr(.8), FalsePositiveRate: ptr(0),
		Coverage: ptr(1), EvidenceQuality: ptr(.9), Reliability: ptr(1),
	}}
	candidate := base
	candidate.CandidateHash = "candidate"
	candidate.CandidateArtifactHash = "candidate-artifact"
	candidate.Metrics.FalsePositiveRate = ptr(.1)
	repeat := candidate
	gate := s.qualityGate(base, candidate, repeat, "candidate")
	if gate.Passed || gate.Decision != "rejected" {
		t.Fatalf("expected hard rejection, got %+v", gate)
	}
}

func TestQualityGateMarksZeroDenominatorInconclusive(t *testing.T) {
	dir := t.TempDir()
	workerPath := filepath.Join(dir, "worker.py")
	if err := os.WriteFile(workerPath, []byte("# test worker"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "thresholds.json")
	raw := `{"thresholds_version":"test-v1","minimum_holdout_samples":8,"minimum_precision":0.9,"minimum_recall":0.75,"maximum_false_positive_rate":0.05,"minimum_coverage":0.95,"minimum_evidence_quality":0.8,"minimum_reliability":0.95,"maximum_precision_regression":0,"maximum_recall_regression":0.05,"maximum_false_positive_rate_increase":0,"require_candidate_hash_match":true,"require_complete_evaluation":true,"require_reproducible_metrics":true}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{ProjectRoot: dir, WorkspaceRoot: dir, PythonBin: "python3", WorkerScript: workerPath, ManifestPath: "manifest.json", ThresholdsPath: path, MaxConcurrency: 1, WorkerTimeout: 1, MaxMessageBytes: 4096, MinimumSamples: 8})
	if err != nil {
		t.Fatal(err)
	}
	m := Metrics{SampleCount: 10, CompletedCount: 10, Precision: nil, Recall: ptr(.8), FalsePositiveRate: ptr(0), Coverage: ptr(1), EvidenceQuality: ptr(.9), Reliability: ptr(1)}
	base := Evaluation{BenchmarkHash: "b", CandidateHash: "a", CandidateArtifactHash: "a", Metrics: m}
	cand := Evaluation{BenchmarkHash: "b", CandidateHash: "c", CandidateArtifactHash: "c", Metrics: m}
	g := s.qualityGate(base, cand, cand, "c")
	if g.Decision != "inconclusive" || g.Passed {
		t.Fatalf("expected inconclusive, got %+v", g)
	}
}

func TestWorkspaceResumeRequiresMatchingHashAndBenchmark(t *testing.T) {
	dir := t.TempDir()
	candidate := Candidate{CandidateID: "cand-1", CandidateHash: "candidate-hash", StrategyID: "strat-1"}
	manifest := []byte(`{"benchmark_id":"bench","version":"1.0.0","seed":1,"cases":[]}`)
	manifestHash := sha256.Sum256(manifest)
	manifestHashHex := hex.EncodeToString(manifestHash[:])
	thresholdsHash := "thresholds-hash"
	workerHash := "worker-hash"
	cacheMaterial := strings.Join([]string{candidate.CandidateHash, manifestHashHex, thresholdsHash, workerHash, runtime.GOOS, runtime.GOARCH, runtime.Version()}, ":")
	cacheSum := sha256.Sum256([]byte(cacheMaterial))
	workspace := filepath.Join(dir, hex.EncodeToString(cacheSum[:]))
	if err := os.MkdirAll(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	eval := Evaluation{BenchmarkHash: manifestHashHex}
	result := Result{CandidateID: candidate.CandidateID, CandidateHash: candidate.CandidateHash, StrategyID: candidate.StrategyID,
		ThresholdsHash: thresholdsHash, WorkerImplementationHash: workerHash,
		Baseline: eval, Candidate: eval, Repeat: eval, Gate: Gate{Decision: "passed", Passed: true}}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "experiment-result.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if err := os.WriteFile(filepath.Join(workspace, "experiment-result.json.sha256"), []byte(hex.EncodeToString(sum[:])), 0400); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadCachedResult(workspace, candidate, manifestHashHex, thresholdsHash, workerHash); !ok {
		t.Fatal("expected valid completed experiment to be resumable")
	}
	if _, ok := loadCachedResult(workspace, candidate, "different-benchmark", thresholdsHash, workerHash); ok {
		t.Fatal("cache must not cross benchmark versions")
	}
	if err := os.WriteFile(filepath.Join(workspace, "experiment-result.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadCachedResult(workspace, candidate, manifestHashHex, thresholdsHash, workerHash); ok {
		t.Fatal("tampered cache must be rejected")
	}
}

func TestSchedulerWorkerTimeoutIsInconclusive(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(`{"benchmark_id":"bench","version":"1.0.0","seed":1,"cases":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	thresholdsPath := filepath.Join(dir, "thresholds.json")
	raw := `{"thresholds_version":"test-v1","minimum_holdout_samples":8,"minimum_precision":0.9,"minimum_recall":0.75,"maximum_false_positive_rate":0.05,"minimum_coverage":0.95,"minimum_evidence_quality":0.8,"minimum_reliability":0.95,"maximum_precision_regression":0,"maximum_recall_regression":0.05,"maximum_false_positive_rate_increase":0,"require_candidate_hash_match":true,"require_complete_evaluation":true,"require_reproducible_metrics":true}`
	if err := os.WriteFile(thresholdsPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	worker := filepath.Join(dir, "worker.py")
	if err := os.WriteFile(worker, []byte("import time\ntime.sleep(2)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{ProjectRoot: dir, WorkspaceRoot: filepath.Join(dir, "workspaces"), PythonBin: "python3",
		WorkerScript: worker, ManifestPath: manifestPath, ThresholdsPath: thresholdsPath, MaxConcurrency: 1,
		WorkerTimeout: 20 * time.Millisecond, MaxMessageBytes: 4096, MinimumSamples: 8})
	if err != nil {
		t.Fatal(err)
	}
	report, err := s.Run(context.Background(), "run-timeout", []Candidate{{CandidateID: "cand", CandidateHash: "a", StrategyID: "s"}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Inconclusive != 1 || report.Completed != 0 {
		t.Fatalf("expected inconclusive timeout, got %+v", report)
	}
}

func TestQualityThresholdConfigurationCannotWeakenMandatoryFloors(t *testing.T) {
	dir := t.TempDir()
	workerPath := filepath.Join(dir, "worker.py")
	if err := os.WriteFile(workerPath, []byte("# test worker"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "thresholds.json")
	raw := `{"thresholds_version":"test-v1","minimum_holdout_samples":8,"minimum_precision":0,"minimum_recall":0,"maximum_false_positive_rate":1,"minimum_coverage":0,"minimum_evidence_quality":0,"minimum_reliability":0,"maximum_precision_regression":1,"maximum_recall_regression":1,"maximum_false_positive_rate_increase":1,"require_candidate_hash_match":true,"require_complete_evaluation":true,"require_reproducible_metrics":true}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := New(Config{ProjectRoot: dir, WorkspaceRoot: dir, PythonBin: "python3", WorkerScript: workerPath, ManifestPath: "manifest.json",
		ThresholdsPath: path, MaxConcurrency: 1, WorkerTimeout: time.Second, MaxMessageBytes: 4096, MinimumSamples: 8})
	if err == nil {
		t.Fatal("permissive threshold configuration must not weaken built-in quality floors")
	}
}

func candidateHashForTest(t *testing.T, c Candidate) string {
	t.Helper()
	prereqs := append([]string(nil), c.Prerequisites...)
	sort.Strings(prereqs)
	canonical := map[string]any{
		"strategy_id": c.StrategyID, "version": c.Version, "template_name": c.TemplateName,
		"parameters": c.Parameters, "prerequisites": prereqs, "intended_scope": c.IntendedScope,
		"risk_classification": c.RiskClassification,
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestSchedulerEndToEndEvaluatesPhase3CandidateAndResumes(t *testing.T) {
	projectRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	candidate := Candidate{
		CandidateID: "cand_phase4_integration", StrategyID: "strat_adaptive_timeout_v1", Version: "1.0.0",
		TemplateName:  "adaptive_timeout_backoff",
		Parameters:    map[string]any{"timeout_multiplier": 2.5, "max_retries": 2, "backoff_base_ms": 100},
		Prerequisites: []string{"python_worker_ready"}, IntendedScope: "scheduler:timeout_resilience",
		RiskClassification: "low",
		SearchSeed:         42, SearchParams: map[string]any{"algorithm": "ucb1_grid", "budget": 12},
	}
	candidate.CandidateHash = candidateHashForTest(t, candidate)
	workspace := t.TempDir()
	s, err := New(Config{
		ProjectRoot: projectRoot, WorkspaceRoot: workspace, PythonBin: "python3",
		WorkerScript:   filepath.Join(projectRoot, "python", "worker.py"),
		ManifestPath:   filepath.Join(projectRoot, "benchmarks", "manifests", "synthetic-v1.json"),
		ThresholdsPath: filepath.Join(projectRoot, "benchmarks", "manifests", "thresholds-v1.json"),
		MaxConcurrency: 2, WorkerTimeout: 10 * time.Second, MaxMessageBytes: 1 << 20, MinimumSamples: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Run(context.Background(), "run-integration-1", []Candidate{candidate})
	if err != nil {
		t.Fatal(err)
	}
	if first.Passed != 1 || first.Completed != 1 || first.Results[0].Gate.Decision != "passed" {
		t.Fatalf("expected Phase 3 candidate to pass Phase 4: %+v", first)
	}
	if first.Results[0].Candidate.Metrics.Recall == nil || *first.Results[0].Candidate.Metrics.Recall != 1 {
		t.Fatalf("unexpected candidate recall: %+v", first.Results[0].Candidate.Metrics)
	}
	if first.Results[0].Candidate.PythonVersion == "" || first.Results[0].CandidateSearchSeed != 42 {
		t.Fatalf("experiment did not preserve Python version and Phase 3 search seed: %+v", first.Results[0])
	}
	if !strings.HasPrefix(first.Results[0].Workspace, workspace) {
		t.Fatalf("candidate workspace escaped the isolated workspace root: %s", first.Results[0].Workspace)
	}
	candidatePath := filepath.Join(first.Results[0].Workspace, "candidate.json")
	candidateInfo, statErr := os.Stat(candidatePath)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if candidateInfo.Mode().Perm() != 0o400 {
		t.Fatalf("candidate artifact permissions are not read-only: %o", candidateInfo.Mode().Perm())
	}
	second, err := s.Run(context.Background(), "run-integration-2", []Candidate{candidate})
	if err != nil {
		t.Fatal(err)
	}
	if second.Results[0].Workspace != first.Results[0].Workspace {
		t.Fatalf("expected completed experiment workspace to be reused: %s != %s", second.Results[0].Workspace, first.Results[0].Workspace)
	}
	if second.Results[0].Gate.Decision != "passed" {
		t.Fatalf("resumed result lost decision: %+v", second.Results[0].Gate)
	}
}

func TestExecutableCandidateCodeIsExplicitlyDisabled(t *testing.T) {
	if PlatformSandboxAvailable() {
		t.Fatal("executable candidate code must remain disabled without a verified sandbox")
	}
}

func TestSchedulerWorkerCrashIsInconclusive(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(`{"benchmark_id":"bench","version":"1.0.0","seed":1,"cases":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	thresholdsPath := filepath.Join(dir, "thresholds.json")
	raw := `{"thresholds_version":"test-v1","minimum_holdout_samples":8,"minimum_precision":0.9,"minimum_recall":0.75,"maximum_false_positive_rate":0.05,"minimum_coverage":0.95,"minimum_evidence_quality":0.8,"minimum_reliability":0.95,"maximum_precision_regression":0,"maximum_recall_regression":0.05,"maximum_false_positive_rate_increase":0,"require_candidate_hash_match":true,"require_complete_evaluation":true,"require_reproducible_metrics":true}`
	if err := os.WriteFile(thresholdsPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	worker := filepath.Join(dir, "worker.py")
	if err := os.WriteFile(worker, []byte("import sys\\nsys.exit(17)\\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{ProjectRoot: dir, WorkspaceRoot: filepath.Join(dir, "workspaces"), PythonBin: "python3",
		WorkerScript: worker, ManifestPath: manifestPath, ThresholdsPath: thresholdsPath, MaxConcurrency: 1,
		WorkerTimeout: time.Second, MaxMessageBytes: 4096, MinimumSamples: 8})
	if err != nil {
		t.Fatal(err)
	}
	report, err := s.Run(context.Background(), "run-crash", []Candidate{{CandidateID: "cand", CandidateHash: "b", StrategyID: "s"}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Inconclusive != 1 || report.Completed != 0 {
		t.Fatalf("expected crashed worker to be inconclusive: %+v", report)
	}
}

func TestSchedulerCancellationProducesInconclusiveRecord(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "manifest.json")
	_ = os.WriteFile(manifest, []byte(`{"benchmark_id":"bench","version":"1.0.0","seed":1,"cases":[]}`), 0600)
	thresholds := filepath.Join(dir, "thresholds.json")
	raw := `{"thresholds_version":"test-v1","minimum_holdout_samples":8,"minimum_precision":0.9,"minimum_recall":0.75,"maximum_false_positive_rate":0.05,"minimum_coverage":0.95,"minimum_evidence_quality":0.8,"minimum_reliability":0.95,"maximum_precision_regression":0,"maximum_recall_regression":0.05,"maximum_false_positive_rate_increase":0,"require_candidate_hash_match":true,"require_complete_evaluation":true,"require_reproducible_metrics":true}`
	_ = os.WriteFile(thresholds, []byte(raw), 0600)
	worker := filepath.Join(dir, "worker.py")
	_ = os.WriteFile(worker, []byte("import time\\ntime.sleep(2)\\n"), 0600)
	s, err := New(Config{ProjectRoot: dir, WorkspaceRoot: filepath.Join(dir, "workspaces"), PythonBin: "python3",
		WorkerScript: worker, ManifestPath: manifest, ThresholdsPath: thresholds, MaxConcurrency: 1,
		WorkerTimeout: time.Second, MaxMessageBytes: 4096, MinimumSamples: 8})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report, err := s.Run(ctx, "run-cancel", []Candidate{{CandidateID: "cand", CandidateHash: "c", StrategyID: "s"}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Inconclusive != 1 || report.Completed != 0 {
		t.Fatalf("cancellation must remain inconclusive: %+v", report)
	}
}

func TestThresholdsRejectUnboundedPrecisionRegression(t *testing.T) {
	dir := t.TempDir()
	worker := filepath.Join(dir, "worker.py")
	if err := os.WriteFile(worker, []byte("# trusted worker"), 0600); err != nil {
		t.Fatal(err)
	}
	thresholdsPath := filepath.Join(dir, "thresholds.json")
	raw := `{"thresholds_version":"test-v1","minimum_holdout_samples":8,"minimum_precision":0.9,"minimum_recall":0.75,"maximum_false_positive_rate":0.05,"minimum_coverage":0.95,"minimum_evidence_quality":0.8,"minimum_reliability":0.95,"maximum_precision_regression":0.5,"maximum_recall_regression":0.05,"maximum_false_positive_rate_increase":0,"require_candidate_hash_match":true,"require_complete_evaluation":true,"require_reproducible_metrics":true}`
	if err := os.WriteFile(thresholdsPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := New(Config{
		ProjectRoot: dir, WorkspaceRoot: filepath.Join(dir, "workspaces"), PythonBin: "python3",
		WorkerScript: worker, ManifestPath: filepath.Join(dir, "benchmark.json"),
		ThresholdsPath: thresholdsPath, MaxConcurrency: 1, WorkerTimeout: time.Second,
		MaxMessageBytes: 4096, MinimumSamples: 8,
	})
	if err == nil {
		t.Fatal("precision regression threshold must not be configurable above the mandatory zero-regression floor")
	}
}

func TestPrepareWorkspaceRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(root, strings.Repeat("a", 64))
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := prepareWorkspace(root, strings.Repeat("a", 64)); err == nil {
		t.Fatal("workspace symlink must be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "candidate.json")); !os.IsNotExist(err) {
		t.Fatal("workspace validation unexpectedly touched the symlink target")
	}
}

func TestQualityGateRejectsRepeatFromDifferentBenchmark(t *testing.T) {
	s := &Scheduler{thresholds: thresholds{
		Version: "test-v1", MinimumHoldoutSamples: 8, MinimumPrecision: 0.9,
		MinimumRecall: 0.75, MaximumFalsePositiveRate: 0.05,
		MinimumCoverage: 0.95, MinimumEvidenceQuality: 0.8, MinimumReliability: 0.95,
	}}
	metrics := Metrics{
		SampleCount: 10, CompletedCount: 10, Precision: ptr(1), Recall: ptr(1),
		FalsePositiveRate: ptr(0), Coverage: ptr(1), EvidenceQuality: ptr(0.9), Reliability: ptr(1),
	}
	base := Evaluation{BenchmarkID: "bench", BenchmarkVersion: "1.0.0", BenchmarkHash: "same",
		Split: "holdout", Seed: 7, Metrics: metrics}
	candidate := base
	candidate.CandidateHash = "candidate"
	candidate.CandidateArtifactHash = "artifact"
	repeat := candidate
	repeat.BenchmarkHash = "different"
	gate := s.qualityGate(base, candidate, repeat, "candidate")
	if gate.Passed || gate.Decision != "rejected" {
		t.Fatalf("repeat evaluation from another benchmark must be rejected: %+v", gate)
	}
}

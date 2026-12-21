// Package experiments provides the Go-controlled, bounded Phase 4 experiment scheduler.
// It evaluates declarative strategy data only; candidate source code is never executed.
package experiments

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"riftavyr_evolution/internal/protocol"
)

type Config struct {
	ProjectRoot     string
	WorkspaceRoot   string
	PythonBin       string
	WorkerScript    string
	ManifestPath    string
	ThresholdsPath  string
	MaxConcurrency  int
	WorkerTimeout   time.Duration
	MaxMessageBytes int
	MinimumSamples  int
}

type Candidate struct {
	CandidateID        string         `json:"candidate_id"`
	CandidateHash      string         `json:"candidate_hash,omitempty"`
	StrategyID         string         `json:"strategy_id"`
	Version            string         `json:"version"`
	TemplateName       string         `json:"template_name"`
	Parameters         map[string]any `json:"parameters"`
	Prerequisites      []string       `json:"prerequisites"`
	IntendedScope      string         `json:"intended_scope"`
	RiskClassification string         `json:"risk_classification"`
	SearchSeed         int            `json:"search_seed,omitempty"`
	SearchParams       map[string]any `json:"search_params,omitempty"`
}

type Metrics struct {
	SampleCount       int      `json:"sample_count"`
	CompletedCount    int      `json:"completed_count"`
	TP                int      `json:"tp"`
	FP                int      `json:"fp"`
	TN                int      `json:"tn"`
	FN                int      `json:"fn"`
	Precision         *float64 `json:"precision"`
	Recall            *float64 `json:"recall"`
	FalsePositiveRate *float64 `json:"false_positive_rate"`
	Coverage          *float64 `json:"coverage"`
	EvidenceQuality   *float64 `json:"evidence_quality"`
	Reliability       *float64 `json:"reliability"`
	RuntimeMS         float64  `json:"runtime_ms"`
	MeanRuntimeMS     float64  `json:"mean_runtime_ms"`
	ResourceUnits     float64  `json:"resource_units"`
	MeanResourceUnits float64  `json:"mean_resource_units"`
}

type Evaluation struct {
	BenchmarkID           string           `json:"benchmark_id"`
	BenchmarkVersion      string           `json:"benchmark_version"`
	BenchmarkHash         string           `json:"benchmark_hash"`
	CandidateHash         string           `json:"candidate_hash"`
	CandidateArtifactHash string           `json:"candidate_artifact_hash"`
	Split                 string           `json:"split"`
	Seed                  int              `json:"seed"`
	PythonVersion         string           `json:"python_version"`
	Metrics               Metrics          `json:"metrics"`
	Cases                 []map[string]any `json:"cases"`
	ExecutionModel        string           `json:"execution_model"`
}

type Gate struct {
	ThresholdsVersion   string   `json:"thresholds_version"`
	Passed              bool     `json:"passed"`
	Decision            string   `json:"decision"`
	Reasons             []string `json:"reasons,omitempty"`
	RequiredTestsPassed bool     `json:"required_tests_passed"`
	Reproducible        bool     `json:"reproducible"`
}

type Result struct {
	CandidateID                          string         `json:"candidate_id"`
	CandidateHash                        string         `json:"candidate_hash"`
	StrategyID                           string         `json:"strategy_id"`
	CandidateSearchSeed                  int            `json:"candidate_search_seed"`
	CandidateSearchParameters            map[string]any `json:"candidate_search_parameters"`
	Workspace                            string         `json:"workspace"`
	DurationMS                           int64          `json:"duration_ms"`
	Environment                          map[string]any `json:"environment"`
	Configuration                        map[string]any `json:"configuration"`
	WorkerExitCode                       *int           `json:"worker_exit_code"`
	Logs                                 []string       `json:"logs"`
	ThresholdsHash                       string         `json:"thresholds_hash"`
	WorkerImplementationHash             string         `json:"worker_implementation_hash"`
	ResourceMetricsSource                string         `json:"resource_metrics_source"`
	ProcessResourceMeasurementsAvailable bool           `json:"process_resource_measurements_available"`
	Baseline                             Evaluation     `json:"baseline"`
	Candidate                            Evaluation     `json:"candidate"`
	Repeat                               Evaluation     `json:"repeat"`
	Gate                                 Gate           `json:"quality_gate"`
	Error                                string         `json:"error,omitempty"`
}

type Report struct {
	BenchmarkID       string   `json:"benchmark_id"`
	BenchmarkVersion  string   `json:"benchmark_version"`
	BenchmarkHash     string   `json:"benchmark_hash"`
	ThresholdsVersion string   `json:"thresholds_version"`
	ThresholdsHash    string   `json:"thresholds_hash"`
	Results           []Result `json:"results"`
	Completed         int      `json:"completed"`
	Passed            int      `json:"passed"`
	Rejected          int      `json:"rejected"`
	Inconclusive      int      `json:"inconclusive"`
}

type thresholds struct {
	Version                    string  `json:"thresholds_version"`
	MinimumHoldoutSamples      int     `json:"minimum_holdout_samples"`
	MinimumPrecision           float64 `json:"minimum_precision"`
	MinimumRecall              float64 `json:"minimum_recall"`
	MaximumFalsePositiveRate   float64 `json:"maximum_false_positive_rate"`
	MinimumCoverage            float64 `json:"minimum_coverage"`
	MinimumEvidenceQuality     float64 `json:"minimum_evidence_quality"`
	MinimumReliability         float64 `json:"minimum_reliability"`
	MaximumPrecisionRegression float64 `json:"maximum_precision_regression"`
	MaximumRecallRegression    float64 `json:"maximum_recall_regression"`
	MaximumFPRIncrease         float64 `json:"maximum_false_positive_rate_increase"`
	RequireCandidateHashMatch  bool    `json:"require_candidate_hash_match"`
	RequireCompleteEvaluation  bool    `json:"require_complete_evaluation"`
	RequireReproducibleMetrics bool    `json:"require_reproducible_metrics"`
}

type Scheduler struct {
	cfg            Config
	thresholds     thresholds
	thresholdsHash string
	workerHash     string
}

func New(cfg Config) (*Scheduler, error) {
	if cfg.ProjectRoot == "" || cfg.WorkspaceRoot == "" || cfg.PythonBin == "" ||
		cfg.WorkerScript == "" || cfg.ManifestPath == "" || cfg.ThresholdsPath == "" {
		return nil, errors.New("experiment scheduler paths and Python executable are required")
	}
	if cfg.MaxConcurrency < 1 || cfg.MaxConcurrency > 16 {
		return nil, errors.New("experiment concurrency must be within [1,16]")
	}
	if cfg.WorkerTimeout <= 0 || cfg.MaxMessageBytes < 1024 || cfg.MinimumSamples < 1 {
		return nil, errors.New("invalid experiment resource budget")
	}
	raw, err := os.ReadFile(cfg.ThresholdsPath)
	if err != nil {
		return nil, fmt.Errorf("read quality thresholds: %w", err)
	}
	var th thresholds
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&th); err != nil {
		return nil, fmt.Errorf("parse quality thresholds: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("quality thresholds contain trailing JSON data")
	}
	thresholdSum := sha256.Sum256(raw)
	workerHash, err := hashWorkerImplementation(cfg)
	if err != nil {
		return nil, err
	}
	if !th.RequireCandidateHashMatch || !th.RequireCompleteEvaluation || !th.RequireReproducibleMetrics {
		return nil, errors.New("mandatory quality gates cannot be disabled")
	}
	if th.Version == "" || th.MinimumHoldoutSamples < 8 ||
		th.MinimumPrecision < 0.90 || th.MinimumPrecision > 1 ||
		th.MinimumRecall < 0.75 || th.MinimumRecall > 1 ||
		th.MaximumFalsePositiveRate < 0 || th.MaximumFalsePositiveRate > 0.05 ||
		th.MinimumCoverage < 0.95 || th.MinimumCoverage > 1 ||
		th.MinimumEvidenceQuality < 0.80 || th.MinimumEvidenceQuality > 1 ||
		th.MinimumReliability < 0.95 || th.MinimumReliability > 1 ||
		th.MaximumPrecisionRegression != 0 ||
		th.MaximumRecallRegression < 0 || th.MaximumRecallRegression > 0.05 ||
		th.MaximumFPRIncrease != 0 {
		return nil, errors.New("quality thresholds weaken a mandatory built-in acceptance floor")
	}
	cfg.WorkspaceRoot = filepath.Clean(cfg.WorkspaceRoot)
	return &Scheduler{cfg: cfg, thresholds: th, thresholdsHash: hex.EncodeToString(thresholdSum[:]), workerHash: workerHash}, nil
}

func hashWorkerImplementation(cfg Config) (string, error) {
	paths := []string{
		cfg.WorkerScript,
		filepath.Join(cfg.ProjectRoot, "python", "evaluation", "benchmark.py"),
		filepath.Join(cfg.ProjectRoot, "python", "evaluation", "metrics.py"),
		filepath.Join(cfg.ProjectRoot, "python", "optimization", "strategy_schema.py"),
	}
	hash := sha256.New()
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			if path == cfg.WorkerScript {
				return "", fmt.Errorf("hash worker implementation %s: %w", path, err)
			}
			continue
		}
		_, _ = hash.Write([]byte(filepath.Base(path) + "\\x00"))
		_, _ = hash.Write(raw)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Run evaluates each candidate with a fixed baseline, then repeats the candidate
// evaluation. All work is bounded by a worker pool and a per-worker deadline.
func (s *Scheduler) Run(ctx context.Context, runID string, candidates []Candidate) (Report, error) {
	if runID == "" {
		return Report{}, errors.New("run ID is required")
	}
	if len(candidates) == 0 {
		return Report{}, errors.New("no pending candidate strategies to evaluate")
	}
	if err := os.MkdirAll(s.cfg.WorkspaceRoot, 0o700); err != nil {
		return Report{}, err
	}

	manifestRaw, err := os.ReadFile(s.cfg.ManifestPath)
	if err != nil {
		return Report{}, err
	}
	manifestHash := sha256.Sum256(manifestRaw)
	var manifestMeta struct {
		BenchmarkID string `json:"benchmark_id"`
		Version     string `json:"version"`
	}
	if err := json.Unmarshal(manifestRaw, &manifestMeta); err != nil {
		return Report{}, err
	}

	report := Report{
		BenchmarkID: manifestMeta.BenchmarkID, BenchmarkVersion: manifestMeta.Version,
		BenchmarkHash: hex.EncodeToString(manifestHash[:]), ThresholdsVersion: s.thresholds.Version,
		ThresholdsHash: s.thresholdsHash,
		Results:        make([]Result, len(candidates)),
	}
	type job struct {
		index     int
		candidate Candidate
	}
	jobs := make(chan job, len(candidates))
	var wg sync.WaitGroup
	workerCount := s.cfg.MaxConcurrency
	if workerCount > len(candidates) {
		workerCount = len(candidates)
	}
	seen := make(map[string]bool, len(candidates))
	for i, candidate := range candidates {
		if seen[candidate.CandidateHash] {
			continue
		}
		seen[candidate.CandidateHash] = true
		jobs <- job{index: i, candidate: candidate}
	}
	close(jobs)
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				report.Results[j.index] = s.runOne(ctx, runID, j.candidate)
			}
		}()
	}
	wg.Wait()
	for i := range report.Results {
		result := &report.Results[i]
		if result.CandidateID == "" {
			result.CandidateID = candidates[i].CandidateID
			result.CandidateHash = candidates[i].CandidateHash
			result.StrategyID = candidates[i].StrategyID
			result.Error = "duplicate candidate hash; deduplicated within this run"
		}
		if result.Error != "" || result.Gate.Decision == "inconclusive" {
			report.Inconclusive++
		} else {
			report.Completed++
			if result.Gate.Passed {
				report.Passed++
			} else {
				report.Rejected++
			}
		}
	}
	return report, nil
}

// prepareWorkspace creates or validates a private, non-symlink experiment directory.
// A pre-existing symlink must never redirect candidate artifacts outside WorkspaceRoot.
func prepareWorkspace(root, key string) (string, error) {
	if key == "" || strings.ContainsAny(key, `/\\`) || key == "." || key == ".." {
		return "", errors.New("invalid workspace key")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", errors.New("workspace root must be a real directory, not a symlink")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	workspace := filepath.Join(resolvedRoot, key)
	if err := os.Mkdir(workspace, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(workspace)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("experiment workspace must be a real directory, not a symlink")
	}
	if err := os.Chmod(workspace, 0o700); err != nil {
		return "", err
	}
	return workspace, nil
}

func rejectSymlinkArtifact(workspace, name string) error {
	if filepath.Base(name) != name {
		return errors.New("artifact name must be a single path component")
	}
	path := filepath.Join(workspace, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", name)
	}
	if info.IsDir() {
		return fmt.Errorf("%s unexpectedly resolves to a directory", name)
	}
	return nil
}

func (s *Scheduler) runOne(ctx context.Context, runID string, candidate Candidate) Result {
	started := time.Now()
	result := Result{
		CandidateID: candidate.CandidateID, CandidateHash: candidate.CandidateHash, StrategyID: candidate.StrategyID,
		ThresholdsHash: s.thresholdsHash, WorkerImplementationHash: s.workerHash,
		CandidateSearchSeed: candidate.SearchSeed, CandidateSearchParameters: candidate.SearchParams,
		Environment: RuntimeEnvironment(),
		Configuration: map[string]any{
			"max_concurrency":    s.cfg.MaxConcurrency,
			"worker_timeout_ms":  s.cfg.WorkerTimeout.Milliseconds(),
			"max_message_bytes":  s.cfg.MaxMessageBytes,
			"minimum_samples":    s.cfg.MinimumSamples,
			"thresholds_version": s.thresholds.Version,
			"python_executable":  s.cfg.PythonBin,
		},
		Logs:                                 []string{"experiment_started", "candidate_workspace_isolated"},
		ResourceMetricsSource:                "benchmark_fixture_cost_model_only",
		ProcessResourceMeasurementsAvailable: false,
	}
	if candidate.CandidateID == "" || candidate.CandidateHash == "" || candidate.StrategyID == "" {
		result.Error = "candidate identity is incomplete"
		return result
	}
	manifestRaw, readErr := os.ReadFile(s.cfg.ManifestPath)
	if readErr != nil {
		result.Error = readErr.Error()
		return result
	}
	manifestSum := sha256.Sum256(manifestRaw)
	cacheMaterial := strings.Join([]string{candidate.CandidateHash, hex.EncodeToString(manifestSum[:]),
		s.thresholdsHash, s.workerHash, runtime.GOOS, runtime.GOARCH, runtime.Version()}, ":")
	cacheSum := sha256.Sum256([]byte(cacheMaterial))
	workspace, workspaceErr := prepareWorkspace(s.cfg.WorkspaceRoot, hex.EncodeToString(cacheSum[:]))
	if workspaceErr != nil {
		result.Error = "prepare isolated workspace: " + workspaceErr.Error()
		return result
	}
	result.Workspace = workspace
	for _, name := range []string{"benchmark.json", "candidate.json", "experiment-result.json", "experiment-result.json.sha256"} {
		if err := rejectSymlinkArtifact(workspace, name); err != nil {
			result.Error = "unsafe workspace artifact: " + err.Error()
			return result
		}
	}
	if previous, ok := loadCachedResult(workspace, candidate, hex.EncodeToString(manifestSum[:]), s.thresholdsHash, s.workerHash); ok {
		return previous
	}

	manifestDest := filepath.Join(workspace, "benchmark.json")
	candidateDest := filepath.Join(workspace, "candidate.json")
	if err := copyFile(s.cfg.ManifestPath, manifestDest, 0o400); err != nil {
		result.Error = err.Error()
		return result
	}
	candidateBytes, err := json.Marshal(candidate)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	baseline := Candidate{
		CandidateID: "baseline-v1", CandidateHash: "", StrategyID: "strat_baseline_v1",
		Version: "1.0.0", TemplateName: "adaptive_timeout_backoff",
		Parameters:    map[string]any{"timeout_multiplier": 1.0, "max_retries": 0},
		Prerequisites: []string{}, IntendedScope: "benchmark:baseline", RiskClassification: "low",
	}
	baselineBytes, _ := json.Marshal(baseline)
	if err := os.WriteFile(candidateDest, baselineBytes, 0o400); err != nil {
		result.Error = err.Error()
		return result
	}
	baselineEval, err := s.evaluate(ctx, runID+"-"+candidate.CandidateID+"-base", workspace, manifestDest, candidateDest)
	if err != nil {
		result.Error = "baseline evaluation: " + err.Error()
		return result
	}
	result.Logs = append(result.Logs, "baseline_evaluation_completed")
	if err := os.Chmod(candidateDest, 0o600); err != nil {
		result.Error = err.Error()
		return result
	}
	if err := os.WriteFile(candidateDest, candidateBytes, 0o400); err != nil {
		result.Error = err.Error()
		return result
	}
	if err := os.Chmod(candidateDest, 0o400); err != nil {
		result.Error = err.Error()
		return result
	}
	candidateEval, err := s.evaluate(ctx, runID+"-"+candidate.CandidateID+"-candidate", workspace, manifestDest, candidateDest)
	if err != nil {
		result.Error = "candidate evaluation: " + err.Error()
		return result
	}
	result.Logs = append(result.Logs, "candidate_evaluation_completed")
	repeatEval, err := s.evaluate(ctx, runID+"-"+candidate.CandidateID+"-repeat", workspace, manifestDest, candidateDest)
	if err != nil {
		result.Error = "repeat evaluation: " + err.Error()
		return result
	}
	result.Logs = append(result.Logs, "reproducibility_evaluation_completed")
	zeroExit := 0
	result.WorkerExitCode = &zeroExit

	result.Baseline, result.Candidate, result.Repeat = baselineEval, candidateEval, repeatEval
	result.Gate = s.qualityGate(baselineEval, candidateEval, repeatEval, candidate.CandidateHash)
	result.DurationMS = time.Since(started).Milliseconds()
	reportPath := filepath.Join(workspace, "experiment-result.json")
	reportBytes, _ := json.MarshalIndent(result, "", "  ")
	tmpPath := reportPath + ".tmp"
	if writeErr := os.WriteFile(tmpPath, reportBytes, 0o600); writeErr == nil {
		if os.Rename(tmpPath, reportPath) == nil {
			sum := sha256.Sum256(reportBytes)
			_ = os.WriteFile(reportPath+".sha256", []byte(hex.EncodeToString(sum[:])), 0o400)
		}
	}
	return result
}

func loadCachedResult(workspace string, candidate Candidate, benchmarkHash, thresholdsHash, workerHash string) (Result, bool) {
	path := filepath.Join(workspace, "experiment-result.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return Result{}, false
	}
	storedHash, err := os.ReadFile(path + ".sha256")
	if err != nil {
		return Result{}, false
	}
	sum := sha256.Sum256(raw)
	if strings.TrimSpace(string(storedHash)) != hex.EncodeToString(sum[:]) {
		return Result{}, false
	}
	var previous Result
	if json.Unmarshal(raw, &previous) != nil || previous.CandidateHash != candidate.CandidateHash ||
		previous.CandidateID != candidate.CandidateID || previous.StrategyID != candidate.StrategyID ||
		previous.Gate.Decision == "" || previous.Candidate.BenchmarkHash != benchmarkHash ||
		previous.Baseline.BenchmarkHash != benchmarkHash || previous.Repeat.BenchmarkHash != benchmarkHash ||
		previous.ThresholdsHash != thresholdsHash || previous.WorkerImplementationHash != workerHash {
		return Result{}, false
	}
	return previous, true
}

func (s *Scheduler) evaluate(ctx context.Context, requestID, workspace, manifestPath, candidatePath string) (Evaluation, error) {
	req := protocol.Request{
		Version: protocol.Version, RequestID: requestID, Operation: "evaluate_benchmark",
		Payload: map[string]any{"manifest_path": manifestPath, "candidate_path": candidatePath, "split": "holdout"},
	}
	resp, err := protocol.Execute(ctx, s.cfg.PythonBin, s.cfg.WorkerScript, s.cfg.ProjectRoot, req, s.cfg.WorkerTimeout, s.cfg.MaxMessageBytes)
	if err != nil {
		return Evaluation{}, err
	}
	if resp.Status != "ok" {
		if resp.Error != nil {
			return Evaluation{}, fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return Evaluation{}, errors.New("worker returned non-ok status")
	}
	raw, err := json.Marshal(resp.Result)
	if err != nil {
		return Evaluation{}, err
	}
	var result Evaluation
	if err := json.Unmarshal(raw, &result); err != nil {
		return Evaluation{}, err
	}
	if result.Split != "holdout" || result.ExecutionModel != "trusted_worker_declarative_interpreter_no_candidate_code_execution" {
		return Evaluation{}, errors.New("worker returned unexpected split or execution model")
	}
	return result, nil
}

func (s *Scheduler) qualityGate(base, candidate, repeat Evaluation, expectedCandidateHash string) Gate {
	gate := Gate{ThresholdsVersion: s.thresholds.Version, RequiredTestsPassed: true, Reproducible: true}
	reject := func(reason string) { gate.Passed = false; gate.Reasons = append(gate.Reasons, reason) }
	inconclusive := false
	m := candidate.Metrics
	b := base.Metrics
	if base.BenchmarkHash == "" || candidate.BenchmarkHash != base.BenchmarkHash ||
		repeat.BenchmarkHash != candidate.BenchmarkHash ||
		base.BenchmarkID != candidate.BenchmarkID || repeat.BenchmarkID != candidate.BenchmarkID ||
		base.BenchmarkVersion != candidate.BenchmarkVersion || repeat.BenchmarkVersion != candidate.BenchmarkVersion ||
		base.Split != "holdout" || candidate.Split != "holdout" || repeat.Split != "holdout" ||
		base.Seed != candidate.Seed || repeat.Seed != candidate.Seed ||
		candidate.CandidateHash == "" || candidate.CandidateHash != expectedCandidateHash ||
		candidate.CandidateHash != repeat.CandidateHash ||
		candidate.CandidateArtifactHash == "" || candidate.CandidateArtifactHash != repeat.CandidateArtifactHash {
		reject("candidate or benchmark identity/hash mismatch")
	}
	if base.Metrics.CompletedCount != base.Metrics.SampleCount ||
		candidate.Metrics.CompletedCount != candidate.Metrics.SampleCount ||
		repeat.Metrics.CompletedCount != repeat.Metrics.SampleCount ||
		base.Metrics.SampleCount != candidate.Metrics.SampleCount ||
		candidate.Metrics.SampleCount != repeat.Metrics.SampleCount {
		reject("baseline, candidate, and repeat evaluations must cover the same complete holdout population")
	}
	if !reflect.DeepEqual(candidate.Metrics, repeat.Metrics) || !reflect.DeepEqual(candidate.Cases, repeat.Cases) {
		gate.Reproducible = false
		reject("candidate evaluation is not reproducible")
	}
	if m.SampleCount < s.thresholds.MinimumHoldoutSamples || m.SampleCount < s.cfg.MinimumSamples {
		inconclusive = true
		reject("holdout sample size is below the required minimum")
	}
	if m.CompletedCount != m.SampleCount {
		reject("evaluation is incomplete")
	}
	checkMin := func(name string, value *float64, min float64) {
		if value == nil {
			inconclusive = true
			reject(name + " is undefined due to a zero denominator")
			return
		}
		if *value < min {
			reject(fmt.Sprintf("%s %.4f is below %.4f", name, *value, min))
		}
	}
	checkMax := func(name string, value *float64, max float64) {
		if value == nil {
			inconclusive = true
			reject(name + " is undefined due to a zero denominator")
			return
		}
		if *value > max {
			reject(fmt.Sprintf("%s %.4f exceeds %.4f", name, *value, max))
		}
	}
	checkMin("precision", m.Precision, s.thresholds.MinimumPrecision)
	checkMin("recall", m.Recall, s.thresholds.MinimumRecall)
	checkMax("false_positive_rate", m.FalsePositiveRate, s.thresholds.MaximumFalsePositiveRate)
	checkMin("coverage", m.Coverage, s.thresholds.MinimumCoverage)
	checkMin("evidence_quality", m.EvidenceQuality, s.thresholds.MinimumEvidenceQuality)
	checkMin("reliability", m.Reliability, s.thresholds.MinimumReliability)

	if b.Precision == nil || m.Precision == nil || *m.Precision < *b.Precision-s.thresholds.MaximumPrecisionRegression {
		reject("precision regression exceeds the allowed threshold")
	}
	if b.Recall == nil || m.Recall == nil || *m.Recall < *b.Recall-s.thresholds.MaximumRecallRegression {
		reject("recall regression exceeds the allowed threshold")
	}
	if b.FalsePositiveRate == nil || m.FalsePositiveRate == nil ||
		*m.FalsePositiveRate > *b.FalsePositiveRate+s.thresholds.MaximumFPRIncrease {
		reject("false-positive rate regressed against baseline")
	}
	if inconclusive {
		gate.Decision = "inconclusive"
	} else if len(gate.Reasons) > 0 {
		gate.Decision = "rejected"
	} else {
		gate.Passed = true
		gate.Decision = "passed"
	}
	return gate
}

func copyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

// PlatformSandboxAvailable is intentionally false: the current Phase 4 evaluator
// accepts declarative JSON only and does not run candidate-provided code.
func PlatformSandboxAvailable() bool { return false }

// RuntimeEnvironment captures reproducibility context without claiming unavailable
// process memory/CPU counters.
func RuntimeEnvironment() map[string]any {
	return map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "go_version": runtime.Version(), "candidate_code_execution": false}
}

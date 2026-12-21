// Package promotion implements Phase 5 versioned, hash-bound strategy promotion.
// It uses immutable filesystem snapshots and an atomic active-pointer replacement.
package promotion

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
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	KindStrategy = "strategy"
	KindConfig   = "configuration"
	KindCode     = "executable_code"
)

type Candidate struct {
	ID                 string         `json:"candidate_id"`
	Hash               string         `json:"candidate_hash"`
	Artifact           []byte         `json:"-"`
	Kind               string         `json:"kind"`
	StrategyID         string         `json:"strategy_id"`
	RiskClassification string         `json:"risk_classification"`
	Version            string         `json:"version"`
	Problem            string         `json:"problem_statement"`
	ProposedChanges    []string       `json:"proposed_changes"`
	AffectedFiles      []string       `json:"affected_files"`
	EvidenceProvenance map[string]any `json:"evidence_provenance"`
	Eligible           bool           `json:"eligible"`
	AutoEligible       bool           `json:"auto_eligible"`
}

type Evaluation struct {
	CandidateHash         string         `json:"candidate_hash"`
	CandidateArtifactHash string         `json:"candidate_artifact_hash"`
	BenchmarkID           string         `json:"benchmark_id"`
	BenchmarkVersion      string         `json:"benchmark_version"`
	BenchmarkHash         string         `json:"benchmark_hash"`
	Split                 string         `json:"split"`
	Metrics               map[string]any `json:"metrics"`
}
type Gate struct {
	Passed              bool     `json:"passed"`
	Decision            string   `json:"decision"`
	RequiredTestsPassed bool     `json:"required_tests_passed"`
	Reproducible        bool     `json:"reproducible"`
	Reasons             []string `json:"reasons"`
}
type ExperimentEvidence struct {
	CandidateID                          string         `json:"candidate_id"`
	CandidateHash                        string         `json:"candidate_hash"`
	Candidate                            Evaluation     `json:"candidate"`
	Baseline                             Evaluation     `json:"baseline"`
	Repeat                               Evaluation     `json:"repeat"`
	Gate                                 Gate           `json:"quality_gate"`
	WorkerExitCode                       *int           `json:"worker_exit_code"`
	DurationMS                           int64          `json:"duration_ms"`
	Environment                          map[string]any `json:"environment"`
	Configuration                        map[string]any `json:"configuration"`
	ThresholdsHash                       string         `json:"thresholds_hash"`
	WorkerImplementationHash             string         `json:"worker_implementation_hash"`
	ResourceMetricsSource                string         `json:"resource_metrics_source"`
	ProcessResourceMeasurementsAvailable bool           `json:"process_resource_measurements_available"`
}

type Request struct {
	Candidate   Candidate
	Evidence    ExperimentEvidence
	AutoApply   bool
	DryRun      bool
	Approval    *Approval
	HealthCheck func(context.Context) error
}

type Approval struct {
	ProposalID    string `json:"proposal_id"`
	CandidateID   string `json:"candidate_id"`
	CandidateHash string `json:"candidate_hash"`
	ArtifactHash  string `json:"artifact_hash"`
	ProposalHash  string `json:"proposal_hash"`
	ApprovedBy    string `json:"approved_by"`
	ApprovedAt    string `json:"approved_at"`
	ApprovalID    string `json:"approval_id"`
	ApprovalHash  string `json:"approval_hash"`
}

type ActivePointer struct {
	VersionID         string `json:"version_id"`
	SnapshotHash      string `json:"snapshot_hash"`
	CandidateID       string `json:"candidate_id"`
	CandidateHash     string `json:"candidate_hash"`
	ActivatedAt       string `json:"activated_at"`
	PreviousVersionID string `json:"previous_version_id,omitempty"`
	Kind              string `json:"kind"`
}

type Proposal struct {
	ProposalID                string         `json:"proposal_id"`
	CandidateID               string         `json:"candidate_id"`
	CandidateHash             string         `json:"candidate_hash"`
	ArtifactHash              string         `json:"artifact_hash"`
	ProposalHash              string         `json:"proposal_hash"`
	ProblemStatement          string         `json:"problem_statement"`
	EvidenceProvenance        map[string]any `json:"evidence_provenance"`
	ProposedChanges           []string       `json:"proposed_changes"`
	AffectedFiles             []string       `json:"affected_files"`
	BaselineBenchmarkVersion  string         `json:"baseline_benchmark_version"`
	CandidateBenchmarkVersion string         `json:"candidate_benchmark_version"`
	BaselineMetrics           map[string]any `json:"baseline_metrics"`
	CandidateMetrics          map[string]any `json:"candidate_metrics"`
	UnitTests                 string         `json:"unit_tests"`
	IntegrationTests          string         `json:"integration_tests"`
	StaticAnalysis            string         `json:"static_analysis"`
	RegressionTests           string         `json:"regression_tests"`
	SecurityInvariants        string         `json:"security_invariants"`
	KnownLimitations          []string       `json:"known_limitations"`
	Uncertainty               []string       `json:"uncertainty"`
	ResourceImpact            map[string]any `json:"resource_impact"`
	RollbackPlan              string         `json:"rollback_plan"`
	ApprovalInstructions      string         `json:"approval_instructions"`
	CreatedAt                 string         `json:"created_at"`
}

type Result struct {
	Eligible     bool           `json:"eligible"`
	WouldPromote bool           `json:"would_promote"`
	Promoted     bool           `json:"promoted"`
	ProposalPath string         `json:"proposal_path,omitempty"`
	VersionID    string         `json:"version_id,omitempty"`
	Active       *ActivePointer `json:"active,omitempty"`
	Reasons      []string       `json:"reasons,omitempty"`
	DryRun       bool           `json:"dry_run"`
}

type auditEvent struct {
	Sequence      uint64 `json:"sequence"`
	Timestamp     string `json:"timestamp"`
	Event         string `json:"event"`
	CandidateID   string `json:"candidate_id,omitempty"`
	CandidateHash string `json:"candidate_hash,omitempty"`
	ArtifactHash  string `json:"artifact_hash,omitempty"`
	VersionID     string `json:"version_id,omitempty"`
	Reason        string `json:"reason,omitempty"`
	PreviousHash  string `json:"previous_hash"`
	EventHash     string `json:"event_hash"`
}
type pendingTxn struct {
	Old   *ActivePointer `json:"old,omitempty"`
	New   ActivePointer  `json:"new"`
	Phase string         `json:"phase"`
}
type Manager struct{ Root string }

func New(root string) (*Manager, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("promotion root is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &Manager{Root: abs}, nil
}
func (m *Manager) dirs() error {
	for _, d := range []string{"candidates", "proposals", "approvals", "releases", "rollback", "state", "logs"} {
		if err := os.MkdirAll(filepath.Join(m.Root, d), 0700); err != nil {
			return err
		}
	}
	return nil
}
func Hash(data []byte) string { s := sha256.Sum256(data); return hex.EncodeToString(s[:]) }
func validHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func safeID(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".qae-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err == nil {
		err = d.Sync()
		_ = d.Close()
	}
	return err
}
func writeImmutable(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if errors.Is(err, os.ErrExist) {
		old, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if !bytes.Equal(old, data) {
			return fmt.Errorf("immutable artifact collision at %s: existing content differs", path)
		}
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err == nil {
		err = dir.Sync()
		_ = dir.Close()
	}
	return err
}
func lockOwnerAlive(lock string) bool {
	owner, err := os.ReadFile(filepath.Join(lock, "owner"))
	if err != nil {
		info, statErr := os.Stat(lock)
		return statErr == nil && time.Since(info.ModTime()) < 30*time.Second
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(owner)))
	if err != nil || pid <= 0 {
		return false
	}
	if runtime.GOOS == "linux" {
		_, err = os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
		return err == nil
	}
	info, err := os.Stat(lock)
	return err == nil && time.Since(info.ModTime()) < 10*time.Minute
}

func acquireDirectoryLock(ctx context.Context, lock string) (func(), error) {
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		err := os.Mkdir(lock, 0700)
		if err == nil {
			_ = os.WriteFile(filepath.Join(lock, "owner"), []byte(strconv.Itoa(os.Getpid())), 0600)
			return func() { _ = os.RemoveAll(lock) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if !lockOwnerAlive(lock) {
			_ = os.RemoveAll(lock)
			continue
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
}

func (m *Manager) acquire(ctx context.Context) (func(), error) {
	lock := filepath.Join(m.Root, "state", "promotion.lock")
	if err := os.MkdirAll(filepath.Dir(lock), 0700); err != nil {
		return nil, err
	}
	return acquireDirectoryLock(ctx, lock)
}

func marshal(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
func (m *Manager) readActive() (*ActivePointer, error) {
	raw, err := os.ReadFile(filepath.Join(m.Root, "state", "active.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p ActivePointer
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&p); err != nil {
		return nil, fmt.Errorf("active pointer corrupt: %w", err)
	}
	if err = d.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("active pointer contains trailing data")
	}
	if !safeID(p.VersionID) || !validHash(p.SnapshotHash) {
		return nil, errors.New("active pointer failed integrity validation")
	}
	if err = m.verifySnapshot(p); err != nil {
		return nil, err
	}
	return &p, nil
}
func (m *Manager) verifySnapshot(p ActivePointer) error {
	path := filepath.Join(m.Root, "releases", p.VersionID, "snapshot.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("active snapshot unavailable: %w", err)
	}
	if Hash(raw) != p.SnapshotHash {
		return errors.New("active snapshot hash mismatch")
	}
	checksum, err := os.ReadFile(filepath.Join(m.Root, "releases", p.VersionID, "snapshot.sha256"))
	if err != nil || strings.TrimSpace(string(checksum)) != p.SnapshotHash {
		return errors.New("active snapshot checksum file mismatch")
	}
	return nil
}
func (m *Manager) auditLock() (func(), error) {
	lock := filepath.Join(m.Root, "state", "audit.lock")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return acquireDirectoryLock(ctx, lock)
}

func (m *Manager) appendAudit(ev auditEvent) error {
	if err := os.MkdirAll(filepath.Join(m.Root, "state"), 0700); err != nil {
		return err
	}
	unlock, err := m.auditLock()
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(m.Root, "logs", "promotion-audit.jsonl")
	prev := ""
	var seq uint64 = 1
	if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
		lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
		var last auditEvent
		if json.Unmarshal(lines[len(lines)-1], &last) != nil || last.EventHash == "" {
			return errors.New("audit chain is corrupt")
		}
		prev = last.EventHash
		seq = last.Sequence + 1
	}
	ev.Sequence = seq
	ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	ev.PreviousHash = prev
	unsigned := ev
	unsigned.EventHash = ""
	b, _ := json.Marshal(unsigned)
	ev.EventHash = Hash(b)
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(line, '\n')); err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	return err
}
func (m *Manager) verifyAudit() error {
	if _, statErr := os.Stat(filepath.Join(m.Root, "state")); statErr == nil {
		unlock, lockErr := m.auditLock()
		if lockErr != nil {
			return lockErr
		}
		defer unlock()
	}
	raw, err := os.ReadFile(filepath.Join(m.Root, "logs", "promotion-audit.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	prev := ""
	var seq uint64 = 1
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var ev auditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return err
		}
		got := ev.EventHash
		ev.EventHash = ""
		unsigned, _ := json.Marshal(ev)
		if ev.Sequence != seq || ev.PreviousHash != prev || got != Hash(unsigned) {
			return errors.New("promotion audit hash chain verification failed")
		}
		prev = got
		seq++
	}
	return nil
}
func (m *Manager) validate(req Request) (string, []string) {
	reasons := []string{}
	c := req.Candidate
	e := req.Evidence
	if !safeID(c.ID) || !validHash(c.Hash) || c.Kind != KindStrategy && c.Kind != KindConfig && c.Kind != KindCode {
		reasons = append(reasons, "candidate identity or kind is invalid")
	}
	if len(c.Artifact) == 0 {
		reasons = append(reasons, "candidate artifact is missing")
	}
	artifactHash := Hash(c.Artifact)
	var artifact map[string]any
	if len(c.Artifact) > 0 {
		dec := json.NewDecoder(bytes.NewReader(c.Artifact))
		dec.UseNumber()
		if err := dec.Decode(&artifact); err != nil || stringValue(artifact["candidate_id"]) != c.ID || stringValue(artifact["candidate_hash"]) != c.Hash {
			reasons = append(reasons, "candidate artifact identity does not match its immutable record")
		} else if dec.Decode(&struct{}{}) != io.EOF {
			reasons = append(reasons, "candidate artifact contains trailing data")
		}
	}
	if e.CandidateHash != c.Hash || e.Candidate.CandidateHash != c.Hash || e.Candidate.CandidateArtifactHash != artifactHash {
		reasons = append(reasons, "candidate identity or artifact hash does not match evaluated evidence")
	}
	if e.Gate.Decision != "passed" || !e.Gate.Passed || !e.Gate.RequiredTestsPassed || !e.Gate.Reproducible {
		reasons = append(reasons, "mandatory Phase 4 quality gate did not pass")
	}
	if e.Candidate.Split != "holdout" || e.Baseline.Split != "holdout" || e.Repeat.Split != "holdout" {
		reasons = append(reasons, "baseline, candidate, and repeat must all use held-out evaluation")
	}
	if e.Candidate.BenchmarkHash == "" || e.Candidate.BenchmarkHash != e.Baseline.BenchmarkHash || e.Candidate.BenchmarkHash != e.Repeat.BenchmarkHash {
		reasons = append(reasons, "benchmark identity is missing or inconsistent")
	}
	if e.Candidate.BenchmarkID == "" || e.Candidate.BenchmarkVersion == "" || e.Candidate.Metrics == nil || e.Baseline.Metrics == nil {
		reasons = append(reasons, "evaluation evidence is incomplete")
	}
	if e.Repeat.CandidateHash != c.Hash || e.Candidate.CandidateArtifactHash == "" || e.Candidate.CandidateArtifactHash != e.Repeat.CandidateArtifactHash ||
		!reflect.DeepEqual(e.Candidate.Metrics, e.Repeat.Metrics) {
		reasons = append(reasons, "candidate and repeat evaluation artifacts/metrics differ")
	}
	if completed, ok := numeric(e.Candidate.Metrics["completed_count"]); !ok || completed <= 0 {
		reasons = append(reasons, "candidate evaluation has no completed samples")
	} else if sample, ok := numeric(e.Candidate.Metrics["sample_count"]); !ok || sample != completed {
		reasons = append(reasons, "candidate evaluation is incomplete")
	}
	if e.WorkerExitCode == nil || *e.WorkerExitCode != 0 {
		reasons = append(reasons, "worker did not exit successfully")
	}
	if c.Kind == KindCode {
		reasons = append(reasons, "executable-code promotion requires a separately verified code sandbox and is disabled by this manager")
	}
	if !c.Eligible {
		reasons = append(reasons, "candidate is not eligible for promotion")
	}
	if req.AutoApply && (!c.AutoEligible || c.RiskClassification != "low") {
		reasons = append(reasons, "candidate is not explicitly eligible for automatic promotion")
	}
	return artifactHash, reasons
}
func (m *Manager) Promote(ctx context.Context, req Request) (Result, error) {
	res := Result{DryRun: req.DryRun}
	if !req.DryRun {
		if err := m.dirs(); err != nil {
			return res, err
		}
	}
	if err := m.verifyAudit(); err != nil {
		return res, err
	}
	artifactHash, reasons := m.validate(req)
	res.Reasons = reasons
	res.Eligible = len(reasons) == 0
	if !res.Eligible {
		if !req.DryRun {
			if auditErr := m.appendAudit(auditEvent{Event: "candidate_rejected", CandidateID: req.Candidate.ID, CandidateHash: req.Candidate.Hash, ArtifactHash: artifactHash, Reason: strings.Join(reasons, "; ")}); auditErr != nil {
				return res, auditErr
			}
		}
		return res, nil
	}
	if req.DryRun {
		active, err := m.readActive()
		if err != nil {
			return res, err
		}
		res.Active = active
		res.WouldPromote = req.AutoApply || req.Approval != nil
		if !req.AutoApply {
			if req.Approval == nil || !m.approvalValid(*req.Approval, req.Candidate, artifactHash) {
				res.WouldPromote = false
				res.Reasons = append(res.Reasons, "explicit hash-bound human approval is required")
			}
		}
		return res, nil
	}
	if !req.AutoApply {
		if req.Approval == nil || !m.approvalValid(*req.Approval, req.Candidate, artifactHash) {
			lock, lockErr := m.acquire(ctx)
			if lockErr != nil {
				return res, lockErr
			}
			defer lock()
			// Revalidate after acquiring the mutation lock so a concurrent change
			// cannot turn stale evidence into a proposal.
			if _, again := m.validate(req); len(again) > 0 {
				return res, fmt.Errorf("candidate became ineligible before proposal creation: %s", strings.Join(again, "; "))
			}
			p, err := m.createProposal(req.Candidate, req.Evidence, artifactHash)
			if err != nil {
				return res, err
			}
			res.ProposalPath = filepath.Join(m.Root, "proposals", p.ProposalID+".md")
			if auditErr := m.appendAudit(auditEvent{Event: "proposal_created", CandidateID: req.Candidate.ID, CandidateHash: req.Candidate.Hash, ArtifactHash: artifactHash, Reason: "automatic application disabled; awaiting explicit approval"}); auditErr != nil {
				return res, auditErr
			}
			return res, nil
		}
	}
	releaseID := fmt.Sprintf("v_%s_%s", time.Now().UTC().Format("20060102T150405.000000000"), req.Candidate.Hash[:12])
	lockRelease, err := m.acquire(ctx)
	if err != nil {
		return res, err
	}
	defer lockRelease()
	// Re-check all mutable facts while holding the promotion lock.
	if _, again := m.validate(req); len(again) > 0 {
		return res, fmt.Errorf("candidate became ineligible: %s", strings.Join(again, "; "))
	}
	old, err := m.readActive()
	if err != nil {
		return res, err
	}
	if old != nil && old.CandidateHash == req.Candidate.Hash {
		res.Promoted = true
		res.WouldPromote = true
		res.VersionID = old.VersionID
		res.Active = old
		return res, nil
	}
	if !req.AutoApply && (req.Approval == nil || !m.approvalValid(*req.Approval, req.Candidate, artifactHash)) {
		return res, errors.New("approval missing, stale, or bound to different candidate")
	}
	candidatePath := filepath.Join(m.Root, "candidates", req.Candidate.Hash+".json")
	candidateRecord := map[string]any{"candidate_id": req.Candidate.ID, "candidate_hash": req.Candidate.Hash, "artifact_hash": artifactHash, "kind": req.Candidate.Kind, "artifact": json.RawMessage(req.Candidate.Artifact), "evidence": req.Evidence}
	candidateBytes, err := marshal(candidateRecord)
	if err != nil {
		return res, err
	}
	if err = writeImmutable(candidatePath, candidateBytes); err != nil {
		return res, err
	}
	snapshot := map[string]any{"candidate_id": req.Candidate.ID, "candidate_hash": req.Candidate.Hash, "artifact_hash": artifactHash, "kind": req.Candidate.Kind, "artifact": json.RawMessage(req.Candidate.Artifact), "evidence": req.Evidence, "parent_version": func() string {
		if old != nil {
			return old.VersionID
		}
		return ""
	}()}
	snapshotBytes, err := marshal(snapshot)
	if err != nil {
		return res, err
	}
	snapshotHash := Hash(snapshotBytes)
	releaseDir := filepath.Join(m.Root, "releases", releaseID)
	if err = os.MkdirAll(releaseDir, 0700); err != nil {
		return res, err
	}
	if err = writeImmutable(filepath.Join(releaseDir, "snapshot.json"), snapshotBytes); err != nil {
		return res, err
	}
	if err = atomicWrite(filepath.Join(releaseDir, "snapshot.sha256"), []byte(snapshotHash+"\n"), 0400); err != nil {
		return res, err
	}
	newPtr := ActivePointer{VersionID: releaseID, SnapshotHash: snapshotHash, CandidateID: req.Candidate.ID, CandidateHash: req.Candidate.Hash, ActivatedAt: time.Now().UTC().Format(time.RFC3339Nano), Kind: req.Candidate.Kind}
	if old != nil {
		newPtr.PreviousVersionID = old.VersionID
	}
	pending := pendingTxn{Old: old, New: newPtr, Phase: "prepared"}
	pendingBytes, _ := marshal(pending)
	if err = atomicWrite(filepath.Join(m.Root, "state", "promotion.pending.json"), pendingBytes, 0600); err != nil {
		return res, err
	}
	ptrBytes, _ := marshal(newPtr)
	if err = atomicWrite(filepath.Join(m.Root, "state", "active.json"), ptrBytes, 0600); err != nil {
		return res, err
	}
	pending.Phase = "activated"
	pendingBytes, _ = marshal(pending)
	if err = atomicWrite(filepath.Join(m.Root, "state", "promotion.pending.json"), pendingBytes, 0600); err != nil {
		return res, err
	}
	if req.HealthCheck != nil {
		err = req.HealthCheck(ctx)
	}
	if err != nil {
		if old == nil {
			_ = os.Remove(filepath.Join(m.Root, "state", "active.json"))
		} else {
			oldBytes, _ := marshal(old)
			_ = atomicWrite(filepath.Join(m.Root, "state", "active.json"), oldBytes, 0600)
		}
		if auditErr := m.appendAudit(auditEvent{Event: "promotion_rolled_back", CandidateID: req.Candidate.ID, CandidateHash: req.Candidate.Hash, ArtifactHash: artifactHash, VersionID: releaseID, Reason: "post-promotion health check failed: " + err.Error()}); auditErr == nil {
			_ = os.Remove(filepath.Join(m.Root, "state", "promotion.pending.json"))
		} else {
			return res, fmt.Errorf("health check failed and rollback audit requires recovery: health=%v audit=%w", err, auditErr)
		}
		return res, fmt.Errorf("post-promotion health check failed; previous version restored: %w", err)
	}
	if err = m.appendAudit(auditEvent{Event: "promotion_activated", CandidateID: req.Candidate.ID, CandidateHash: req.Candidate.Hash, ArtifactHash: artifactHash, VersionID: releaseID, Reason: "quality gate passed and policy authorized activation"}); err != nil {
		return res, fmt.Errorf("version activated but audit append failed; recovery journal retained: %w", err)
	}
	_ = os.Remove(filepath.Join(m.Root, "state", "promotion.pending.json"))
	res.Promoted = true
	res.WouldPromote = true
	res.VersionID = releaseID
	res.Active = &newPtr
	return res, nil
}
func approvalDigest(a Approval) string {
	a.ApprovalHash = ""
	b, _ := json.Marshal(a)
	return Hash(b)
}

func proposalDigest(p Proposal) string {
	p.ProposalHash = ""
	b, _ := json.Marshal(p)
	return Hash(b)
}

func (m *Manager) approvalValid(a Approval, c Candidate, artifactHash string) bool {
	if !validHash(c.Hash) {
		return false
	}
	expectedProposalID := "proposal_" + c.Hash[:16]
	if a.ProposalID != expectedProposalID || a.CandidateID != c.ID ||
		a.CandidateHash != c.Hash || a.ArtifactHash != artifactHash ||
		a.ProposalHash == "" || a.ApprovedBy == "" || a.ApprovalID == "" ||
		a.ApprovalHash == "" || a.ApprovalHash != approvalDigest(a) {
		return false
	}
	if _, err := m.ReadProposal(expectedProposalID); err != nil {
		return false
	}
	proposalRaw, err := os.ReadFile(filepath.Join(m.Root, "proposals", expectedProposalID+".json"))
	if err != nil {
		return false
	}
	var proposal Proposal
	dec := json.NewDecoder(bytes.NewReader(proposalRaw))
	dec.DisallowUnknownFields()
	if dec.Decode(&proposal) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return false
	}
	if proposal.ProposalID != expectedProposalID ||
		proposal.ProposalHash == "" || proposal.ProposalHash != proposalDigest(proposal) ||
		proposal.ProposalHash != a.ProposalHash ||
		proposal.CandidateID != c.ID || proposal.CandidateHash != c.Hash ||
		proposal.ArtifactHash != artifactHash {
		return false
	}

	// An Approval value is not authority by itself: ApprovalHash is an
	// unkeyed integrity checksum and can be recomputed by any caller. Require
	// the exact immutable approval artifact created by Approve(), plus its
	// corresponding append-only audit event, before accepting manual promotion.
	if !safeID(a.ApprovalID) {
		return false
	}
	approvalRaw, err := os.ReadFile(filepath.Join(m.Root, "approvals", a.ApprovalID+".json"))
	if err != nil {
		return false
	}
	var persisted Approval
	approvalDecoder := json.NewDecoder(bytes.NewReader(approvalRaw))
	approvalDecoder.DisallowUnknownFields()
	if approvalDecoder.Decode(&persisted) != nil ||
		approvalDecoder.Decode(&struct{}{}) != io.EOF ||
		persisted != a {
		return false
	}
	return m.hasApprovalAuditEvent(a)
}

// hasApprovalAuditEvent binds a persisted approval to its append-only audit
// record. The caller must have verified the audit hash chain before relying on it.
func (m *Manager) hasApprovalAuditEvent(a Approval) bool {
	raw, err := os.ReadFile(filepath.Join(m.Root, "logs", "promotion-audit.jsonl"))
	if err != nil {
		return false
	}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var ev auditEvent
		if json.Unmarshal(line, &ev) != nil {
			return false
		}
		if ev.Event == "candidate_approved" &&
			ev.CandidateID == a.CandidateID &&
			ev.CandidateHash == a.CandidateHash &&
			ev.ArtifactHash == a.ArtifactHash &&
			ev.Reason == "explicit hash-bound approval by "+a.ApprovedBy {
			return true
		}
	}
	return false
}
func (m *Manager) createProposal(c Candidate, e ExperimentEvidence, artifactHash string) (Proposal, error) {
	id := "proposal_" + c.Hash[:16]
	p := Proposal{ProposalID: id, CandidateID: c.ID, CandidateHash: c.Hash, ArtifactHash: artifactHash, ProblemStatement: c.Problem, EvidenceProvenance: c.EvidenceProvenance, ProposedChanges: c.ProposedChanges, AffectedFiles: c.AffectedFiles, BaselineBenchmarkVersion: e.Baseline.BenchmarkVersion, CandidateBenchmarkVersion: e.Candidate.BenchmarkVersion, BaselineMetrics: e.Baseline.Metrics, CandidateMetrics: e.Candidate.Metrics, UnitTests: "NOT RUN as a separate unit-test suite; the Phase 4 benchmark quality gate is recorded independently.", IntegrationTests: "NOT RUN — no integration-test evidence was supplied by Phase 4.", StaticAnalysis: "NOT RUN — no static-analysis evidence was supplied by Phase 4.", RegressionTests: "Phase 4 baseline/repeat comparison: " + boolText(e.Gate.Reproducible), SecurityInvariants: "Phase 4 declarative-only candidate execution; executable candidate code was not run.", KnownLimitations: []string{"Only declarative strategy/configuration promotion is supported by this manager.", "Process CPU and peak-memory measurements are unavailable unless supplied by the experiment runner."}, Uncertainty: append([]string{}, e.Gate.Reasons...), ResourceImpact: map[string]any{"resource_metrics_source": e.ResourceMetricsSource, "process_measurements_available": e.ProcessResourceMeasurementsAvailable, "baseline": e.Baseline.Metrics, "candidate": e.Candidate.Metrics}, RollbackPlan: "Restore the previous immutable release pointer from releases/; verify the restored snapshot SHA-256 and append a rollback audit event.", ApprovalInstructions: fmt.Sprintf("Run the explicit approval command for proposal %s with candidate hash %s. Approval is bound to this exact candidate and artifact hash %s.", id, c.Hash, artifactHash), CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	p.ProposalHash = proposalDigest(p)
	path := filepath.Join(m.Root, "proposals", id+".md")
	metaPath := filepath.Join(m.Root, "proposals", id+".json")
	if existing, readErr := os.ReadFile(metaPath); readErr == nil {
		var prior Proposal
		if json.Unmarshal(existing, &prior) != nil || prior.CandidateHash != c.Hash ||
			prior.ArtifactHash != artifactHash || prior.ProposalHash == "" ||
			prior.ProposalHash != proposalDigest(prior) {
			return p, errors.New("existing proposal identity or integrity conflict")
		}
		if err := writeImmutable(path, []byte(renderProposal(prior))); err != nil {
			return prior, err
		}
		return prior, nil
	}
	meta, _ := marshal(p)
	if err := writeImmutable(metaPath, meta); err != nil {
		return p, err
	}
	if err := writeImmutable(path, []byte(renderProposal(p))); err != nil {
		return p, err
	}
	return p, nil
}
func numeric(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
func boolText(v bool) string {
	if v {
		return "PASS"
	}
	return "FAIL"
}
func renderProposal(p Proposal) string {
	b, _ := json.MarshalIndent(p.CandidateMetrics, "", "  ")
	a, _ := json.MarshalIndent(p.BaselineMetrics, "", "  ")
	files := append([]string{}, p.AffectedFiles...)
	sort.Strings(files)
	changes := append([]string{}, p.ProposedChanges...)
	return fmt.Sprintf(`# RIFTAVYR Improvement Proposal %s

- Candidate: %s
- Candidate content hash: %s
- Candidate artifact hash: %s
- Proposal content hash: %s
- Created: %s

## Problem statement
%s

## Evidence and provenance
%s

## Proposed changes
%s

## Exact affected files
%s

## Benchmark comparison
- Baseline version: %s
- Candidate version: %s

Baseline metrics:
`+"```json\n%s\n```"+`

Candidate metrics:
`+"```json\n%s\n```"+`

## Test and security evidence
- Unit/evaluator tests: %s
- Integration tests: %s
- Static analysis: %s
- Regression tests: %s
- Security invariants: %s

## Limitations and uncertainty
%s

## Resource impact
`+"```json\n%s\n```"+`

## Rollback plan
%s

## Explicit approval
%s
`, p.ProposalID, p.CandidateID, p.CandidateHash, p.ArtifactHash, p.ProposalHash, p.CreatedAt, p.ProblemStatement, jsonText(p.EvidenceProvenance), bullet(changes), bullet(files), p.BaselineBenchmarkVersion, p.CandidateBenchmarkVersion, string(a), string(b), p.UnitTests, p.IntegrationTests, p.StaticAnalysis, p.RegressionTests, p.SecurityInvariants, bullet(append(p.KnownLimitations, p.Uncertainty...)), jsonText(p.ResourceImpact), p.RollbackPlan, p.ApprovalInstructions)
}
func bullet(v []string) string {
	if len(v) == 0 {
		return "- None supplied"
	}
	var b strings.Builder
	for _, x := range v {
		fmt.Fprintf(&b, "- %s\n", x)
	}
	return strings.TrimRight(b.String(), "\n")
}
func jsonText(v any) string {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return "{}"
	}
	return string(b)
}
func (m *Manager) Approve(ctx context.Context, proposalID string, c Candidate, approvedBy string) (Approval, error) {
	var a Approval
	if !safeID(proposalID) || !safeID(c.ID) || !validHash(c.Hash) || strings.TrimSpace(approvedBy) == "" {
		return a, errors.New("proposal, candidate, hash, and approver are required")
	}
	if err := m.dirs(); err != nil {
		return a, err
	}
	lock, err := m.acquire(ctx)
	if err != nil {
		return a, err
	}
	defer lock()
	if err = m.verifyAudit(); err != nil {
		return a, err
	}
	raw, err := os.ReadFile(filepath.Join(m.Root, "proposals", proposalID+".json"))
	if err != nil {
		return a, err
	}
	var p Proposal
	if err = json.Unmarshal(raw, &p); err != nil {
		return a, err
	}
	if p.ProposalID != proposalID || p.CandidateID != c.ID || p.CandidateHash != c.Hash ||
		p.ProposalHash == "" || p.ProposalHash != proposalDigest(p) {
		return a, errors.New("proposal is not integrity-valid or is not bound to supplied candidate identity")
	}
	if p.ArtifactHash != Hash(c.Artifact) {
		return a, errors.New("candidate artifact changed after proposal; approval refused")
	}
	if _, err := m.ReadProposal(proposalID); err != nil {
		return a, fmt.Errorf("proposal document integrity check failed; approval refused: %w", err)
	}
	approvalID := "approval_" + Hash([]byte(proposalID + "|" + c.Hash + "|" + p.ArtifactHash + "|" + approvedBy))[:16]
	approvalPath := filepath.Join(m.Root, "approvals", approvalID+".json")
	if existing, readErr := os.ReadFile(approvalPath); readErr == nil {
		if json.Unmarshal(existing, &a) != nil || !m.approvalValid(a, c, p.ArtifactHash) {
			return Approval{}, errors.New("existing approval artifact is invalid")
		}
		if auditErr := m.appendAudit(auditEvent{Event: "candidate_approved", CandidateID: c.ID, CandidateHash: c.Hash, ArtifactHash: p.ArtifactHash, Reason: "explicit hash-bound approval by " + approvedBy}); auditErr != nil {
			return a, auditErr
		}
		return a, nil
	}
	a = Approval{ProposalID: proposalID, CandidateID: c.ID, CandidateHash: c.Hash, ArtifactHash: p.ArtifactHash, ProposalHash: p.ProposalHash, ApprovedBy: approvedBy, ApprovedAt: time.Now().UTC().Format(time.RFC3339Nano), ApprovalID: approvalID}
	a.ApprovalHash = approvalDigest(a)
	data, _ := marshal(a)
	if err = writeImmutable(filepath.Join(m.Root, "approvals", a.ApprovalID+".json"), data); err != nil {
		return a, err
	}
	if err = m.appendAudit(auditEvent{Event: "candidate_approved", CandidateID: c.ID, CandidateHash: c.Hash, ArtifactHash: p.ArtifactHash, Reason: "explicit hash-bound approval by " + approvedBy}); err != nil {
		return a, err
	}
	return a, nil
}
func (m *Manager) LoadApproval(proposalID string) (*Approval, error) {
	if _, err := m.ReadProposal(proposalID); err != nil {
		return nil, fmt.Errorf("proposal integrity check failed: %w", err)
	}
	raw, err := os.ReadFile(filepath.Join(m.Root, "proposals", proposalID+".json"))
	if err != nil {
		return nil, err
	}
	var p Proposal
	if err = json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(m.Root, "approvals"))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		b, e := os.ReadFile(filepath.Join(m.Root, "approvals", entry.Name()))
		if e != nil {
			continue
		}
		var a Approval
		if json.Unmarshal(b, &a) != nil {
			continue
		}
		if p.ProposalHash != "" && p.ProposalHash == proposalDigest(p) &&
			a.ProposalID == proposalID && a.CandidateID == p.CandidateID &&
			a.CandidateHash == p.CandidateHash && a.ArtifactHash == p.ArtifactHash &&
			a.ProposalHash == p.ProposalHash && a.ApprovalHash == approvalDigest(a) {
			return &a, nil
		}
	}
	return nil, nil
}
func (m *Manager) Rollback(ctx context.Context, targetVersion, expectedActive string) (*ActivePointer, error) {
	if err := m.dirs(); err != nil {
		return nil, err
	}
	lock, err := m.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer lock()
	if err = m.verifyAudit(); err != nil {
		return nil, err
	}
	active, err := m.readActive()
	if err != nil {
		return nil, err
	}
	if active == nil {
		return nil, errors.New("no active version to roll back")
	}
	if expectedActive != "" && active.VersionID != expectedActive {
		return nil, errors.New("active version changed; refusing stale rollback")
	}
	if targetVersion == "" {
		targetVersion = active.PreviousVersionID
	}
	if !safeID(targetVersion) || targetVersion == active.VersionID {
		return nil, errors.New("valid previous target version is required")
	}
	raw, err := os.ReadFile(filepath.Join(m.Root, "releases", targetVersion, "snapshot.json"))
	if err != nil {
		return nil, err
	}
	sum := Hash(raw)
	checksum, checksumErr := os.ReadFile(filepath.Join(m.Root, "releases", targetVersion, "snapshot.sha256"))
	if checksumErr != nil || strings.TrimSpace(string(checksum)) != sum {
		return nil, errors.New("rollback target snapshot checksum mismatch")
	}
	var snapshot map[string]any
	if json.Unmarshal(raw, &snapshot) != nil {
		return nil, errors.New("target snapshot is malformed")
	}
	if stringValue(snapshot["kind"]) != active.Kind {
		return nil, errors.New("rollback target belongs to a different promotion class")
	}
	target := ActivePointer{VersionID: targetVersion, SnapshotHash: sum, CandidateID: stringValue(snapshot["candidate_id"]), CandidateHash: stringValue(snapshot["candidate_hash"]), ActivatedAt: time.Now().UTC().Format(time.RFC3339Nano), PreviousVersionID: active.VersionID, Kind: stringValue(snapshot["kind"])}
	journal := pendingTxn{Old: active, New: target, Phase: "rollback_prepared"}
	journalBytes, _ := marshal(journal)
	if err = atomicWrite(filepath.Join(m.Root, "state", "rollback.pending.json"), journalBytes, 0600); err != nil {
		return nil, err
	}
	data, _ := marshal(target)
	if err = atomicWrite(filepath.Join(m.Root, "state", "active.json"), data, 0600); err != nil {
		return nil, err
	}
	if err = m.appendAudit(auditEvent{Event: "rollback_completed", CandidateID: target.CandidateID, CandidateHash: target.CandidateHash, VersionID: targetVersion, Reason: "explicit rollback from " + active.VersionID}); err != nil {
		return nil, fmt.Errorf("rollback pointer restored but audit recovery journal retained: %w", err)
	}
	_ = os.Remove(filepath.Join(m.Root, "state", "rollback.pending.json"))
	return &target, nil
}
func stringValue(v any) string { s, _ := v.(string); return s }
func (m *Manager) Recover(ctx context.Context) error {
	// Recovery is a read/repair operation, not project initialization. Creating
	// every promotion directory here makes unrelated commands such as discover
	// appear to create an active releases tree. acquire() creates only the
	// state directory needed for the recovery lock; Promote/Approve/Rollback
	// initialize their own required directories when those operations run.
	lock, err := m.acquire(ctx)
	if err != nil {
		return err
	}
	defer lock()
	if err = m.verifyAudit(); err != nil {
		return err
	}
	rollbackPath := filepath.Join(m.Root, "state", "rollback.pending.json")
	if rollbackRaw, rollbackErr := os.ReadFile(rollbackPath); rollbackErr == nil {
		var rollbackTxn pendingTxn
		if json.Unmarshal(rollbackRaw, &rollbackTxn) != nil {
			return errors.New("rollback recovery journal is malformed")
		}
		activeNow, activeErr := m.readActive()
		if activeErr != nil {
			if rollbackTxn.Old == nil {
				_ = os.Remove(filepath.Join(m.Root, "state", "active.json"))
				activeNow = nil
			} else {
				oldBytes, _ := marshal(rollbackTxn.Old)
				if err = atomicWrite(filepath.Join(m.Root, "state", "active.json"), oldBytes, 0600); err != nil {
					return err
				}
				activeNow = rollbackTxn.Old
			}
		}
		if activeNow != nil && activeNow.VersionID == rollbackTxn.New.VersionID {
			if err = m.appendAudit(auditEvent{Event: "rollback_recovered", CandidateID: rollbackTxn.New.CandidateID, CandidateHash: rollbackTxn.New.CandidateHash, VersionID: rollbackTxn.New.VersionID, Reason: "completed rollback after interrupted controller"}); err != nil {
				return err
			}
		} else if rollbackTxn.Old != nil {
			oldBytes, _ := marshal(rollbackTxn.Old)
			if err = atomicWrite(filepath.Join(m.Root, "state", "active.json"), oldBytes, 0600); err != nil {
				return err
			}
			if err = m.appendAudit(auditEvent{Event: "rollback_interrupted_aborted", CandidateID: rollbackTxn.Old.CandidateID, CandidateHash: rollbackTxn.Old.CandidateHash, VersionID: rollbackTxn.Old.VersionID, Reason: "restored previous active pointer after interrupted rollback"}); err != nil {
				return err
			}
		} else {
			if err = m.appendAudit(auditEvent{Event: "rollback_interrupted_aborted", VersionID: rollbackTxn.New.VersionID, Reason: "interrupted first-version rollback left no active release"}); err != nil {
				return err
			}
		}
		if err = os.Remove(rollbackPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	path := filepath.Join(m.Root, "state", "promotion.pending.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var tx pendingTxn
	if err = json.Unmarshal(raw, &tx); err != nil {
		return errors.New("promotion recovery journal is malformed")
	}
	active, err := m.readActive()
	if err != nil {
		if tx.Old == nil {
			_ = os.Remove(filepath.Join(m.Root, "state", "active.json"))
			active = nil
		} else {
			old, _ := marshal(tx.Old)
			if e := atomicWrite(filepath.Join(m.Root, "state", "active.json"), old, 0600); e != nil {
				return e
			}
			active = tx.Old
		}
	}
	if active != nil && active.VersionID == tx.New.VersionID {
		if err = m.verifySnapshot(tx.New); err != nil {
			return err
		}
		if err = m.appendAudit(auditEvent{Event: "promotion_recovered", CandidateID: tx.New.CandidateID, CandidateHash: tx.New.CandidateHash, VersionID: tx.New.VersionID, Reason: "completed activated promotion after interrupted controller"}); err != nil {
			return err
		}
	} else {
		if tx.Old != nil {
			old, _ := marshal(tx.Old)
			if err = atomicWrite(filepath.Join(m.Root, "state", "active.json"), old, 0600); err != nil {
				return err
			}
		}
		if err = m.appendAudit(auditEvent{Event: "promotion_interrupted_aborted", CandidateID: tx.New.CandidateID, CandidateHash: tx.New.CandidateHash, VersionID: tx.New.VersionID, Reason: "active pointer remained on previous complete version"}); err != nil {
			return err
		}
	}
	return os.Remove(path)
}

// ReadProposal returns a proposal only when its metadata and rendered Markdown agree.
// The proposal ID is treated as an identifier, never as a filesystem path.
func (m *Manager) ReadProposal(proposalID string) (string, error) {
	if !safeID(proposalID) {
		return "", errors.New("invalid proposal identifier")
	}
	metaPath := filepath.Join(m.Root, "proposals", proposalID+".json")
	mdPath := filepath.Join(m.Root, "proposals", proposalID+".md")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return "", fmt.Errorf("read proposal metadata: %w", err)
	}
	var proposal Proposal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&proposal); err != nil {
		return "", fmt.Errorf("decode proposal metadata: %w", err)
	}
	if proposal.ProposalID != proposalID || !validHash(proposal.CandidateHash) ||
		!validHash(proposal.ArtifactHash) || proposal.ProposalHash == "" ||
		proposal.ProposalHash != proposalDigest(proposal) {
		return "", errors.New("proposal metadata identity or content hash is invalid")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return "", errors.New("proposal metadata contains trailing data")
	}
	content, err := os.ReadFile(mdPath)
	if err != nil {
		return "", fmt.Errorf("read proposal document: %w", err)
	}
	expected := renderProposal(proposal)
	if !bytes.Equal(content, []byte(expected)) {
		return "", errors.New("proposal document does not match its immutable metadata")
	}
	return string(content), nil
}

func (m *Manager) ListProposals() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(m.Root, "proposals"))
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
			out = append(out, filepath.Join(m.Root, "proposals", e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}
func (m *Manager) Active() (*ActivePointer, error) { return m.readActive() }
func (m *Manager) VerifyAudit() error              { return m.verifyAudit() }

// VerifyApprovalFile rejects malformed, mismatched, or stale approval artifacts.
func VerifyApprovalFile(raw []byte, proposalID string, c Candidate, artifactHash string) (Approval, error) {
	var a Approval
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return a, err
	}
	if a.ProposalID != proposalID || a.CandidateID != c.ID || a.CandidateHash != c.Hash || a.ArtifactHash != artifactHash || a.ProposalHash == "" || a.ApprovalID == "" || a.ApprovedBy == "" || a.ApprovalHash == "" || a.ApprovalHash != approvalDigest(a) {
		return a, errors.New("approval identity/hash mismatch")
	}
	if _, err := d.Token(); err != io.EOF {
		return a, errors.New("trailing approval data")
	}
	return a, nil
}

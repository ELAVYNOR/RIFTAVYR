package promotion

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func fixture(t *testing.T, root string) (*Manager, Request) {
	t.Helper()
	m, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte(`{"candidate_id":"cand_test","candidate_hash":"` + Hash([]byte("identity")) + `","strategy_id":"strategy_test","parameters":{"retries":2}}`)
	hash := Hash([]byte("identity"))
	zero := 0
	ev := ExperimentEvidence{
		CandidateID: "cand_test", CandidateHash: hash,
		Candidate:      Evaluation{CandidateHash: hash, CandidateArtifactHash: Hash(artifact), BenchmarkID: "synthetic-v1", BenchmarkVersion: "1.0.0", BenchmarkHash: Hash([]byte("benchmark")), Split: "holdout", Metrics: map[string]any{"recall": 1.0, "sample_count": 10, "completed_count": 10}},
		Baseline:       Evaluation{CandidateHash: hash, BenchmarkID: "synthetic-v1", BenchmarkVersion: "1.0.0", BenchmarkHash: Hash([]byte("benchmark")), Split: "holdout", Metrics: map[string]any{"recall": 0.4}},
		Repeat:         Evaluation{CandidateHash: hash, CandidateArtifactHash: Hash(artifact), BenchmarkID: "synthetic-v1", BenchmarkVersion: "1.0.0", BenchmarkHash: Hash([]byte("benchmark")), Split: "holdout", Metrics: map[string]any{"recall": 1.0, "sample_count": 10, "completed_count": 10}},
		Gate:           Gate{Passed: true, Decision: "passed", RequiredTestsPassed: true, Reproducible: true},
		WorkerExitCode: &zero, ResourceMetricsSource: "synthetic fixture model",
	}
	return m, Request{Candidate: Candidate{ID: "cand_test", Hash: hash, Artifact: artifact, Kind: KindStrategy, StrategyID: "strategy_test", RiskClassification: "low", Version: "1.0.0", Problem: "known synthetic weakness", ProposedChanges: []string{"increase retry budget"}, AffectedFiles: []string{"strategy.json"}, EvidenceProvenance: map[string]any{"source": "synthetic-v1"}, Eligible: true, AutoEligible: true}, Evidence: ev}
}

func TestDisabledPolicyCreatesCompleteProposalAndDoesNotActivate(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Eligible || out.Promoted || out.ProposalPath == "" {
		t.Fatalf("unexpected result: %+v", out)
	}
	if _, err = os.Stat(out.ProposalPath); err != nil {
		t.Fatal(err)
	}
	active, err := m.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active != nil {
		t.Fatal("proposal mode changed active pointer")
	}
	for _, section := range []string{"Candidate content hash", "Evidence and provenance", "Baseline metrics", "Candidate metrics", "Integration tests", "Static analysis", "Rollback plan", "Explicit approval"} {
		b, err := os.ReadFile(out.ProposalPath)
		if err != nil {
			t.Fatal(err)
		}
		if !contains(string(b), section) {
			t.Fatalf("proposal missing %q", section)
		}
	}
}
func TestHashBoundApprovalAndManualPromotion(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := m.Approve(context.Background(), "proposal_"+r.Candidate.Hash[:16], r.Candidate, "human-reviewer")
	if err != nil {
		t.Fatal(err)
	}
	r.Approval = &approval
	out, err = m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Promoted || out.Active == nil {
		t.Fatalf("expected explicit manual promotion: %+v", out)
	}
	tamperedApproval := approval
	tamperedApproval.ApprovedBy = "attacker"
	if m.approvalValid(tamperedApproval, r.Candidate, Hash(r.Candidate.Artifact)) {
		t.Fatal("tampered approval was accepted")
	}
	proposalPath := filepath.Join(m.Root, "proposals", approval.ProposalID+".md")
	if err := os.Chmod(proposalPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proposalPath, []byte("tampered proposal"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := m.Promote(context.Background(), r); err == nil || out.Promoted {
		t.Fatalf("approval survived proposal document tampering: result=%+v err=%v", out, err)
	}
	changed := r
	changed.Candidate.Artifact = []byte(`{"candidate_id":"changed"}`)
	changed.Approval = &approval
	out, err = m.Promote(context.Background(), changed)
	if err != nil {
		t.Fatal(err)
	}
	if out.Promoted || out.Eligible {
		t.Fatal("modified candidate inherited approval")
	}
}
func TestAutoPromotionRequiresAllGates(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Promoted {
		t.Fatalf("valid auto candidate not promoted: %+v", out)
	}
	m2, r2 := fixture(t, t.TempDir())
	r2.AutoApply = true
	r2.Evidence.Gate.Passed = false
	r2.Evidence.Gate.Decision = "rejected"
	out, err = m2.Promote(context.Background(), r2)
	if err != nil {
		t.Fatal(err)
	}
	if out.Promoted || out.Eligible {
		t.Fatal("failed candidate promoted")
	}
}
func TestDryRunDoesNotMutateState(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	r.DryRun = true
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !out.WouldPromote || out.Promoted {
		t.Fatalf("unexpected dry-run: %+v", out)
	}
	entries, err := os.ReadDir(m.Root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dry run mutated promotion root: %v", entries)
	}
}
func TestRollbackRestoresExactPreviousSnapshot(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	first, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	// A second eligible version with a distinct candidate and artifact.
	r2 := r
	r2.Candidate.ID = "cand_second"
	r2.Candidate.Hash = Hash([]byte("identity-2"))
	r2.Candidate.Artifact = []byte(`{"candidate_id":"cand_second","candidate_hash":"` + r2.Candidate.Hash + `"}`)
	r2.Evidence.CandidateID = r2.Candidate.ID
	r2.Evidence.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Candidate.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Repeat.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Candidate.CandidateArtifactHash = Hash(r2.Candidate.Artifact)
	r2.Evidence.Repeat.CandidateArtifactHash = Hash(r2.Candidate.Artifact)
	second, err := m.Promote(context.Background(), r2)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Promoted {
		t.Fatalf("second promotion failed: %+v", second)
	}
	restored, err := m.Rollback(context.Background(), "", second.VersionID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.VersionID != first.VersionID || restored.SnapshotHash != first.Active.SnapshotHash {
		t.Fatalf("rollback did not restore the exact prior snapshot: restored=%+v expected=%+v", restored, first.Active)
	}
	if err = m.VerifyAudit(); err != nil {
		t.Fatal(err)
	}
}
func TestPostPromotionHealthFailureRestoresOldPointer(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	first, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	r2 := r
	r2.Candidate.ID = "cand_bad_health"
	r2.Candidate.Hash = Hash([]byte("bad-health"))
	r2.Candidate.Artifact = []byte(`{"candidate_id":"cand_bad_health","candidate_hash":"` + r2.Candidate.Hash + `"}`)
	r2.Evidence.CandidateID = r2.Candidate.ID
	r2.Evidence.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Candidate.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Repeat.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Candidate.CandidateArtifactHash = Hash(r2.Candidate.Artifact)
	r2.Evidence.Repeat.CandidateArtifactHash = Hash(r2.Candidate.Artifact)
	r2.HealthCheck = func(context.Context) error { return errors.New("health failed") }
	if _, err = m.Promote(context.Background(), r2); err == nil {
		t.Fatal("expected health check failure")
	}
	active, err := m.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active.VersionID != first.VersionID {
		t.Fatalf("old version not restored: %+v", active)
	}
}
func TestConcurrentPromotionsSerialize(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := m.Promote(context.Background(), r); errs <- err }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := m.VerifyAudit(); err != nil {
		t.Fatal(err)
	}
}
func TestInterruptedJournalRecovery(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a stale activated journal after pointer replacement.
	p := pendingTxn{New: *out.Active, Phase: "activated"}
	raw, _ := marshal(p)
	if err = atomicWrite(filepath.Join(m.Root, "state", "promotion.pending.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(m.Root, "state", "promotion.pending.json")); !os.IsNotExist(err) {
		t.Fatal("recovery journal not removed")
	}
}
func contains(s, sub string) bool {
	return len(sub) == 0 || len(s) >= len(sub) && func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}()
}

func TestAuditChainDetectsTampering(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	if _, err := m.Promote(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(m.Root, "logs", "promotion-audit.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("audit log is empty")
	}
	raw[len(raw)/2] ^= 1
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.VerifyAudit(); err == nil {
		t.Fatal("tampered audit chain was accepted")
	}
}

func TestAutoPromotionRejectsNonLowRiskCandidate(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	r.Candidate.RiskClassification = "medium"
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Promoted || out.Eligible {
		t.Fatalf("medium-risk candidate unexpectedly auto-promoted: %+v", out)
	}
}

func TestSameCandidatePromotionIsIdempotent(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	first, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Promoted || second.VersionID != first.VersionID {
		t.Fatalf("repeat promotion was not idempotent: first=%+v second=%+v", first, second)
	}
}

func TestInterruptedRollbackRecoveryCompletesAtomicPointer(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	r.AutoApply = true
	first, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	r2 := r
	r2.Candidate.ID = "cand_rollback_recovery"
	r2.Candidate.Hash = Hash([]byte("rollback-recovery"))
	r2.Candidate.Artifact = []byte(`{"candidate_id":"cand_rollback_recovery","candidate_hash":"` + r2.Candidate.Hash + `"}`)
	r2.Evidence.CandidateID = r2.Candidate.ID
	r2.Evidence.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Candidate.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Repeat.CandidateHash = r2.Candidate.Hash
	r2.Evidence.Candidate.CandidateArtifactHash = Hash(r2.Candidate.Artifact)
	r2.Evidence.Repeat.CandidateArtifactHash = Hash(r2.Candidate.Artifact)
	second, err := m.Promote(context.Background(), r2)
	if err != nil {
		t.Fatal(err)
	}
	journal := pendingTxn{Old: second.Active, New: *first.Active, Phase: "rollback_prepared"}
	journalBytes, _ := marshal(journal)
	if err = atomicWrite(filepath.Join(m.Root, "state", "rollback.pending.json"), journalBytes, 0600); err != nil {
		t.Fatal(err)
	}
	oldBytes, _ := marshal(first.Active)
	if err = atomicWrite(filepath.Join(m.Root, "state", "active.json"), oldBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	active, err := m.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active == nil || active.VersionID != first.VersionID {
		t.Fatalf("recovery did not retain complete rollback target: %+v", active)
	}
	if err = m.VerifyAudit(); err != nil {
		t.Fatal(err)
	}
}

func TestStalePromotionLockIsReclaimed(t *testing.T) {
	m, _ := fixture(t, t.TempDir())
	lockPath := filepath.Join(m.Root, "state", "promotion.lock")
	if err := os.MkdirAll(lockPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockPath, "owner"), []byte("99999999"), 0600); err != nil {
		t.Fatal(err)
	}
	unlock, err := m.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock was not released: %v", err)
	}
}

func TestReadProposalVerifiesMetadataAndRenderedDocument(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	proposalID := "proposal_" + r.Candidate.Hash[:16]
	if out.ProposalPath == "" {
		t.Fatalf("proposal missing: %+v", out)
	}
	content, err := m.ReadProposal(proposalID)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(content, r.Candidate.Hash) {
		t.Fatal("proposal content omitted candidate hash")
	}
	if err := os.Chmod(out.ProposalPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out.ProposalPath, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReadProposal(proposalID); err == nil {
		t.Fatal("tampered proposal document was accepted")
	}
}

func TestProposalMetadataTamperingInvalidatesContentHash(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	proposalID := "proposal_" + r.Candidate.Hash[:16]
	metaPath := filepath.Join(m.Root, "proposals", proposalID+".json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "known synthetic weakness", "different human-facing claim", 1)
	if tampered == string(raw) {
		t.Fatal("test fixture problem statement not found")
	}
	if err := os.Chmod(metaPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReadProposal(proposalID); err == nil {
		t.Fatal("tampered proposal metadata was accepted")
	}
	if _, err := m.Approve(context.Background(), proposalID, r.Candidate, "reviewer"); err == nil {
		t.Fatal("tampered proposal metadata received approval")
	}
	_ = out
}

func TestPromotionRejectsForgedApprovalWithoutPersistedApprovalAndAudit(t *testing.T) {
	m, r := fixture(t, t.TempDir())
	if _, err := m.Promote(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	proposalID := "proposal_" + r.Candidate.Hash[:16]
	raw, err := os.ReadFile(filepath.Join(m.Root, "proposals", proposalID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var proposal Proposal
	if err := json.Unmarshal(raw, &proposal); err != nil {
		t.Fatal(err)
	}
	approvalID := "approval_" + Hash([]byte(proposalID + "|" + r.Candidate.Hash + "|" + proposal.ArtifactHash + "|forged-reviewer"))[:16]
	forged := Approval{
		ProposalID: proposalID, CandidateID: r.Candidate.ID,
		CandidateHash: r.Candidate.Hash, ArtifactHash: proposal.ArtifactHash,
		ProposalHash: proposal.ProposalHash, ApprovedBy: "forged-reviewer",
		ApprovedAt: "2026-12-11T00:00:00Z", ApprovalID: approvalID,
	}
	forged.ApprovalHash = approvalDigest(forged)
	if m.approvalValid(forged, r.Candidate, proposal.ArtifactHash) {
		t.Fatal("forged in-memory approval accepted without persisted approval artifact")
	}

	// Even a syntactically valid immutable artifact must not authorize promotion
	// unless Approve() also recorded the corresponding append-only audit event.
	approvalBytes, err := marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeImmutable(filepath.Join(m.Root, "approvals", approvalID+".json"), approvalBytes); err != nil {
		t.Fatal(err)
	}
	if m.approvalValid(forged, r.Candidate, proposal.ArtifactHash) {
		t.Fatal("approval artifact without audit event authorized promotion")
	}
	r.Approval = &forged
	out, err := m.Promote(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Promoted || out.Active != nil {
		t.Fatalf("forged approval activated candidate: %+v", out)
	}
}

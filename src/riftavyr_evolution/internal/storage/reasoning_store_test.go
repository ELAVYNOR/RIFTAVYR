package storage

import (
	"context"
	"path/filepath"
	"testing"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestKnowledgeVersionsAreKeptForAudit(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	a := &KnowledgeVersionRecord{Version: "1.0.0", ContentHash: "aa", EntryCount: 160, FileHashes: map[string]string{"vuln_knowledge.json": "h1"}}
	b := &KnowledgeVersionRecord{Version: "1.1.0", ContentHash: "bb", EntryCount: 170, FileHashes: map[string]string{"vuln_knowledge.json": "h2"}}
	for _, r := range []*KnowledgeVersionRecord{a, a, b} {
		if err := s.RecordKnowledgeVersion(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListKnowledgeVersions(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("want 2 versions, got %d err=%v", len(got), err)
	}
	if err := s.RecordKnowledgeVersion(ctx, &KnowledgeVersionRecord{Version: "x"}); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestRootCauseValidationAndCounts(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	ok := &RootCauseRecord{ID: "rc1", RunID: "r1", OutcomeKind: "fn", VulnClass: "sqli", StageID: "stage_07", Cause: "wrong_probe", Confidence: 0.7, Rule: "R5", Evidence: []string{"e"}}
	dup := *ok
	other := &RootCauseRecord{ID: "rc2", RunID: "r1", OutcomeKind: "fp", VulnClass: "xss_dom", StageID: "stage_08", Cause: "weak_signal_trusted", Confidence: 0.6, Rule: "R7"}
	for _, r := range []*RootCauseRecord{ok, &dup, other} {
		if err := s.RecordRootCause(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := s.CountRootCauses(ctx, "r1")
	if err != nil || counts["wrong_probe"] != 1 || counts["weak_signal_trusted"] != 1 {
		t.Fatalf("unexpected counts %v err=%v", counts, err)
	}
	bad := *ok
	bad.ID, bad.Confidence = "rc3", 1.5
	if s.RecordRootCause(ctx, &bad) == nil {
		t.Fatal("confidence above 1 must be rejected")
	}
	bad.Confidence, bad.OutcomeKind = 0.5, "tp"
	if s.RecordRootCause(ctx, &bad) == nil {
		t.Fatal("non-error outcome kind must be rejected")
	}
}

func TestHypothesisLifecycleAndFailedMemory(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	h := &HypothesisRecord{HypothesisID: "hyp_aaaa", RunID: "r1", Cause: "wrong_probe", VulnClass: "sqli", StageID: "stage_07", ArtifactType: "payload", Mutation: "split", Rank: 1, RankScore: 0.4, Payload: map[string]any{"statement": "s"}}
	if err := s.UpsertHypothesis(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHypothesisStatus(ctx, "hyp_aaaa", "failed"); err != nil {
		t.Fatal(err)
	}
	h.Rank = 5
	if err := s.UpsertHypothesis(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHypothesisStatus(ctx, "hyp_aaaa", "promoted"); err == nil {
		t.Fatal("a failed hypothesis must stay closed")
	}
	ids, err := s.FailedHypothesisIDs(ctx)
	if err != nil || len(ids) != 1 || ids[0] != "hyp_aaaa" {
		t.Fatalf("failed ids %v err=%v", ids, err)
	}
	all, err := s.ListHypotheses(ctx, "")
	if err != nil || len(all) != 1 || all[0].Status != "failed" || all[0].Rank != 5 {
		t.Fatalf("unexpected list %+v err=%v", all, err)
	}
	if s.UpsertHypothesis(ctx, &HypothesisRecord{HypothesisID: "bad", RunID: "r"}) == nil {
		t.Fatal("bad id must be rejected")
	}
	if s.SetHypothesisStatus(ctx, "hyp_aaaa", "nonsense") == nil {
		t.Fatal("bad status must be rejected")
	}
}

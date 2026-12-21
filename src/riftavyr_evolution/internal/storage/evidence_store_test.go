package storage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvidencePersistsDeduplicatesAndRecovers(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "k.db")
	open := func() *Store {
		s, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.EnsureEvidenceSchema(ctx); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	if err := s.RecordRunStart(ctx, "r1", "ingest", "h"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLifecycle(ctx, "r1", "running", "ingest"); err != nil {
		t.Fatal(err)
	}
	e := &Execution{ExecutionID: "exec_1", ScanID: "s1", TargetID: "t", ObservedAt: "2026-01-01T00:00:00Z",
		RawSHA256: strings.Repeat("a", 64), RawJSON: "{}", StagesJSON: "[]",
		Records: []EvidenceRecord{{DedupKey: "k", Status: "verified", VulnClass: "sqli"}}}
	for i, want := range []bool{true, false} {
		got, err := s.SaveExecution(ctx, "r1", e)
		if err != nil || got != want {
			t.Fatalf("save %d: got %v, %v", i, got, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	defer s.Close()
	history, err := s.QueryEvidenceHistory(ctx, "t", "sqli", 10)
	if err != nil || len(history) != 1 || history[0].SeenCount != 1 {
		t.Fatalf("history: %+v, %v", history, err)
	}
	n, err := s.RecoverInterrupted(ctx)
	if err != nil || n != 1 {
		t.Fatalf("recover: %d, %v", n, err)
	}
}

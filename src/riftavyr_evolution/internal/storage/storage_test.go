package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStorageV4CandidateStrategyAndExperimentPersistence(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "storage_v3.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	ver, err := store.SchemaVersion(ctx)
	if err != nil || ver != CurrentSchemaVersion {
		t.Fatalf("expected schema v%d, got %d (err=%v)", CurrentSchemaVersion, ver, err)
	}

	mem := &StrategyMemoryRecord{
		StrategyID:       "strat_baseline_v1",
		BenchmarkID:      "bench_v1",
		Environment:      "linux",
		Status:           "succeeded",
		TotalRuns:        5,
		SuccessCount:     5,
		FailureCount:     0,
		MeanDurationMs:   14.2,
		WilsonLowerBound: 0.5655,
		Provenance:       map[string]any{"source": "unit_test"},
	}
	if err := store.UpsertStrategyMemory(ctx, mem); err != nil {
		t.Fatalf("upsert strategy memory: %v", err)
	}

	mems, q1, err := store.QueryStrategyMemory(ctx, "strat_baseline_v1")
	if err != nil || q1 != 0 || len(mems) != 1 {
		t.Fatalf("query strategy memory failed: len=%d q=%d err=%v", len(mems), q1, err)
	}

	cand := &CandidateStrategyRecord{
		CandidateID:        "cand_unit_1",
		CandidateHash:      ComputeSHA256([]byte("cand_unit_1_payload")),
		RunID:              "run_unit",
		StrategyID:         "strat_adaptive_timeout_v1",
		Version:            "1.0.0",
		TemplateName:       "adaptive_timeout_backoff",
		Classification:     "verified_benchmark_fact", // Must be forced back to "hypothesis"
		Verified:           true,                      // Must be forced back to false
		RiskClassification: "low",
		IntendedScope:      "scheduler:timeout_handling",
		Parameters:         map[string]any{"timeout_ms": 150, "max_retries": 2},
		Prerequisites:      []string{"python_worker_ready"},
		ExpectedBenefit:    map[string]any{"expected_failure_reduction": 0.4},
		ResourceCost:       map[string]any{"max_extra_latency_ms": 150},
		SearchSeed:         42,
		SearchParams:       map[string]any{"algorithm": "ucb1_grid", "budget": 12},
		Confidence:         0.72,
		SampleSize:         6,
		Provenance:         map[string]any{"opportunity_id": "opp_1"},
	}

	ins1, err := store.InsertCandidateStrategy(ctx, cand)
	if err != nil || !ins1 {
		t.Fatalf("insert candidate failed: ins=%v err=%v", ins1, err)
	}
	// Duplicate hash must deduplicate cleanly
	ins2, err := store.InsertCandidateStrategy(ctx, cand)
	if err != nil || ins2 {
		t.Fatalf("expected duplicate candidate_hash to be ignored: ins2=%v err=%v", ins2, err)
	}

	cands, q2, err := store.QueryCandidateStrategies(ctx, "", 10)
	if err != nil || q2 != 0 || len(cands) != 1 {
		t.Fatalf("query candidates failed: len=%d q=%d err=%v", len(cands), q2, err)
	}
	if cands[0].Classification != "hypothesis" || cands[0].Verified {
		t.Fatalf("candidate hypothesis invariant violated: %+v", cands[0])
	}
}

func TestExperimentRecordsAreDurableAndIntegrityChecked(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "experiments.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.RecordRunStart(ctx, "run_exp_test", "benchmark", "config-hash"); err != nil {
		t.Fatal(err)
	}

	rec := &ExperimentRecord{
		ID: "exp_test_1", RunID: "run_exp_test", CandidateID: "cand_test",
		CandidateHash: ComputeSHA256([]byte("candidate")), BenchmarkID: "bench_v1",
		BenchmarkHash: ComputeSHA256([]byte("manifest")), Status: "rejected", Decision: "rejected",
		ReportJSON: `{"decision":"rejected","reason":"false_positive_regression"}`,
	}
	inserted, err := store.InsertExperimentRecord(ctx, rec)
	if err != nil || !inserted {
		t.Fatalf("insert experiment: inserted=%v err=%v", inserted, err)
	}
	duplicate, err := store.InsertExperimentRecord(ctx, rec)
	if err != nil || duplicate {
		t.Fatalf("duplicate experiment should be idempotent: %v %v", duplicate, err)
	}
	rows, quarantined, err := store.QueryExperimentRecords(ctx, 0)
	if err != nil || quarantined != 0 || len(rows) != 1 {
		t.Fatalf("query experiment: rows=%d quarantined=%d err=%v", len(rows), quarantined, err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE experiments SET decision='passed' WHERE id='exp_test_1'`); err != nil {
		t.Fatal(err)
	}
	rows, quarantined, err = store.QueryExperimentRecords(ctx, 0)
	if err != nil || quarantined != 1 || len(rows) != 0 {
		t.Fatalf("tampered experiment was not quarantined: rows=%d q=%d err=%v", len(rows), quarantined, err)
	}
}

func TestRestoreValidatesBackupAndAtomicallyInstallsIt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.db")
	source, err := Open(ctx, sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.RecordRunStart(ctx, "run_restore_fixture", "test", ComputeSHA256([]byte("cfg"))); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(dir, "backup.db")
	if err := source.Backup(ctx, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	targetPath := filepath.Join(dir, "target", "restored.db")
	if err := Restore(ctx, backupPath, targetPath); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(ctx, targetPath)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.VerifyIntegrity(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := restored.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE run_id=?`, "run_restore_fixture").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("restored database lost source run: count=%d", count)
	}
}

func TestRestoreRejectsSamePathAndCorruptBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "same.db")
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Restore(ctx, path, path); err == nil {
		t.Fatal("restore accepted identical source and target paths")
	}

	corrupt := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("not sqlite"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(ctx, corrupt, filepath.Join(dir, "target.db")); err == nil {
		t.Fatal("restore accepted corrupt backup")
	}
}

func TestBackupRefusesActiveDatabaseAndExistingDestination(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "active.db")
	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Backup(ctx, dbPath); err == nil {
		t.Fatal("backup accepted the active database path as its destination")
	}
	existing := filepath.Join(dir, "existing.db")
	if err := os.WriteFile(existing, []byte("preserve-me"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Backup(ctx, existing); err == nil {
		t.Fatal("backup overwrote an existing destination")
	}
	raw, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "preserve-me" {
		t.Fatal("existing destination was modified")
	}
}

func TestCandidateStrategyQueryUsesStableContentAddressOrder(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "candidate-order.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	// Deliberately insert in reverse hash order and use identical timestamps.
	// Neither insertion order nor timestamp ties may affect query ordering.
	for _, item := range []struct{ id, hash string }{
		{"cand_z", "f" + ComputeSHA256([]byte("z"))[1:]},
		{"cand_a", "0" + ComputeSHA256([]byte("a"))[1:]},
	} {
		candidate := &CandidateStrategyRecord{
			CandidateID: item.id, CandidateHash: item.hash, RunID: "run_order",
			CreatedAt: "2026-12-10T00:00:00Z", StrategyID: "strat_order",
			Version: "1.0.0", TemplateName: "adaptive_timeout_backoff",
			RiskClassification: "low", IntendedScope: "scheduler:ordering",
			Parameters:      map[string]any{"max_retries": 1},
			Prerequisites:   []string{"python_worker_ready"},
			ExpectedBenefit: map[string]any{}, ResourceCost: map[string]any{},
			SearchParams: map[string]any{}, Provenance: map[string]any{},
		}
		if inserted, insertErr := store.InsertCandidateStrategy(ctx, candidate); insertErr != nil || !inserted {
			t.Fatalf("insert %s: inserted=%v err=%v", item.id, inserted, insertErr)
		}
	}

	first, quarantined, err := store.QueryCandidateStrategies(ctx, "", 10)
	if err != nil || quarantined != 0 || len(first) != 2 {
		t.Fatalf("first query: candidates=%d quarantined=%d err=%v", len(first), quarantined, err)
	}
	second, quarantined, err := store.QueryCandidateStrategies(ctx, "", 10)
	if err != nil || quarantined != 0 || len(second) != 2 {
		t.Fatalf("second query: candidates=%d quarantined=%d err=%v", len(second), quarantined, err)
	}
	for i := range first {
		if first[i].CandidateHash != second[i].CandidateHash {
			t.Fatalf("candidate order changed at %d: %s != %s", i, first[i].CandidateHash, second[i].CandidateHash)
		}
		if i > 0 && first[i-1].CandidateHash > first[i].CandidateHash {
			t.Fatalf("candidate hashes are not in ascending order: %s before %s", first[i-1].CandidateHash, first[i].CandidateHash)
		}
	}
}

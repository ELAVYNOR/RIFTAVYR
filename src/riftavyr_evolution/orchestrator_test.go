package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"riftavyr_evolution/internal/config"
	"riftavyr_evolution/internal/observer"
	"riftavyr_evolution/internal/storage"

	_ "modernc.org/sqlite"
)

func setupTestProject(t *testing.T) string {
	t.Helper()
	srcRoot, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	repoRoot := t.TempDir()
	projectRoot := filepath.Join(repoRoot, "src", "riftavyr_evolution")
	if err := os.MkdirAll(projectRoot, 0o750); err != nil {
		t.Fatalf("create isolated project root: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "INSTALLATION.txt"), []byte("test installation instructions\n"), 0o600); err != nil {
		t.Fatalf("write isolated installation instructions: %v", err)
	}

	err = filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(srcRoot, path)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		top := strings.Split(filepath.ToSlash(rel), "/")[0]
		if top == "state" || top == "logs" || top == "workspaces" || top == "releases" || top == "rollback" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "__pycache__" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		ext := filepath.Ext(d.Name())
		if ext != ".go" && ext != ".py" && ext != ".json" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		dest := filepath.Join(projectRoot, rel)
		if mkErr := os.MkdirAll(filepath.Dir(dest), 0o750); mkErr != nil {
			return mkErr
		}
		return os.WriteFile(dest, data, 0o600)
	})
	if err != nil {
		t.Fatalf("copy test project: %v", err)
	}
	return projectRoot
}

func TestPhase2PersistenceAcrossRestarts(t *testing.T) {
	root := setupTestProject(t)
	ctx := context.Background()

	ctrl1 := NewOrchestrator(root, "python3", &bytes.Buffer{})
	sum1, err := ctrl1.ExecuteLifecycle(ctx, "observe-demo", nil)
	if err != nil {
		t.Fatalf("run 1 failed: %v", err)
	}
	if sum1.AutoApplyValidatedUpgrades {
		t.Fatalf("expected AutoApplyValidatedUpgrades=false")
	}

	ctrl2 := NewOrchestrator(root, "python3", &bytes.Buffer{})
	sum2, err := ctrl2.ExecuteLifecycle(ctx, "observe-demo", nil)
	if err != nil {
		t.Fatalf("run 2 failed: %v", err)
	}
	if sum2.CrossRunSummary == nil || sum2.CrossRunSummary.TotalRuns != 2 {
		t.Fatalf("expected 2 persistent runs across restart, got %+v", sum2.CrossRunSummary)
	}
	if sum2.CrossRunSummary.TotalObservations < 6 {
		t.Fatalf("expected observations from both runs to persist, got %d", sum2.CrossRunSummary.TotalObservations)
	}
	if sum2.CrossRunSummary.NegativeEvidenceCount < 2 {
		t.Fatalf("expected failed observations recorded as negative evidence, got %d", sum2.CrossRunSummary.NegativeEvidenceCount)
	}
}

func TestPhase2SchemaMigrationFromV1ToV4(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v1_legacy.db")
	ctx := context.Background()

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, description TEXT NOT NULL);
		INSERT INTO schema_migrations VALUES (1, '2026-12-01T00:00:00Z', 'migration_v1');
		CREATE TABLE runs (run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT, command TEXT NOT NULL, status TEXT NOT NULL, degraded INTEGER NOT NULL DEFAULT 0, config_hash TEXT NOT NULL);
		INSERT INTO runs VALUES ('run_v1', '2026-12-01T00:00:00Z', '2026-12-01T00:00:01Z', 'self-check', 'ok', 0, 'abc');
		CREATE TABLE observations (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, timestamp TEXT NOT NULL, component TEXT NOT NULL, operation TEXT NOT NULL, duration_ms INTEGER NOT NULL, status TEXT NOT NULL, heap_alloc_bytes INTEGER NOT NULL DEFAULT 0, input_fingerprint TEXT NOT NULL, output_fingerprint TEXT NOT NULL, provenance_json TEXT NOT NULL);
		INSERT INTO observations VALUES ('obs_v1', 'run_v1', '2026-12-01T00:00:00Z', 'worker', 'ping', 5, 'success', 1024, '1111', '2222', '{"v":1}');
	`)
	if err != nil {
		t.Fatalf("seed v1 db: %v", err)
	}
	_ = rawDB.Close()

	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("migrate v1->v4 failed: %v", err)
	}
	defer store.Close()

	ver, err := store.SchemaVersion(ctx)
	if err != nil || ver != storage.CurrentSchemaVersion {
		t.Fatalf("expected schema version %d, got %d (err=%v)", storage.CurrentSchemaVersion, ver, err)
	}

	obs, quarantined, err := store.QueryObservations(ctx, storage.QueryFilter{})
	if err != nil || quarantined != 0 || len(obs) != 1 || obs[0].ID != "obs_v1" {
		t.Fatalf("expected migrated v1 observation intact without quarantine, got len=%d quarantined=%d err=%v", len(obs), quarantined, err)
	}
}

func TestPhase2TransactionRollbackAndIdempotency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tx_idemp.db")
	ctx := context.Background()
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	_ = store.RecordRunStart(ctx, "run_tx", "test", "cfg")

	err = store.WithTx(ctx, func(tx *sql.Tx) error {
		_, execErr := tx.ExecContext(ctx,
			`INSERT INTO runs (run_id, started_at, command, status, degraded, config_hash) VALUES ('run_rolled_back', '2026-12-10T00:00:00Z', 'test', 'running', 0, 'cfg')`)
		if execErr != nil {
			return execErr
		}
		return errors.New("simulated mid-transaction failure")
	})
	if err == nil {
		t.Fatalf("expected transaction error")
	}
	sum, _ := store.GetCrossRunSummary(ctx)
	if sum.TotalRuns != 1 {
		t.Fatalf("expected rolled-back run not to persist, got TotalRuns=%d", sum.TotalRuns)
	}

	o := observer.New(store, "run_tx", "linux")
	_, ins1, err := o.RecordEvent(ctx, "comp", "op", "success", 10*time.Millisecond, []byte("in"), []byte("out"), "s1", "b1", "stable_dedup_key_1", nil)
	if err != nil || !ins1 {
		t.Fatalf("first insert failed: ins=%v err=%v", ins1, err)
	}
	_, ins2, err := o.RecordEvent(ctx, "comp", "op", "success", 10*time.Millisecond, []byte("in"), []byte("out"), "s1", "b1", "stable_dedup_key_1", nil)
	if err != nil || ins2 {
		t.Fatalf("expected duplicate write to be deduplicated (ins2=false), got ins2=%v err=%v", ins2, err)
	}
}

func TestPhase2IntegrityTamperQuarantineAndSecretRedaction(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "integrity_secret.db")
	ctx := context.Background()
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	_ = store.RecordRunStart(ctx, "run_sec", "test", "cfg")
	o := observer.New(store, "run_sec", "linux")

	rec, _, err := o.RecordEvent(
		ctx,
		"worker",
		"api_key=sk-1234567890abcdef1234567890",
		"success",
		5*time.Millisecond,
		[]byte("in"),
		[]byte("out"),
		"",
		"",
		"dedup_secret_test",
		map[string]any{"authorization": "Bearer supersecrettoken123", "safe": "ok"},
	)
	if err != nil {
		t.Fatalf("record secret event: %v", err)
	}
	if !rec.SecretsRedacted || strings.Contains(rec.Operation, "sk-123456") {
		t.Fatalf("expected secrets to be redacted before persistence, got op=%q redacted=%v", rec.Operation, rec.SecretsRedacted)
	}

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	_, err = rawDB.Exec(`UPDATE observations SET status = 'tampered_status' WHERE id = ?`, rec.ID)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("tamper update: %v", err)
	}

	validObs, quarantined, err := store.QueryObservations(ctx, storage.QueryFilter{})
	if err != nil {
		t.Fatalf("query observations: %v", err)
	}
	if quarantined != 1 || len(validObs) != 0 {
		t.Fatalf("expected 1 tampered record quarantined and 0 returned, got valid=%d quarantined=%d", len(validObs), quarantined)
	}
}

func TestPhase2RetentionBackupRestoreAndDegradedWorker(t *testing.T) {
	root := setupTestProject(t)
	ctx := context.Background()

	degradedCtrl := NewOrchestrator(root, "/nonexistent/python3_missing", &bytes.Buffer{})
	degSum, err := degradedCtrl.ExecuteLifecycle(ctx, "observe-demo", nil)
	if err != nil {
		t.Fatalf("expected degraded mode to remain operational without error, got: %v", err)
	}
	if !degSum.Degraded || degSum.AutoApplyValidatedUpgrades {
		t.Fatalf("expected Degraded=true and AutoApplyValidatedUpgrades=false, got %+v", degSum)
	}

	backupPath := filepath.Join(root, "state", "test_backup.db")
	okCtrl := NewOrchestrator(root, "python3", &bytes.Buffer{})
	if _, err := okCtrl.ExecuteLifecycle(ctx, "backup", map[string]string{"dest": backupPath}); err != nil {
		t.Fatalf("backup failed: %v", err)
	}

	if err := os.WriteFile(degSum.DBPath, []byte("corrupted bytes"), 0o600); err != nil {
		t.Fatalf("corrupt active db: %v", err)
	}
	if _, err := okCtrl.ExecuteLifecycle(ctx, "restore", map[string]string{"src": backupPath}); err != nil {
		t.Fatalf("restore failed: %v", err)
	}

	store, err := storage.Open(ctx, degSum.DBPath)
	if err != nil {
		t.Fatalf("reopen restored db: %v", err)
	}
	defer store.Close()

	_ = store.RecordRunStart(ctx, "run_bulk", "bulk", "cfg")
	o := observer.New(store, "run_bulk", "linux")
	for i := 0; i < 30; i++ {
		_, _, _ = o.RecordEvent(ctx, "bulk_comp", "step", "success", time.Millisecond, []byte("a"), []byte("b"), "", "", fmt.Sprintf("bulk_%d", i), nil)
	}
	deleted, err := store.EnforceRetention(ctx, 30, 12)
	if err != nil || deleted == 0 {
		t.Fatalf("expected retention pruning to delete excess raw rows, deleted=%d err=%v", deleted, err)
	}
	sum, _ := store.GetCrossRunSummary(ctx)
	if sum.NegativeEvidenceCount < 1 {
		t.Fatalf("expected negative evidence to be preserved across retention pruning")
	}

	_ = os.WriteFile(filepath.Join(root, "config", "settings.py"), []byte("AUTO_APPLY_VALIDATED_UPGRADES = 'yes'\n"), 0o600)
	malformedCfg := config.Load(ctx, root, "python3")
	if malformedCfg.AutoApplyValidatedUpgrades || !malformedCfg.ConfigDegraded {
		t.Fatalf("expected malformed settings.py to fail closed, got %+v", malformedCfg)
	}
}

func TestPhase3AbstentionAndDeterministicCandidateGeneration(t *testing.T) {
	root := setupTestProject(t)
	ctx := context.Background()
	ctrl := NewOrchestrator(root, "python3", &bytes.Buffer{})

	// 1. Empty database -> must abstain when evidence is insufficient
	abstainSum, err := ctrl.ExecuteLifecycle(ctx, "discover", map[string]string{"seed": "42"})
	if err != nil {
		t.Fatalf("discover on empty db failed: %v", err)
	}
	if abstained, _ := abstainSum.WorkerResult["abstained"].(bool); !abstained {
		t.Fatalf("expected discover to abstain on insufficient evidence, got %+v", abstainSum.WorkerResult)
	}
	if len(abstainSum.CandidateStrategies) != 0 {
		t.Fatalf("expected 0 candidates when abstaining, got %d", len(abstainSum.CandidateStrategies))
	}

	// 2. Seed synthetic runs containing known timeout failures & coverage gaps
	for i := 0; i < 3; i++ {
		if _, err := ctrl.ExecuteLifecycle(ctx, "observe-demo", nil); err != nil {
			t.Fatalf("observe-demo %d failed: %v", i, err)
		}
	}

	// Capture settings.py hash before discovery to prove candidate generation cannot alter active files
	settingsBefore, _ := os.ReadFile(filepath.Join(root, "config", "settings.py"))

	disc1, err := ctrl.ExecuteLifecycle(ctx, "discover", map[string]string{"seed": "42"})
	if err != nil {
		t.Fatalf("discover run 1 failed: %v", err)
	}
	if len(disc1.CandidateStrategies) < 2 {
		t.Fatalf("expected at least 2 distinct candidate strategies, got %d", len(disc1.CandidateStrategies))
	}
	for _, c := range disc1.CandidateStrategies {
		if c.Classification != "hypothesis" || c.Verified || c.Status != "pending_evaluation" {
			t.Fatalf("candidate must remain an unverified hypothesis: %+v", c)
		}
	}

	// 3. Repeat discover with identical seed -> must produce identical deterministic hashes and deduplicate in SQLite
	disc2, err := ctrl.ExecuteLifecycle(ctx, "discover", map[string]string{"seed": "42"})
	if err != nil {
		t.Fatalf("discover run 2 failed: %v", err)
	}
	if len(disc2.CandidateStrategies) != len(disc1.CandidateStrategies) {
		t.Fatalf("expected deterministic candidate deduplication (%d vs %d)", len(disc2.CandidateStrategies), len(disc1.CandidateStrategies))
	}
	for i := range disc1.CandidateStrategies {
		if disc1.CandidateStrategies[i].CandidateHash != disc2.CandidateStrategies[i].CandidateHash {
			t.Fatalf("non-deterministic candidate hash at %d: %s vs %s", i, disc1.CandidateStrategies[i].CandidateHash, disc2.CandidateStrategies[i].CandidateHash)
		}
	}

	// 4. Verify active settings.py was never touched and no releases/ directory was created
	settingsAfter, _ := os.ReadFile(filepath.Join(root, "config", "settings.py"))
	if !bytes.Equal(settingsBefore, settingsAfter) {
		t.Fatalf("candidate generation modified settings.py")
	}
	if _, err := os.Stat(filepath.Join(root, "releases")); err == nil {
		t.Fatalf("candidate generation must not create or mutate active releases")
	}
}

func TestPhase4BenchmarkLifecyclePersistsQualityGateEvidence(t *testing.T) {
	root := setupTestProject(t)
	ctx := context.Background()
	ctrl := NewOrchestrator(root, "python3", &bytes.Buffer{})
	for i := 0; i < 3; i++ {
		if _, err := ctrl.ExecuteLifecycle(ctx, "observe-demo", nil); err != nil {
			t.Fatalf("seed observations: %v", err)
		}
	}
	discovered, err := ctrl.ExecuteLifecycle(ctx, "discover", map[string]string{"seed": "42"})
	if err != nil {
		t.Fatalf("discover candidates: %v", err)
	}
	if len(discovered.CandidateStrategies) == 0 {
		t.Fatal("expected Phase 3 candidates")
	}
	result, err := ctrl.ExecuteLifecycle(ctx, "benchmark", nil)
	if err != nil {
		t.Fatalf("Phase 4 benchmark: %v", err)
	}
	if result.ExperimentReport == nil {
		t.Fatal("missing experiment report")
	}
	if result.ExperimentReport.Completed == 0 {
		t.Fatalf("expected at least one completed evaluation: %+v", result.ExperimentReport)
	}
	if len(result.ExperimentRecords) == 0 {
		t.Fatal("expected durable experiment records")
	}
	for _, record := range result.ExperimentRecords {
		if record.BenchmarkHash == "" || record.RecordHash == "" {
			t.Fatalf("experiment record missing integrity metadata: %+v", record)
		}
	}
	// Phase 4 evaluates and records; it must not promote or rewrite candidate hypotheses.
	after, _, err := func() ([]storage.CandidateStrategyRecord, int, error) {
		store, openErr := storage.Open(ctx, result.DBPath)
		if openErr != nil {
			return nil, 0, openErr
		}
		defer store.Close()
		return store.QueryCandidateStrategies(ctx, "", 0)
	}()
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range after {
		if candidate.Verified || candidate.Classification != "hypothesis" || candidate.Status != "pending_evaluation" {
			t.Fatalf("Phase 4 must not promote candidates: %+v", candidate)
		}
	}
}

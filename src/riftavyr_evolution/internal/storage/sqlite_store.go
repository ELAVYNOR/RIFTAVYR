package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const CurrentSchemaVersion = 5

// KnowledgeTier explicitly separates raw telemetry from derived or verified knowledge.
type KnowledgeTier string

const (
	TierRawObservation        KnowledgeTier = "raw_observation"
	TierDerivedMetric         KnowledgeTier = "derived_metric"
	TierHypothesis            KnowledgeTier = "hypothesis"
	TierVerifiedBenchmarkFact KnowledgeTier = "verified_benchmark_fact"
	TierAcceptedKnowledge     KnowledgeTier = "accepted_knowledge"
)

// ObservationRecord represents a single versioned execution observation.
type ObservationRecord struct {
	ID                string         `json:"id"`
	RunID             string         `json:"run_id"`
	Timestamp         string         `json:"timestamp"`
	Component         string         `json:"component"`
	Operation         string         `json:"operation"`
	DurationMs        int64          `json:"duration_ms"`
	Status            string         `json:"status"`
	HeapAllocBytes    uint64         `json:"heap_alloc_bytes"`
	InputFingerprint  string         `json:"input_fingerprint"`
	OutputFingerprint string         `json:"output_fingerprint"`
	DedupKey          string         `json:"dedup_key"`
	Environment       string         `json:"environment"`
	StrategyID        string         `json:"strategy_id"`
	BenchmarkID       string         `json:"benchmark_id"`
	NegativeEvidence  bool           `json:"negative_evidence"`
	SecretsRedacted   bool           `json:"secrets_redacted"`
	Provenance        map[string]any `json:"provenance"`
	RecordHash        string         `json:"record_hash"`
}

// KnowledgeRecord represents classified knowledge derived or verified across runs.
type KnowledgeRecord struct {
	ID               string         `json:"id"`
	CreatedAt        string         `json:"created_at"`
	UpdatedAt        string         `json:"updated_at"`
	Tier             KnowledgeTier  `json:"tier"`
	StrategyID       string         `json:"strategy_id"`
	BenchmarkID      string         `json:"benchmark_id"`
	Environment      string         `json:"environment"`
	Component        string         `json:"component"`
	Summary          string         `json:"summary"`
	NegativeEvidence bool           `json:"negative_evidence"`
	Confidence       float64        `json:"confidence"`
	SampleSize       int            `json:"sample_size"`
	DedupKey         string         `json:"dedup_key"`
	Provenance       map[string]any `json:"provenance"`
	RecordHash       string         `json:"record_hash"`
}

// StrategyMemoryRecord tracks where a strategy succeeded, failed, or remains untested.
type StrategyMemoryRecord struct {
	MemoryKey        string         `json:"memory_key"`
	StrategyID       string         `json:"strategy_id"`
	BenchmarkID      string         `json:"benchmark_id"`
	Environment      string         `json:"environment"`
	Status           string         `json:"status"`
	TotalRuns        int            `json:"total_runs"`
	SuccessCount     int            `json:"success_count"`
	FailureCount     int            `json:"failure_count"`
	MeanDurationMs   float64        `json:"mean_duration_ms"`
	WilsonLowerBound float64        `json:"wilson_lower_bound"`
	UpdatedAt        string         `json:"updated_at"`
	Provenance       map[string]any `json:"provenance"`
	RecordHash       string         `json:"record_hash"`
}

// CandidateStrategyRecord stores an isolated candidate strategy hypothesis awaiting Phase 4 evaluation.
type CandidateStrategyRecord struct {
	CandidateID        string         `json:"candidate_id"`
	CandidateHash      string         `json:"candidate_hash"`
	RunID              string         `json:"run_id"`
	CreatedAt          string         `json:"created_at"`
	StrategyID         string         `json:"strategy_id"`
	Version            string         `json:"version"`
	TemplateName       string         `json:"template_name"`
	Classification     string         `json:"classification"`
	Verified           bool           `json:"verified"`
	Status             string         `json:"status"`
	RiskClassification string         `json:"risk_classification"`
	IntendedScope      string         `json:"intended_scope"`
	Parameters         map[string]any `json:"parameters"`
	Prerequisites      []string       `json:"prerequisites"`
	ExpectedBenefit    map[string]any `json:"expected_benefit"`
	ResourceCost       map[string]any `json:"resource_cost"`
	SearchSeed         int            `json:"search_seed"`
	SearchParams       map[string]any `json:"search_params"`
	Confidence         float64        `json:"confidence"`
	SampleSize         int            `json:"sample_size"`
	Provenance         map[string]any `json:"provenance"`
	RecordHash         string         `json:"record_hash"`
}

// ExperimentRecord is an immutable, hash-verified Phase 4 evaluation record.
type ExperimentRecord struct {
	ID            string `json:"id"`
	RunID         string `json:"run_id"`
	CandidateID   string `json:"candidate_id"`
	CandidateHash string `json:"candidate_hash"`
	BenchmarkID   string `json:"benchmark_id"`
	BenchmarkHash string `json:"benchmark_hash"`
	Status        string `json:"status"`
	Decision      string `json:"decision"`
	CreatedAt     string `json:"created_at"`
	ReportJSON    string `json:"report_json"`
	RecordHash    string `json:"record_hash"`
}

// QueryFilter supports querying observations and knowledge across runs.
type QueryFilter struct {
	StrategyID  string
	BenchmarkID string
	Environment string
	Component   string
	Tier        KnowledgeTier
	Since       string
	Until       string
	Limit       int
}

// CrossRunSummary provides aggregated persistent metrics surviving restarts.
type CrossRunSummary struct {
	TotalRuns                int            `json:"total_runs"`
	TotalObservations        int            `json:"total_observations"`
	FailedObservations       int            `json:"failed_observations"`
	NegativeEvidenceCount    int            `json:"negative_evidence_count"`
	VerifiedFactsCount       int            `json:"verified_facts_count"`
	AcceptedKnowledgeCount   int            `json:"accepted_knowledge_count"`
	CandidateHypothesesCount int            `json:"candidate_hypotheses_count"`
	StrategyMemoryCount      int            `json:"strategy_memory_count"`
	QuarantinedRecordsCount  int            `json:"quarantined_records_count"`
	ObservationsByComponent  map[string]int `json:"observations_by_component"`
	ObservationsByStatus     map[string]int `json:"observations_by_status"`
}

// Store wraps the SQLite database with schema migrations, transactions, integrity checks, and retention.
type Store struct {
	dbPath string
	db     *sql.DB
}

// Open opens (or creates) the SQLite database, enforces pragmas, and runs migrations up to CurrentSchemaVersion.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}

	dbURL := &url.URL{Scheme: "file", Path: dbPath}
	query := dbURL.Query()
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "foreign_keys(ON)")
	query.Add("_pragma", "busy_timeout(5000)")
	query.Add("_pragma", "synchronous(FULL)")
	dbURL.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", dbURL.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{dbPath: dbPath, db: db}
	if err := s.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DBPath returns the path to the SQLite database file.
func (s *Store) DBPath() string {
	return s.dbPath
}

// SchemaVersion returns the current applied schema version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&exists)
	if err != nil || exists == 0 {
		return 0, err
	}
	var version int
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version)
	return version, err
}

// Migrate upgrades the SQLite schema sequentially from any prior supported version.
func (s *Store) Migrate(ctx context.Context) error {
	current, err := s.SchemaVersion(ctx)
	if err != nil {
		return fmt.Errorf("check schema version: %w", err)
	}
	if current > CurrentSchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", current, CurrentSchemaVersion)
	}

	for next := current + 1; next <= CurrentSchemaVersion; next++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration v%d: %w", next, err)
		}

		var migErr error
		switch next {
		case 1:
			migErr = applyMigrationV1(ctx, tx)
		case 2:
			migErr = applyMigrationV2(ctx, tx)
		case 3:
			migErr = applyMigrationV3(ctx, tx)
		case 4:
			migErr = applyMigrationV4(ctx, tx)
		case 5:
			migErr = applyMigrationV5(ctx, tx)
		default:
			migErr = fmt.Errorf("unknown migration version %d", next)
		}

		if migErr != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration v%d: %w", next, migErr)
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?)`,
			next, time.Now().UTC().Format(time.RFC3339Nano), fmt.Sprintf("migration_v%d", next),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration v%d: %w", next, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration v%d: %w", next, err)
		}
	}
	return nil
}

func applyMigrationV4(ctx context.Context, tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS experiments (
			id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			candidate_id TEXT NOT NULL,
			candidate_hash TEXT NOT NULL,
			benchmark_id TEXT NOT NULL,
			benchmark_hash TEXT NOT NULL,
			status TEXT NOT NULL,
			decision TEXT NOT NULL,
			created_at TEXT NOT NULL,
			report_json TEXT NOT NULL,
			record_hash TEXT NOT NULL,
			FOREIGN KEY(run_id) REFERENCES runs(run_id)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_experiments_candidate ON experiments(candidate_hash, created_at);`,
		`CREATE INDEX IF NOT EXISTS idx_experiments_benchmark ON experiments(benchmark_id, created_at);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func applyMigrationV1(ctx context.Context, tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TEXT NOT NULL,
			description TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS runs (
			run_id TEXT PRIMARY KEY,
			started_at TEXT NOT NULL,
			finished_at TEXT,
			command TEXT NOT NULL,
			status TEXT NOT NULL,
			degraded INTEGER NOT NULL DEFAULT 0,
			config_hash TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS observations (
			id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			timestamp TEXT NOT NULL,
			component TEXT NOT NULL,
			operation TEXT NOT NULL,
			duration_ms INTEGER NOT NULL,
			status TEXT NOT NULL,
			heap_alloc_bytes INTEGER NOT NULL DEFAULT 0,
			input_fingerprint TEXT NOT NULL,
			output_fingerprint TEXT NOT NULL,
			provenance_json TEXT NOT NULL,
			FOREIGN KEY(run_id) REFERENCES runs(run_id)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_obs_run_id ON observations(run_id);`,
		`CREATE INDEX IF NOT EXISTS idx_obs_component_ts ON observations(component, timestamp);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func applyMigrationV2(ctx context.Context, tx *sql.Tx) error {
	alterStmts := []string{
		`ALTER TABLE observations ADD COLUMN dedup_key TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE observations ADD COLUMN environment TEXT NOT NULL DEFAULT 'local';`,
		`ALTER TABLE observations ADD COLUMN strategy_id TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE observations ADD COLUMN benchmark_id TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE observations ADD COLUMN negative_evidence INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE observations ADD COLUMN secrets_redacted INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE observations ADD COLUMN record_hash TEXT NOT NULL DEFAULT '';`,
	}
	for _, stmt := range alterStmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}

	rows, err := tx.QueryContext(ctx, `SELECT id, run_id, timestamp, component, operation, duration_ms, status, heap_alloc_bytes, input_fingerprint, output_fingerprint, provenance_json FROM observations WHERE record_hash = ''`)
	if err != nil {
		return err
	}
	type v1Row struct {
		id, runID, ts, comp, op, status, inFP, outFP, provJSON string
		dur                                                    int64
		heap                                                   uint64
	}
	var existing []v1Row
	for rows.Next() {
		var r v1Row
		if err := rows.Scan(&r.id, &r.runID, &r.ts, &r.comp, &r.op, &r.dur, &r.status, &r.heap, &r.inFP, &r.outFP, &r.provJSON); err != nil {
			_ = rows.Close()
			return err
		}
		existing = append(existing, r)
	}
	_ = rows.Close()

	for _, r := range existing {
		hash := computeObservationHash(r.id, r.runID, r.ts, r.comp, r.op, r.dur, r.status, r.heap, r.inFP, r.outFP, "local", "", "", false, r.provJSON)
		if _, err := tx.ExecContext(ctx, `UPDATE observations SET dedup_key = ?, record_hash = ? WHERE id = ?`, r.id, hash, r.id); err != nil {
			return err
		}
	}

	createStmts := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_obs_dedup_key ON observations(dedup_key);`,
		`CREATE INDEX IF NOT EXISTS idx_obs_strategy_bench ON observations(strategy_id, benchmark_id, environment);`,
		`CREATE TABLE IF NOT EXISTS knowledge_records (
			id TEXT PRIMARY KEY,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			tier TEXT NOT NULL,
			strategy_id TEXT NOT NULL,
			benchmark_id TEXT NOT NULL,
			environment TEXT NOT NULL,
			component TEXT NOT NULL,
			summary TEXT NOT NULL,
			negative_evidence INTEGER NOT NULL DEFAULT 0,
			confidence REAL NOT NULL DEFAULT 0.0,
			sample_size INTEGER NOT NULL DEFAULT 0,
			dedup_key TEXT NOT NULL UNIQUE,
			provenance_json TEXT NOT NULL,
			record_hash TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_know_query ON knowledge_records(tier, strategy_id, benchmark_id, environment, component, updated_at);`,
		`CREATE TABLE IF NOT EXISTS quarantined_records (
			quarantine_id INTEGER PRIMARY KEY AUTOINCREMENT,
			quarantined_at TEXT NOT NULL,
			source_table TEXT NOT NULL,
			source_id TEXT NOT NULL,
			reason TEXT NOT NULL,
			raw_snapshot TEXT NOT NULL
		);`,
	}
	for _, stmt := range createStmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func applyMigrationV3(ctx context.Context, tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS strategy_memory (
			memory_key TEXT PRIMARY KEY,
			strategy_id TEXT NOT NULL,
			benchmark_id TEXT NOT NULL,
			environment TEXT NOT NULL,
			status TEXT NOT NULL,
			total_runs INTEGER NOT NULL DEFAULT 0,
			success_count INTEGER NOT NULL DEFAULT 0,
			failure_count INTEGER NOT NULL DEFAULT 0,
			mean_duration_ms REAL NOT NULL DEFAULT 0.0,
			wilson_lower_bound REAL NOT NULL DEFAULT 0.0,
			updated_at TEXT NOT NULL,
			provenance_json TEXT NOT NULL,
			record_hash TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_strat_mem_lookup ON strategy_memory(strategy_id, benchmark_id, environment);`,
		`CREATE TABLE IF NOT EXISTS candidate_strategies (
			candidate_id TEXT PRIMARY KEY,
			candidate_hash TEXT NOT NULL UNIQUE,
			run_id TEXT NOT NULL,
			created_at TEXT NOT NULL,
			strategy_id TEXT NOT NULL,
			version TEXT NOT NULL,
			template_name TEXT NOT NULL,
			classification TEXT NOT NULL,
			verified INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL,
			risk_classification TEXT NOT NULL,
			intended_scope TEXT NOT NULL,
			parameters_json TEXT NOT NULL,
			prerequisites_json TEXT NOT NULL,
			expected_benefit_json TEXT NOT NULL,
			resource_cost_json TEXT NOT NULL,
			search_seed INTEGER NOT NULL,
			search_params_json TEXT NOT NULL,
			confidence REAL NOT NULL DEFAULT 0.0,
			sample_size INTEGER NOT NULL DEFAULT 0,
			provenance_json TEXT NOT NULL,
			record_hash TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_cand_strategy ON candidate_strategies(strategy_id, status, created_at);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// ComputeSHA256 returns a lowercase hex SHA-256 digest of data.
func ComputeSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func computeObservationHash(id, runID, ts, comp, op string, dur int64, status string, heap uint64, inFP, outFP, env, stratID, benchID string, neg bool, provJSON string) string {
	canonical := fmt.Sprintf("obs:v2|%s|%s|%s|%s|%s|%d|%s|%d|%s|%s|%s|%s|%s|%t|%s",
		id, runID, ts, comp, op, dur, status, heap, inFP, outFP, env, stratID, benchID, neg, provJSON)
	return ComputeSHA256([]byte(canonical))
}

func computeKnowledgeHash(id, createdAt, updatedAt string, tier KnowledgeTier, stratID, benchID, env, comp, summary string, neg bool, conf float64, sample int, provJSON string) string {
	canonical := fmt.Sprintf("know:v2|%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%.6f|%d|%s",
		id, createdAt, updatedAt, tier, stratID, benchID, env, comp, summary, neg, conf, sample, provJSON)
	return ComputeSHA256([]byte(canonical))
}

func computeStrategyMemoryHash(memKey, stratID, benchID, env, status string, total, succ, fail int, meanDur, wilson float64, updatedAt, provJSON string) string {
	canonical := fmt.Sprintf("smem:v3|%s|%s|%s|%s|%s|%d|%d|%d|%.4f|%.6f|%s|%s",
		memKey, stratID, benchID, env, status, total, succ, fail, meanDur, wilson, updatedAt, provJSON)
	return ComputeSHA256([]byte(canonical))
}

func computeCandidateRecordHash(candID, candHash, runID, createdAt, stratID, ver, tmpl, class string, verified bool, status, risk, scope, paramsJSON, prereqJSON, benefitJSON, costJSON string, seed int, searchJSON string, conf float64, sample int, provJSON string) string {
	canonical := fmt.Sprintf("cand:v3|%s|%s|%s|%s|%s|%s|%s|%s|%t|%s|%s|%s|%s|%s|%s|%s|%d|%s|%.6f|%d|%s",
		candID, candHash, runID, createdAt, stratID, ver, tmpl, class, verified, status, risk, scope, paramsJSON, prereqJSON, benefitJSON, costJSON, seed, searchJSON, conf, sample, provJSON)
	return ComputeSHA256([]byte(canonical))
}

// WithTx executes fn inside an atomic SQLite transaction, rolling back on any error.
func (s *Store) WithTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// RecordRunStart inserts or updates a run header idempotently.
func (s *Store) RecordRunStart(ctx context.Context, runID, command, configHash string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO runs (run_id, started_at, command, status, degraded, config_hash)
		 VALUES (?, ?, ?, 'running', 0, ?)
		 ON CONFLICT(run_id) DO NOTHING`,
		runID, time.Now().UTC().Format(time.RFC3339Nano), command, configHash,
	)
	return err
}

// RecordRunFinish updates a run's terminal state.
func (s *Store) RecordRunFinish(ctx context.Context, runID, status string, degraded bool) error {
	degInt := 0
	if degraded {
		degInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE runs SET finished_at = ?, status = ?, degraded = ? WHERE run_id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), status, degInt, runID,
	)
	return err
}

// InsertObservation sanitizes secrets, computes SHA-256 integrity hash, and writes idempotently via dedup_key.
func (s *Store) InsertObservation(ctx context.Context, obs *ObservationRecord) (bool, error) {
	if obs.ID == "" || obs.RunID == "" || obs.Component == "" || obs.Operation == "" {
		return false, errors.New("observation missing required identity fields")
	}
	if obs.Timestamp == "" {
		obs.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if obs.Environment == "" {
		obs.Environment = "local"
	}
	if obs.DedupKey == "" {
		obs.DedupKey = obs.ID
	}

	cleanComp, r1 := SanitizeString(obs.Component)
	cleanOp, r2 := SanitizeString(obs.Operation)
	cleanStatus, r3 := SanitizeString(obs.Status)
	provJSON, r4, err := MarshalSanitizedJSON(obs.Provenance)
	if err != nil {
		return false, fmt.Errorf("sanitize provenance: %w", err)
	}
	obs.Component = cleanComp
	obs.Operation = cleanOp
	obs.Status = cleanStatus
	obs.SecretsRedacted = obs.SecretsRedacted || r1 || r2 || r3 || r4

	if (obs.Status == "failed" || obs.Status == "incomplete") && (obs.StrategyID != "" || obs.BenchmarkID != "") {
		obs.NegativeEvidence = true
	}

	obs.RecordHash = computeObservationHash(
		obs.ID, obs.RunID, obs.Timestamp, obs.Component, obs.Operation,
		obs.DurationMs, obs.Status, obs.HeapAllocBytes,
		obs.InputFingerprint, obs.OutputFingerprint,
		obs.Environment, obs.StrategyID, obs.BenchmarkID,
		obs.NegativeEvidence, provJSON,
	)

	negInt := 0
	if obs.NegativeEvidence {
		negInt = 1
	}
	redInt := 0
	if obs.SecretsRedacted {
		redInt = 1
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO observations (
			id, run_id, timestamp, component, operation, duration_ms, status,
			heap_alloc_bytes, input_fingerprint, output_fingerprint, provenance_json,
			dedup_key, environment, strategy_id, benchmark_id, negative_evidence,
			secrets_redacted, record_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(dedup_key) DO NOTHING`,
		obs.ID, obs.RunID, obs.Timestamp, obs.Component, obs.Operation, obs.DurationMs, obs.Status,
		obs.HeapAllocBytes, obs.InputFingerprint, obs.OutputFingerprint, provJSON,
		obs.DedupKey, obs.Environment, obs.StrategyID, obs.BenchmarkID, negInt,
		redInt, obs.RecordHash,
	)
	if err != nil {
		return false, fmt.Errorf("insert observation: %w", err)
	}
	affected, err := res.RowsAffected()
	return affected > 0, err
}

// UpsertKnowledgeRecord stores classified knowledge with secret redaction, provenance, and SHA-256 hash.
func (s *Store) UpsertKnowledgeRecord(ctx context.Context, rec *KnowledgeRecord) error {
	if rec.ID == "" || rec.Tier == "" || rec.DedupKey == "" {
		return errors.New("knowledge record missing required fields (id, tier, dedup_key)")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if rec.CreatedAt == "" {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	if rec.Environment == "" {
		rec.Environment = "local"
	}

	cleanSummary, _ := SanitizeString(rec.Summary)
	rec.Summary = cleanSummary
	provJSON, _, err := MarshalSanitizedJSON(rec.Provenance)
	if err != nil {
		return fmt.Errorf("sanitize knowledge provenance: %w", err)
	}

	rec.RecordHash = computeKnowledgeHash(
		rec.ID, rec.CreatedAt, rec.UpdatedAt, rec.Tier,
		rec.StrategyID, rec.BenchmarkID, rec.Environment, rec.Component,
		rec.Summary, rec.NegativeEvidence, rec.Confidence, rec.SampleSize, provJSON,
	)

	negInt := 0
	if rec.NegativeEvidence {
		negInt = 1
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO knowledge_records (
			id, created_at, updated_at, tier, strategy_id, benchmark_id,
			environment, component, summary, negative_evidence, confidence,
			sample_size, dedup_key, provenance_json, record_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(dedup_key) DO UPDATE SET
			updated_at = excluded.updated_at,
			tier = excluded.tier,
			summary = excluded.summary,
			negative_evidence = excluded.negative_evidence,
			confidence = excluded.confidence,
			sample_size = excluded.sample_size,
			provenance_json = excluded.provenance_json,
			record_hash = excluded.record_hash`,
		rec.ID, rec.CreatedAt, rec.UpdatedAt, string(rec.Tier), rec.StrategyID, rec.BenchmarkID,
		rec.Environment, rec.Component, rec.Summary, negInt, rec.Confidence,
		rec.SampleSize, rec.DedupKey, provJSON, rec.RecordHash,
	)
	return err
}

// UpsertStrategyMemory stores strategy performance memory across runs with SHA-256 integrity.
func (s *Store) UpsertStrategyMemory(ctx context.Context, rec *StrategyMemoryRecord) error {
	if rec.StrategyID == "" || rec.BenchmarkID == "" {
		return errors.New("strategy memory requires strategy_id and benchmark_id")
	}
	if rec.Environment == "" {
		rec.Environment = "local"
	}
	if rec.MemoryKey == "" {
		rec.MemoryKey = fmt.Sprintf("%s|%s|%s", rec.StrategyID, rec.BenchmarkID, rec.Environment)
	}
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	provJSON, _, err := MarshalSanitizedJSON(rec.Provenance)
	if err != nil {
		return err
	}
	rec.RecordHash = computeStrategyMemoryHash(
		rec.MemoryKey, rec.StrategyID, rec.BenchmarkID, rec.Environment,
		rec.Status, rec.TotalRuns, rec.SuccessCount, rec.FailureCount,
		rec.MeanDurationMs, rec.WilsonLowerBound, rec.UpdatedAt, provJSON,
	)

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO strategy_memory (
			memory_key, strategy_id, benchmark_id, environment, status,
			total_runs, success_count, failure_count, mean_duration_ms,
			wilson_lower_bound, updated_at, provenance_json, record_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(memory_key) DO UPDATE SET
			status = excluded.status,
			total_runs = excluded.total_runs,
			success_count = excluded.success_count,
			failure_count = excluded.failure_count,
			mean_duration_ms = excluded.mean_duration_ms,
			wilson_lower_bound = excluded.wilson_lower_bound,
			updated_at = excluded.updated_at,
			provenance_json = excluded.provenance_json,
			record_hash = excluded.record_hash`,
		rec.MemoryKey, rec.StrategyID, rec.BenchmarkID, rec.Environment, rec.Status,
		rec.TotalRuns, rec.SuccessCount, rec.FailureCount, rec.MeanDurationMs,
		rec.WilsonLowerBound, rec.UpdatedAt, provJSON, rec.RecordHash,
	)
	return err
}

// InsertCandidateStrategy persists an isolated candidate strategy hypothesis idempotently.
// Enforces classification="hypothesis", verified=false, and status="pending_evaluation".
func (s *Store) InsertCandidateStrategy(ctx context.Context, cand *CandidateStrategyRecord) (bool, error) {
	if cand.CandidateID == "" || cand.CandidateHash == "" || cand.StrategyID == "" {
		return false, errors.New("candidate strategy missing required identity fields")
	}
	if cand.CreatedAt == "" {
		cand.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	// Hard invariant: Phase 3 candidates are hypotheses awaiting Phase 4 evaluation
	cand.Classification = string(TierHypothesis)
	cand.Verified = false
	cand.Status = "pending_evaluation"

	cleanScope, _ := SanitizeString(cand.IntendedScope)
	cand.IntendedScope = cleanScope

	paramsJSON, _, err := MarshalSanitizedJSON(cand.Parameters)
	if err != nil {
		return false, err
	}
	prereqBytes, err := json.Marshal(cand.Prerequisites)
	if err != nil {
		return false, err
	}
	prereqJSON, _ := SanitizeString(string(prereqBytes))

	benefitJSON, _, err := MarshalSanitizedJSON(cand.ExpectedBenefit)
	if err != nil {
		return false, err
	}
	costJSON, _, err := MarshalSanitizedJSON(cand.ResourceCost)
	if err != nil {
		return false, err
	}
	searchJSON, _, err := MarshalSanitizedJSON(cand.SearchParams)
	if err != nil {
		return false, err
	}
	provJSON, _, err := MarshalSanitizedJSON(cand.Provenance)
	if err != nil {
		return false, err
	}

	cand.RecordHash = computeCandidateRecordHash(
		cand.CandidateID, cand.CandidateHash, cand.RunID, cand.CreatedAt,
		cand.StrategyID, cand.Version, cand.TemplateName, cand.Classification,
		cand.Verified, cand.Status, cand.RiskClassification, cand.IntendedScope,
		paramsJSON, prereqJSON, benefitJSON, costJSON, cand.SearchSeed, searchJSON,
		cand.Confidence, cand.SampleSize, provJSON,
	)

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO candidate_strategies (
			candidate_id, candidate_hash, run_id, created_at, strategy_id, version,
			template_name, classification, verified, status, risk_classification,
			intended_scope, parameters_json, prerequisites_json, expected_benefit_json,
			resource_cost_json, search_seed, search_params_json, confidence, sample_size,
			provenance_json, record_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(candidate_hash) DO NOTHING`,
		cand.CandidateID, cand.CandidateHash, cand.RunID, cand.CreatedAt,
		cand.StrategyID, cand.Version, cand.TemplateName, cand.Classification,
		cand.Status, cand.RiskClassification, cand.IntendedScope,
		paramsJSON, prereqJSON, benefitJSON, costJSON, cand.SearchSeed, searchJSON,
		cand.Confidence, cand.SampleSize, provJSON, cand.RecordHash,
	)
	if err != nil {
		return false, fmt.Errorf("insert candidate strategy: %w", err)
	}
	affected, err := res.RowsAffected()
	return affected > 0, err
}

// QueryCandidateStrategies retrieves persisted candidate strategies and quarantines tampered rows.
func (s *Store) QueryCandidateStrategies(ctx context.Context, strategyID string, limit int) ([]CandidateStrategyRecord, int, error) {
	query := `SELECT candidate_id, candidate_hash, run_id, created_at, strategy_id, version,
		template_name, classification, verified, status, risk_classification,
		intended_scope, parameters_json, prerequisites_json, expected_benefit_json,
		resource_cost_json, search_seed, search_params_json, confidence, sample_size,
		provenance_json, record_hash
		FROM candidate_strategies`
	var args []any
	if strategyID != "" {
		query += " WHERE strategy_id = ?"
		args = append(args, strategyID)
	}
	// Candidate identity is content-addressed. Ordering by the immutable hash makes
	// results stable even when multiple rows share a timestamp or were inserted in
	// a different order by concurrent discovery runs.
	query += " ORDER BY candidate_hash ASC"
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var valid []CandidateStrategyRecord
	var tampered []CandidateStrategyRecord

	for rows.Next() {
		var rec CandidateStrategyRecord
		var verifiedInt int
		var paramsJSON, prereqJSON, benefitJSON, costJSON, searchJSON, provJSON string
		if err := rows.Scan(
			&rec.CandidateID, &rec.CandidateHash, &rec.RunID, &rec.CreatedAt,
			&rec.StrategyID, &rec.Version, &rec.TemplateName, &rec.Classification,
			&verifiedInt, &rec.Status, &rec.RiskClassification, &rec.IntendedScope,
			&paramsJSON, &prereqJSON, &benefitJSON, &costJSON,
			&rec.SearchSeed, &searchJSON, &rec.Confidence, &rec.SampleSize,
			&provJSON, &rec.RecordHash,
		); err != nil {
			return nil, 0, err
		}
		rec.Verified = verifiedInt == 1

		expectedHash := computeCandidateRecordHash(
			rec.CandidateID, rec.CandidateHash, rec.RunID, rec.CreatedAt,
			rec.StrategyID, rec.Version, rec.TemplateName, rec.Classification,
			rec.Verified, rec.Status, rec.RiskClassification, rec.IntendedScope,
			paramsJSON, prereqJSON, benefitJSON, costJSON, rec.SearchSeed, searchJSON,
			rec.Confidence, rec.SampleSize, provJSON,
		)
		if expectedHash != rec.RecordHash {
			tampered = append(tampered, rec)
			continue
		}

		_ = json.Unmarshal([]byte(paramsJSON), &rec.Parameters)
		_ = json.Unmarshal([]byte(prereqJSON), &rec.Prerequisites)
		_ = json.Unmarshal([]byte(benefitJSON), &rec.ExpectedBenefit)
		_ = json.Unmarshal([]byte(costJSON), &rec.ResourceCost)
		_ = json.Unmarshal([]byte(searchJSON), &rec.SearchParams)
		_ = json.Unmarshal([]byte(provJSON), &rec.Provenance)
		valid = append(valid, rec)
	}
	_ = rows.Close()

	quarantinedCount := 0
	for _, bad := range tampered {
		snap, _ := json.Marshal(bad)
		if err := s.quarantineRecord(ctx, "candidate_strategies", bad.CandidateID, "sha256_integrity_mismatch", string(snap)); err == nil {
			quarantinedCount++
		}
	}
	return valid, quarantinedCount, nil
}

// QueryStrategyMemory retrieves persisted strategy memory records.
func (s *Store) QueryStrategyMemory(ctx context.Context, strategyID string) ([]StrategyMemoryRecord, int, error) {
	query := `SELECT memory_key, strategy_id, benchmark_id, environment, status,
		total_runs, success_count, failure_count, mean_duration_ms,
		wilson_lower_bound, updated_at, provenance_json, record_hash
		FROM strategy_memory`
	var args []any
	if strategyID != "" {
		query += " WHERE strategy_id = ?"
		args = append(args, strategyID)
	}
	query += " ORDER BY memory_key ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var valid []StrategyMemoryRecord
	var tampered []StrategyMemoryRecord

	for rows.Next() {
		var rec StrategyMemoryRecord
		var provJSON string
		if err := rows.Scan(
			&rec.MemoryKey, &rec.StrategyID, &rec.BenchmarkID, &rec.Environment,
			&rec.Status, &rec.TotalRuns, &rec.SuccessCount, &rec.FailureCount,
			&rec.MeanDurationMs, &rec.WilsonLowerBound, &rec.UpdatedAt,
			&provJSON, &rec.RecordHash,
		); err != nil {
			return nil, 0, err
		}
		expectedHash := computeStrategyMemoryHash(
			rec.MemoryKey, rec.StrategyID, rec.BenchmarkID, rec.Environment,
			rec.Status, rec.TotalRuns, rec.SuccessCount, rec.FailureCount,
			rec.MeanDurationMs, rec.WilsonLowerBound, rec.UpdatedAt, provJSON,
		)
		if expectedHash != rec.RecordHash {
			tampered = append(tampered, rec)
			continue
		}
		_ = json.Unmarshal([]byte(provJSON), &rec.Provenance)
		valid = append(valid, rec)
	}
	_ = rows.Close()

	quarantinedCount := 0
	for _, bad := range tampered {
		snap, _ := json.Marshal(bad)
		if err := s.quarantineRecordByCol(ctx, "strategy_memory", "memory_key", bad.MemoryKey, "sha256_integrity_mismatch", string(snap)); err == nil {
			quarantinedCount++
		}
	}
	return valid, quarantinedCount, nil
}

// QueryObservations retrieves observations matching filter criteria and quarantines any tampered rows.
func (s *Store) QueryObservations(ctx context.Context, filter QueryFilter) ([]ObservationRecord, int, error) {
	var clauses []string
	var args []any

	if filter.StrategyID != "" {
		clauses = append(clauses, "strategy_id = ?")
		args = append(args, filter.StrategyID)
	}
	if filter.BenchmarkID != "" {
		clauses = append(clauses, "benchmark_id = ?")
		args = append(args, filter.BenchmarkID)
	}
	if filter.Environment != "" {
		clauses = append(clauses, "environment = ?")
		args = append(args, filter.Environment)
	}
	if filter.Component != "" {
		clauses = append(clauses, "component = ?")
		args = append(args, filter.Component)
	}
	if filter.Since != "" {
		clauses = append(clauses, "timestamp >= ?")
		args = append(args, filter.Since)
	}
	if filter.Until != "" {
		clauses = append(clauses, "timestamp <= ?")
		args = append(args, filter.Until)
	}

	query := `SELECT id, run_id, timestamp, component, operation, duration_ms, status,
		heap_alloc_bytes, input_fingerprint, output_fingerprint, provenance_json,
		dedup_key, environment, strategy_id, benchmark_id, negative_evidence,
		secrets_redacted, record_hash
		FROM observations`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY timestamp ASC"
	if filter.Limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", filter.Limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var valid []ObservationRecord
	var tampered []ObservationRecord
	var tamperedProv []string

	for rows.Next() {
		var rec ObservationRecord
		var provJSON string
		var negInt, redInt int
		if err := rows.Scan(
			&rec.ID, &rec.RunID, &rec.Timestamp, &rec.Component, &rec.Operation,
			&rec.DurationMs, &rec.Status, &rec.HeapAllocBytes,
			&rec.InputFingerprint, &rec.OutputFingerprint, &provJSON,
			&rec.DedupKey, &rec.Environment, &rec.StrategyID, &rec.BenchmarkID,
			&negInt, &redInt, &rec.RecordHash,
		); err != nil {
			return nil, 0, err
		}
		rec.NegativeEvidence = negInt == 1
		rec.SecretsRedacted = redInt == 1

		expectedHash := computeObservationHash(
			rec.ID, rec.RunID, rec.Timestamp, rec.Component, rec.Operation,
			rec.DurationMs, rec.Status, rec.HeapAllocBytes,
			rec.InputFingerprint, rec.OutputFingerprint,
			rec.Environment, rec.StrategyID, rec.BenchmarkID,
			rec.NegativeEvidence, provJSON,
		)

		if expectedHash != rec.RecordHash {
			tampered = append(tampered, rec)
			tamperedProv = append(tamperedProv, provJSON)
			continue
		}

		_ = json.Unmarshal([]byte(provJSON), &rec.Provenance)
		valid = append(valid, rec)
	}
	_ = rows.Close()

	quarantinedCount := 0
	for i, bad := range tampered {
		snap, _ := json.Marshal(map[string]any{
			"id":          bad.ID,
			"component":   bad.Component,
			"status":      bad.Status,
			"stored_hash": bad.RecordHash,
			"provenance":  tamperedProv[i],
		})
		if err := s.quarantineRecord(ctx, "observations", bad.ID, "sha256_integrity_mismatch", string(snap)); err == nil {
			quarantinedCount++
		}
	}

	return valid, quarantinedCount, nil
}

// QueryKnowledge retrieves knowledge records matching filter criteria and quarantines tampered rows.
func (s *Store) QueryKnowledge(ctx context.Context, filter QueryFilter) ([]KnowledgeRecord, int, error) {
	var clauses []string
	var args []any

	if filter.Tier != "" {
		clauses = append(clauses, "tier = ?")
		args = append(args, string(filter.Tier))
	}
	if filter.StrategyID != "" {
		clauses = append(clauses, "strategy_id = ?")
		args = append(args, filter.StrategyID)
	}
	if filter.BenchmarkID != "" {
		clauses = append(clauses, "benchmark_id = ?")
		args = append(args, filter.BenchmarkID)
	}
	if filter.Environment != "" {
		clauses = append(clauses, "environment = ?")
		args = append(args, filter.Environment)
	}
	if filter.Component != "" {
		clauses = append(clauses, "component = ?")
		args = append(args, filter.Component)
	}
	if filter.Since != "" {
		clauses = append(clauses, "updated_at >= ?")
		args = append(args, filter.Since)
	}
	if filter.Until != "" {
		clauses = append(clauses, "updated_at <= ?")
		args = append(args, filter.Until)
	}

	query := `SELECT id, created_at, updated_at, tier, strategy_id, benchmark_id,
		environment, component, summary, negative_evidence, confidence,
		sample_size, dedup_key, provenance_json, record_hash
		FROM knowledge_records`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY updated_at ASC"
	if filter.Limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", filter.Limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var valid []KnowledgeRecord
	var tampered []KnowledgeRecord

	for rows.Next() {
		var rec KnowledgeRecord
		var tierStr, provJSON string
		var negInt int
		if err := rows.Scan(
			&rec.ID, &rec.CreatedAt, &rec.UpdatedAt, &tierStr,
			&rec.StrategyID, &rec.BenchmarkID, &rec.Environment, &rec.Component,
			&rec.Summary, &negInt, &rec.Confidence, &rec.SampleSize,
			&rec.DedupKey, &provJSON, &rec.RecordHash,
		); err != nil {
			return nil, 0, err
		}
		rec.Tier = KnowledgeTier(tierStr)
		rec.NegativeEvidence = negInt == 1

		expectedHash := computeKnowledgeHash(
			rec.ID, rec.CreatedAt, rec.UpdatedAt, rec.Tier,
			rec.StrategyID, rec.BenchmarkID, rec.Environment, rec.Component,
			rec.Summary, rec.NegativeEvidence, rec.Confidence, rec.SampleSize, provJSON,
		)
		if expectedHash != rec.RecordHash {
			tampered = append(tampered, rec)
			continue
		}
		_ = json.Unmarshal([]byte(provJSON), &rec.Provenance)
		valid = append(valid, rec)
	}
	_ = rows.Close()

	quarantinedCount := 0
	for _, bad := range tampered {
		snap, _ := json.Marshal(bad)
		if err := s.quarantineRecord(ctx, "knowledge_records", bad.ID, "sha256_integrity_mismatch", string(snap)); err == nil {
			quarantinedCount++
		}
	}

	return valid, quarantinedCount, nil
}

func (s *Store) quarantineRecord(ctx context.Context, table, id, reason, snapshot string) error {
	pkCol := "id"
	if table == "candidate_strategies" {
		pkCol = "candidate_id"
	}
	return s.quarantineRecordByCol(ctx, table, pkCol, id, reason, snapshot)
}

func (s *Store) quarantineRecordByCol(ctx context.Context, table, col, id, reason, snapshot string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO quarantined_records (quarantined_at, source_table, source_id, reason, raw_snapshot)
			 VALUES (?, ?, ?, ?, ?)`,
			time.Now().UTC().Format(time.RFC3339Nano), table, id, reason, snapshot,
		); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, table, col), id)
		return err
	})
}

// InsertExperimentRecord stores an immutable, sanitized, hash-verified experiment result.
func (s *Store) InsertExperimentRecord(ctx context.Context, rec *ExperimentRecord) (bool, error) {
	if rec.ID == "" || rec.RunID == "" || rec.CandidateID == "" || rec.BenchmarkID == "" {
		return false, errors.New("experiment record is missing required identity fields")
	}
	if !isSHA256Hex(rec.CandidateHash) || !isSHA256Hex(rec.BenchmarkHash) {
		return false, errors.New("experiment candidate and benchmark hashes must be SHA-256 hex")
	}
	if rec.Decision != "passed" && rec.Decision != "rejected" && rec.Decision != "inconclusive" {
		return false, errors.New("experiment decision is invalid")
	}
	if rec.Status != "passed" && rec.Status != "rejected" && rec.Status != "inconclusive" {
		return false, errors.New("experiment status is invalid")
	}
	if len(rec.ReportJSON) > 4*1024*1024 {
		return false, errors.New("experiment report exceeds 4 MiB")
	}
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	cleanJSON, _ := SanitizeString(rec.ReportJSON)
	if !json.Valid([]byte(cleanJSON)) {
		return false, errors.New("experiment report must be valid JSON")
	}
	rec.ReportJSON = cleanJSON
	rec.RecordHash = computeExperimentHash(*rec)
	res, err := s.db.ExecContext(ctx, `INSERT INTO experiments
		(id,run_id,candidate_id,candidate_hash,benchmark_id,benchmark_hash,status,decision,created_at,report_json,record_hash)
		VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		rec.ID, rec.RunID, rec.CandidateID, rec.CandidateHash, rec.BenchmarkID, rec.BenchmarkHash,
		rec.Status, rec.Decision, rec.CreatedAt, rec.ReportJSON, rec.RecordHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// QueryExperimentRecords returns verified experiment records and quarantines tampered rows.
func (s *Store) QueryExperimentRecords(ctx context.Context, limit int) ([]ExperimentRecord, int, error) {
	query := `SELECT id,run_id,candidate_id,candidate_hash,benchmark_id,benchmark_hash,status,decision,created_at,report_json,record_hash
		FROM experiments ORDER BY created_at DESC`
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var valid, bad []ExperimentRecord
	for rows.Next() {
		var rec ExperimentRecord
		if err := rows.Scan(&rec.ID, &rec.RunID, &rec.CandidateID, &rec.CandidateHash, &rec.BenchmarkID, &rec.BenchmarkHash,
			&rec.Status, &rec.Decision, &rec.CreatedAt, &rec.ReportJSON, &rec.RecordHash); err != nil {
			return nil, 0, err
		}
		if computeExperimentHash(rec) != rec.RecordHash {
			bad = append(bad, rec)
		} else {
			valid = append(valid, rec)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	quarantined := 0
	for _, rec := range bad {
		snapshot, _ := json.Marshal(rec)
		if err := s.quarantineRecordByCol(ctx, "experiments", "id", rec.ID, "sha256_integrity_mismatch", string(snapshot)); err == nil {
			quarantined++
		}
	}
	return valid, quarantined, nil
}

func computeExperimentHash(rec ExperimentRecord) string {
	payload, _ := json.Marshal(struct {
		ID            string `json:"id"`
		RunID         string `json:"run_id"`
		CandidateID   string `json:"candidate_id"`
		CandidateHash string `json:"candidate_hash"`
		BenchmarkID   string `json:"benchmark_id"`
		BenchmarkHash string `json:"benchmark_hash"`
		Status        string `json:"status"`
		Decision      string `json:"decision"`
		CreatedAt     string `json:"created_at"`
		ReportJSON    string `json:"report_json"`
	}{rec.ID, rec.RunID, rec.CandidateID, rec.CandidateHash, rec.BenchmarkID, rec.BenchmarkHash,
		rec.Status, rec.Decision, rec.CreatedAt, rec.ReportJSON})
	return ComputeSHA256(payload)
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

// EnforceRetention prunes expired or excess raw observations while preserving verified facts, accepted knowledge, and negative evidence.
func (s *Store) EnforceRetention(ctx context.Context, retentionDays, maxRawRows int) (int64, error) {
	if retentionDays < 1 {
		retentionDays = 30
	}
	if maxRawRows < 10 {
		maxRawRows = 50000
	}

	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).Format(time.RFC3339Nano)
	var totalDeleted int64

	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		res1, err := tx.ExecContext(ctx,
			`DELETE FROM observations WHERE timestamp < ? AND negative_evidence = 0`,
			cutoff,
		)
		if err != nil {
			return err
		}
		d1, _ := res1.RowsAffected()
		totalDeleted += d1

		res2, err := tx.ExecContext(ctx,
			`DELETE FROM observations WHERE id IN (
				SELECT id FROM observations
				WHERE negative_evidence = 0
				ORDER BY timestamp DESC
				LIMIT -1 OFFSET ?
			)`,
			maxRawRows,
		)
		if err != nil {
			return err
		}
		d2, _ := res2.RowsAffected()
		totalDeleted += d2
		return nil
	})
	return totalDeleted, err
}

// EnforceResourceRetention applies row retention and a soft SQLite file-size budget.
// Only non-negative raw observations may be discarded to recover space; verified
// facts, negative evidence, candidates, experiments, and audit records are preserved.
func (s *Store) EnforceResourceRetention(ctx context.Context, retentionDays, maxRawRows, maxDBSizeMB int) (int64, error) {
	deleted, err := s.EnforceRetention(ctx, retentionDays, maxRawRows)
	if err != nil {
		return deleted, err
	}
	if maxDBSizeMB < 1 {
		return deleted, nil
	}

	if err := s.checkpointWAL(ctx); err != nil {
		return deleted, fmt.Errorf("checkpoint database before size check: %w", err)
	}
	info, err := os.Stat(s.dbPath)
	if err != nil {
		return deleted, err
	}
	maxBytes := int64(maxDBSizeMB) * 1024 * 1024
	if info.Size() <= maxBytes {
		return deleted, nil
	}

	res, err := s.db.ExecContext(ctx, `DELETE FROM observations WHERE negative_evidence = 0`)
	if err != nil {
		return deleted, fmt.Errorf("prune non-negative raw observations: %w", err)
	}
	pruned, _ := res.RowsAffected()
	deleted += pruned
	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return deleted, fmt.Errorf("compact database after safe retention: %w", err)
	}
	if err := s.checkpointWAL(ctx); err != nil {
		return deleted, fmt.Errorf("checkpoint database after compaction: %w", err)
	}
	info, err = os.Stat(s.dbPath)
	if err != nil {
		return deleted, err
	}
	if info.Size() > maxBytes {
		return deleted, fmt.Errorf("database remains above configured %d MiB budget after safe raw-observation retention; immutable evidence was preserved", maxDBSizeMB)
	}
	return deleted, nil
}

func (s *Store) checkpointWAL(ctx context.Context) error {
	var busy, logFrames, checkpointed int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return err
	}
	if busy != 0 {
		return fmt.Errorf("SQLite WAL checkpoint remained busy (log_frames=%d checkpointed=%d)", logFrames, checkpointed)
	}
	return nil
}

// GetCrossRunSummary aggregates durable telemetry and knowledge counts across restarts.
func (s *Store) GetCrossRunSummary(ctx context.Context) (CrossRunSummary, error) {
	summary := CrossRunSummary{
		ObservationsByComponent: make(map[string]int),
		ObservationsByStatus:    make(map[string]int),
	}

	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs`).Scan(&summary.TotalRuns)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations`).Scan(&summary.TotalObservations)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE status IN ('failed', 'incomplete')`).Scan(&summary.FailedObservations)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE negative_evidence = 1`).Scan(&summary.NegativeEvidenceCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM knowledge_records WHERE tier = ?`, string(TierVerifiedBenchmarkFact)).Scan(&summary.VerifiedFactsCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM knowledge_records WHERE tier = ?`, string(TierAcceptedKnowledge)).Scan(&summary.AcceptedKnowledgeCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM candidate_strategies`).Scan(&summary.CandidateHypothesesCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM strategy_memory`).Scan(&summary.StrategyMemoryCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM quarantined_records`).Scan(&summary.QuarantinedRecordsCount)

	compRows, err := s.db.QueryContext(ctx, `SELECT component, COUNT(*) FROM observations GROUP BY component`)
	if err == nil {
		defer compRows.Close()
		for compRows.Next() {
			var c string
			var cnt int
			if err := compRows.Scan(&c, &cnt); err == nil {
				summary.ObservationsByComponent[c] = cnt
			}
		}
	}

	statRows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM observations GROUP BY status`)
	if err == nil {
		defer statRows.Close()
		for statRows.Next() {
			var st string
			var cnt int
			if err := statRows.Scan(&st, &cnt); err == nil {
				summary.ObservationsByStatus[st] = cnt
			}
		}
	}

	return summary, nil
}

// VerifyIntegrity runs SQLite PRAGMA integrity_check.
func (s *Store) VerifyIntegrity(ctx context.Context) error {
	var result string
	if err := s.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		return fmt.Errorf("integrity_check query failed: %w", err)
	}
	if strings.ToLower(strings.TrimSpace(result)) != "ok" {
		return fmt.Errorf("sqlite integrity_check failed: %s", result)
	}
	return nil
}

// Backup creates a consistent point-in-time SQLite snapshot using VACUUM INTO.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	if strings.TrimSpace(destPath) == "" {
		return errors.New("backup destination is required")
	}
	destAbs, err := filepath.Abs(destPath)
	if err != nil {
		return err
	}
	sourceAbs, err := filepath.Abs(s.dbPath)
	if err != nil {
		return err
	}
	if destAbs == sourceAbs {
		return errors.New("backup destination must differ from the active database")
	}
	if _, err := os.Lstat(destAbs); err == nil {
		return errors.New("backup destination already exists; refusing to overwrite")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect backup destination: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(destAbs), 0o750); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	escaped := strings.ReplaceAll(destAbs, "'", "''")
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`VACUUM INTO '%s'`, escaped)); err != nil {
		_ = os.Remove(destAbs)
		return fmt.Errorf("vacuum into backup: %w", err)
	}
	backup, err := os.Open(destAbs)
	if err != nil {
		return fmt.Errorf("open completed backup for sync: %w", err)
	}
	if err = backup.Sync(); err != nil {
		_ = backup.Close()
		return fmt.Errorf("sync backup: %w", err)
	}
	if err = backup.Close(); err != nil {
		return fmt.Errorf("close backup: %w", err)
	}
	dir, err := os.Open(filepath.Dir(destAbs))
	if err != nil {
		return fmt.Errorf("open backup directory for sync: %w", err)
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return fmt.Errorf("sync backup directory: %w", err)
	}
	if err := verifySQLiteSnapshot(ctx, destAbs); err != nil {
		_ = os.Remove(destAbs)
		return fmt.Errorf("verify completed backup: %w", err)
	}
	return nil
}

// verifySQLiteSnapshot validates an existing R-AEE database without migrations or writes.
func verifySQLiteSnapshot(ctx context.Context, path string) error {
	uri := (&url.URL{Scheme: "file", Path: path}).String() + "?mode=ro"
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return fmt.Errorf("open snapshot read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	var integrity string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return fmt.Errorf("integrity_check query: %w", err)
	}
	if strings.ToLower(strings.TrimSpace(integrity)) != "ok" {
		return fmt.Errorf("integrity_check returned %q", integrity)
	}
	var migrationTable int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&migrationTable); err != nil {
		return fmt.Errorf("inspect schema migrations: %w", err)
	}
	if migrationTable != 1 {
		return errors.New("snapshot is missing schema_migrations")
	}
	var version int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version < 1 || version > CurrentSchemaVersion {
		return fmt.Errorf("snapshot schema version %d is unsupported", version)
	}
	return nil
}

// Restore validates a backup read-only, stages it beside the target, fsyncs it,
// and atomically replaces the target. It refuses to overwrite a database with
// live SQLite sidecars and never runs migrations against the backup itself.
func Restore(ctx context.Context, backupPath, targetDBPath string) error {
	if strings.TrimSpace(backupPath) == "" || strings.TrimSpace(targetDBPath) == "" {
		return errors.New("backup and target database paths are required")
	}
	backupAbs, err := filepath.Abs(backupPath)
	if err != nil {
		return err
	}
	targetAbs, err := filepath.Abs(targetDBPath)
	if err != nil {
		return err
	}
	if backupAbs == targetAbs {
		return errors.New("backup path and target database path must differ")
	}
	if info, statErr := os.Lstat(backupAbs); statErr != nil {
		return fmt.Errorf("stat backup: %w", statErr)
	} else if !info.Mode().IsRegular() {
		return errors.New("backup must be a regular file")
	}
	if _, err := os.Stat(targetAbs + "-wal"); err == nil {
		return errors.New("target database has a WAL sidecar; close all database users before restore")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(targetAbs + "-shm"); err == nil {
		return errors.New("target database has a shared-memory sidecar; close all database users before restore")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Validate without Open(), because Open() applies migrations and must never
	// mutate the user's backup artifact.
	uri := (&url.URL{Scheme: "file", Path: backupAbs}).String() + "?mode=ro"
	roDB, err := sql.Open("sqlite", uri)
	if err != nil {
		return fmt.Errorf("open backup read-only: %w", err)
	}
	roDB.SetMaxOpenConns(1)
	defer roDB.Close()
	var integrity string
	if err := roDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return fmt.Errorf("backup integrity check query: %w", err)
	}
	if strings.ToLower(strings.TrimSpace(integrity)) != "ok" {
		return fmt.Errorf("backup failed integrity check: %s", integrity)
	}
	var migrationTable int
	if err := roDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&migrationTable); err != nil {
		return fmt.Errorf("inspect backup migration metadata: %w", err)
	}
	if migrationTable != 1 {
		return errors.New("backup does not contain the R-AEE schema_migrations table")
	}
	var schemaVersion int
	if err := roDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&schemaVersion); err != nil {
		return fmt.Errorf("read backup schema version: %w", err)
	}
	if schemaVersion < 1 || schemaVersion > CurrentSchemaVersion {
		return fmt.Errorf("backup schema version %d is unsupported", schemaVersion)
	}
	if err := roDB.Close(); err != nil {
		return fmt.Errorf("close verified backup: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(targetAbs), 0o750); err != nil {
		return fmt.Errorf("create target directory: %w", err)
	}
	src, err := os.Open(backupAbs)
	if err != nil {
		return fmt.Errorf("open backup: %w", err)
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(targetAbs), ".r-aee-restore-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged restore: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy backup to staged restore: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync staged restore: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staged restore: %w", err)
	}

	// Re-open the staged copy read-only and verify the bytes that will be
	// atomically installed, protecting against short writes or storage faults.
	stagedURI := (&url.URL{Scheme: "file", Path: tmpPath}).String() + "?mode=ro"
	stagedDB, err := sql.Open("sqlite", stagedURI)
	if err != nil {
		return fmt.Errorf("open staged restore: %w", err)
	}
	var stagedIntegrity string
	checkErr := stagedDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&stagedIntegrity)
	closeErr := stagedDB.Close()
	if checkErr != nil {
		return fmt.Errorf("staged restore integrity check: %w", checkErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close staged restore verifier: %w", closeErr)
	}
	if strings.ToLower(strings.TrimSpace(stagedIntegrity)) != "ok" {
		return fmt.Errorf("staged restore failed integrity check: %s", stagedIntegrity)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetAbs); err != nil {
		return fmt.Errorf("atomic restore rename: %w", err)
	}
	dir, err := os.Open(filepath.Dir(targetAbs))
	if err != nil {
		return fmt.Errorf("open target directory for sync: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync target directory after restore: %w", err)
	}
	return nil
}

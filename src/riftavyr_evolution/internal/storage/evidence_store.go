package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// EvidenceRecord is one normalized observation inside an execution.
type EvidenceRecord struct {
	DedupKey       string  `json:"dedup_key"`
	Status         string  `json:"status"`
	VulnClass      string  `json:"vuln_class"`
	Endpoint       string  `json:"endpoint"`
	Parameter      string  `json:"parameter"`
	Severity       string  `json:"severity"`
	Confidence     float64 `json:"confidence"`
	StageID        string  `json:"stage_id"`
	NormalizedJSON string  `json:"normalized_json"`
}

// Execution is one analyzer execution with its original and normalized evidence.
type Execution struct {
	ExecutionID        string            `json:"execution_id"`
	ScanID             string            `json:"scan_id"`
	TargetID           string            `json:"target_id"`
	AnalyzerVersion    string            `json:"analyzer_version"`
	ObservedAt         string            `json:"observed_at"`
	ConfigFingerprint  string            `json:"config_fingerprint"`
	Environment        string            `json:"environment"`
	Status             string            `json:"status"`
	Completeness       float64           `json:"completeness"`
	DurationMS         float64           `json:"duration_ms"`
	DuplicatesRemoved  int               `json:"duplicates_removed"`
	ProvenanceVerified bool              `json:"provenance_verified"`
	RawSHA256          string            `json:"raw_sha256"`
	RawJSON            string            `json:"raw_json"`
	StagesJSON         string            `json:"stages_json"`
	Records            []EvidenceRecord  `json:"records"`
	RootCauses         []RootCauseRecord `json:"root_causes"`
}

// EvidenceHistory is one indexed past experience.
type EvidenceHistory struct {
	ExecutionID string  `json:"execution_id"`
	TargetID    string  `json:"target_id"`
	ObservedAt  string  `json:"observed_at"`
	Status      string  `json:"status"`
	VulnClass   string  `json:"vuln_class"`
	Endpoint    string  `json:"endpoint"`
	Parameter   string  `json:"parameter"`
	Confidence  float64 `json:"confidence"`
	SeenCount   int     `json:"seen_count"`
}

// EvidenceSchema is additive and idempotent, so existing databases keep their version.
var EvidenceSchema = []string{
	`CREATE TABLE IF NOT EXISTS executions (
		execution_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scan_id TEXT NOT NULL, target_id TEXT NOT NULL,
		analyzer_version TEXT NOT NULL, observed_at TEXT NOT NULL, recorded_at TEXT NOT NULL,
		config_fingerprint TEXT NOT NULL, environment TEXT NOT NULL, status TEXT NOT NULL,
		completeness REAL NOT NULL, duration_ms REAL NOT NULL, duplicates_removed INTEGER NOT NULL,
		provenance_verified INTEGER NOT NULL, raw_sha256 TEXT NOT NULL, raw_json TEXT NOT NULL, stages_json TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS idx_exec_target ON executions(target_id, observed_at)`,
	`CREATE TABLE IF NOT EXISTS evidence_records (
		execution_id TEXT NOT NULL REFERENCES executions(execution_id), seq INTEGER NOT NULL, dedup_key TEXT NOT NULL,
		status TEXT NOT NULL, vuln_class TEXT NOT NULL, endpoint TEXT NOT NULL, parameter TEXT NOT NULL,
		severity TEXT NOT NULL, confidence REAL NOT NULL, stage_id TEXT NOT NULL, normalized_json TEXT NOT NULL,
		PRIMARY KEY (execution_id, seq))`,
	`CREATE INDEX IF NOT EXISTS idx_evidence_class ON evidence_records(vuln_class, status)`,
	`CREATE TABLE IF NOT EXISTS evidence_keys (
		dedup_key TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, seen_count INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS lifecycle_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, state TEXT NOT NULL,
		detail TEXT NOT NULL, created_at TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS idx_lifecycle_run ON lifecycle_events(run_id, id)`,
}

var validLifecycle = map[string]bool{"initialized": true, "running": true, "completed": true, "failed": true, "interrupted": true, "plan_recorded": true, "evolution_recorded": true, "step4_recorded": true}

// EnsureEvidenceSchema creates the evidence tables atomically.
func (s *Store) EnsureEvidenceSchema(ctx context.Context) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		for _, stmt := range EvidenceSchema {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("evidence schema: %w", err)
			}
		}
		return nil
	})
}

// SaveExecution writes one execution and all its records in one transaction.
// It returns false when the execution is already stored.
func (s *Store) SaveExecution(ctx context.Context, runID string, e *Execution) (bool, error) {
	if e == nil || runID == "" || e.ExecutionID == "" || e.TargetID == "" || !isSHA256Hex(e.RawSHA256) {
		return false, errors.New("execution requires run_id, execution_id, target_id and raw_sha256")
	}
	raw, _ := SanitizeString(e.RawJSON)
	inserted := false
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO executions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(execution_id) DO NOTHING`,
			e.ExecutionID, runID, e.ScanID, e.TargetID, e.AnalyzerVersion, e.ObservedAt, now(), e.ConfigFingerprint,
			e.Environment, e.Status, e.Completeness, e.DurationMS, e.DuplicatesRemoved, e.ProvenanceVerified,
			e.RawSHA256, raw, e.StagesJSON)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		inserted = true
		for i, r := range e.Records {
			normalized, _ := SanitizeString(r.NormalizedJSON)
			if _, err := tx.ExecContext(ctx, `INSERT INTO evidence_records VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
				e.ExecutionID, i, r.DedupKey, r.Status, r.VulnClass, r.Endpoint, r.Parameter, r.Severity,
				r.Confidence, r.StageID, normalized); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO evidence_keys VALUES (?,?,?,1)
				ON CONFLICT(dedup_key) DO UPDATE SET seen_count = seen_count + 1,
				first_seen = MIN(first_seen, excluded.first_seen), last_seen = MAX(last_seen, excluded.last_seen)`,
				r.DedupKey, e.ObservedAt, e.ObservedAt); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// QueryEvidenceHistory returns newest experiences first. Empty filters match everything.
func (s *Store) QueryEvidenceHistory(ctx context.Context, targetID, vulnClass string, limit int) ([]EvidenceHistory, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT e.execution_id, e.target_id, e.observed_at, r.status, r.vuln_class,
		r.endpoint, r.parameter, r.confidence, k.seen_count
		FROM evidence_records r JOIN executions e USING (execution_id) JOIN evidence_keys k USING (dedup_key)
		WHERE (? = '' OR e.target_id = ?) AND (? = '' OR r.vuln_class = ?)
		ORDER BY e.observed_at DESC, e.execution_id, r.seq LIMIT ?`,
		targetID, targetID, vulnClass, vulnClass, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceHistory
	for rows.Next() {
		var h EvidenceHistory
		if err := rows.Scan(&h.ExecutionID, &h.TargetID, &h.ObservedAt, &h.Status, &h.VulnClass,
			&h.Endpoint, &h.Parameter, &h.Confidence, &h.SeenCount); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// RecordLifecycle appends one lifecycle event.
func (s *Store) RecordLifecycle(ctx context.Context, runID, state, detail string) error {
	if runID == "" || !validLifecycle[state] {
		return fmt.Errorf("invalid lifecycle event %q", state)
	}
	clean, _ := SanitizeString(detail)
	_, err := s.db.ExecContext(ctx, `INSERT INTO lifecycle_events (run_id, state, detail, created_at) VALUES (?,?,?,?)`,
		runID, state, clean, now())
	return err
}

// RecoverInterrupted closes runs left "running" by a dead process.
// The caller must hold the unified lifecycle lock.
func (s *Store) RecoverInterrupted(ctx context.Context) (int64, error) {
	var recovered int64
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		const stale = `SELECT run_id FROM lifecycle_events l WHERE state = 'running'
			AND id = (SELECT MAX(id) FROM lifecycle_events WHERE run_id = l.run_id)`
		ts := now()
		if _, err := tx.ExecContext(ctx, `UPDATE runs SET status = 'interrupted', finished_at = ?
			WHERE run_id IN (`+stale+`)`, ts); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO lifecycle_events (run_id, state, detail, created_at)
			SELECT run_id, 'interrupted', 'recovered after restart', ? FROM (`+stale+`)`, ts)
		if err != nil {
			return err
		}
		recovered, err = res.RowsAffected()
		return err
	})
	return recovered, err
}

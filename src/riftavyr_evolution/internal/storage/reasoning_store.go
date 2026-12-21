package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

func applyMigrationV5(ctx context.Context, tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS knowledge_versions (
			version TEXT NOT NULL,
			content_hash TEXT NOT NULL,
			recorded_at TEXT NOT NULL,
			entry_count INTEGER NOT NULL,
			file_hashes_json TEXT NOT NULL,
			record_hash TEXT NOT NULL,
			PRIMARY KEY (version, content_hash)
		);`,
		`CREATE TABLE IF NOT EXISTS root_causes (
			id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			created_at TEXT NOT NULL,
			outcome_kind TEXT NOT NULL,
			vuln_class TEXT NOT NULL,
			stage_id TEXT NOT NULL,
			cause TEXT NOT NULL,
			confidence REAL NOT NULL,
			rule TEXT NOT NULL,
			ref_id TEXT NOT NULL DEFAULT '',
			evidence_json TEXT NOT NULL,
			record_hash TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_root_causes_run ON root_causes(run_id, cause);`,
		`CREATE TABLE IF NOT EXISTS hypotheses (
			hypothesis_id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			cause TEXT NOT NULL,
			vuln_class TEXT NOT NULL,
			stage_id TEXT NOT NULL,
			artifact_type TEXT NOT NULL,
			mutation TEXT NOT NULL,
			rank INTEGER NOT NULL,
			rank_score REAL NOT NULL,
			status TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			record_hash TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_hypotheses_status ON hypotheses(status, rank);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

var validHypothesisStatus = map[string]bool{"proposed": true, "testing": true, "promoted": true, "rejected": true, "failed": true}

// KnowledgeVersionRecord is one immutable record of a knowledge file set.
type KnowledgeVersionRecord struct {
	Version     string            `json:"version"`
	ContentHash string            `json:"content_hash"`
	EntryCount  int               `json:"entry_count"`
	FileHashes  map[string]string `json:"file_hashes"`
	RecordedAt  string            `json:"recorded_at"`
}

// RootCauseRecord is one diagnosed miss or false positive.
type RootCauseRecord struct {
	ID          string   `json:"id"`
	RunID       string   `json:"run_id"`
	OutcomeKind string   `json:"outcome_kind"`
	VulnClass   string   `json:"vuln_class"`
	StageID     string   `json:"stage_id"`
	Cause       string   `json:"cause"`
	Confidence  float64  `json:"confidence"`
	Rule        string   `json:"rule"`
	RefID       string   `json:"ref_id"`
	Evidence    []string `json:"evidence"`
}

// HypothesisRecord is one ranked change hypothesis.
type HypothesisRecord struct {
	HypothesisID string         `json:"hypothesis_id"`
	RunID        string         `json:"run_id"`
	Cause        string         `json:"cause"`
	VulnClass    string         `json:"vuln_class"`
	StageID      string         `json:"stage_id"`
	ArtifactType string         `json:"artifact_type"`
	Mutation     string         `json:"mutation"`
	Rank         int            `json:"rank"`
	RankScore    float64        `json:"rank_score"`
	Status       string         `json:"status"`
	Payload      map[string]any `json:"payload"`
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func sortedJSON(v any) (string, error) {
	b, err := json.Marshal(v) // map keys are sorted by encoding/json
	return string(b), err
}

// RecordKnowledgeVersion stores a knowledge version once. Re-recording the same content is a no-op; old versions are never removed.
func (s *Store) RecordKnowledgeVersion(ctx context.Context, rec *KnowledgeVersionRecord) error {
	if rec == nil || rec.Version == "" || rec.ContentHash == "" || len(rec.FileHashes) == 0 {
		return errors.New("knowledge version requires version, content_hash and file_hashes")
	}
	files, err := sortedJSON(rec.FileHashes)
	if err != nil {
		return err
	}
	ts := now()
	hash := ComputeSHA256([]byte(fmt.Sprintf("kver:v1|%s|%s|%d|%s|%s", rec.Version, rec.ContentHash, rec.EntryCount, files, ts)))
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO knowledge_versions (version, content_hash, recorded_at, entry_count, file_hashes_json, record_hash)
		 VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(version, content_hash) DO NOTHING`,
		rec.Version, rec.ContentHash, ts, rec.EntryCount, files, hash)
	return err
}

// ListKnowledgeVersions returns every recorded version, oldest first.
func (s *Store) ListKnowledgeVersions(ctx context.Context) ([]KnowledgeVersionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, content_hash, recorded_at, entry_count, file_hashes_json FROM knowledge_versions ORDER BY recorded_at, version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnowledgeVersionRecord
	for rows.Next() {
		var r KnowledgeVersionRecord
		var files string
		if err := rows.Scan(&r.Version, &r.ContentHash, &r.RecordedAt, &r.EntryCount, &files); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(files), &r.FileHashes); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordRootCause stores one diagnosis idempotently by ID.
func (s *Store) RecordRootCause(ctx context.Context, rec *RootCauseRecord) error {
	if rec == nil || rec.ID == "" || rec.RunID == "" || rec.Cause == "" {
		return errors.New("root cause requires id, run_id and cause")
	}
	if rec.Confidence < 0 || rec.Confidence > 1 {
		return errors.New("confidence must be within 0 and 1")
	}
	if rec.OutcomeKind != "fn" && rec.OutcomeKind != "fp" {
		return errors.New("outcome_kind must be fn or fp")
	}
	ev, err := sortedJSON(rec.Evidence)
	if err != nil {
		return err
	}
	ts := now()
	hash := ComputeSHA256([]byte(fmt.Sprintf("rc:v1|%s|%s|%s|%s|%s|%s|%s|%.6f|%s|%s|%s", rec.ID, rec.RunID, ts, rec.OutcomeKind, rec.VulnClass, rec.StageID, rec.Cause, rec.Confidence, rec.Rule, rec.RefID, ev)))
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO root_causes (id, run_id, created_at, outcome_kind, vuln_class, stage_id, cause, confidence, rule, ref_id, evidence_json, record_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
		rec.ID, rec.RunID, ts, rec.OutcomeKind, rec.VulnClass, rec.StageID, rec.Cause, rec.Confidence, rec.Rule, rec.RefID, ev, hash)
	return err
}

// CountRootCauses returns counts per cause for a run.
func (s *Store) CountRootCauses(ctx context.Context, runID string) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cause, COUNT(*) FROM root_causes WHERE run_id = ? GROUP BY cause`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var c string
		var n int
		if err := rows.Scan(&c, &n); err != nil {
			return nil, err
		}
		out[c] = n
	}
	return out, rows.Err()
}

// UpsertHypothesis inserts a hypothesis, or refreshes rank and payload while keeping its current status.
func (s *Store) UpsertHypothesis(ctx context.Context, rec *HypothesisRecord) error {
	if rec == nil || !strings.HasPrefix(rec.HypothesisID, "hyp_") || rec.RunID == "" {
		return errors.New("hypothesis requires a hyp_ id and run_id")
	}
	if rec.Status == "" {
		rec.Status = "proposed"
	}
	if !validHypothesisStatus[rec.Status] {
		return fmt.Errorf("invalid hypothesis status %q", rec.Status)
	}
	payload, err := sortedJSON(rec.Payload)
	if err != nil {
		return err
	}
	ts := now()
	hash := ComputeSHA256([]byte(fmt.Sprintf("hyp:v1|%s|%s|%s|%d|%.6f|%s|%s", rec.HypothesisID, rec.RunID, rec.Cause, rec.Rank, rec.RankScore, rec.Status, payload)))
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO hypotheses (hypothesis_id, run_id, created_at, updated_at, cause, vuln_class, stage_id, artifact_type, mutation, rank, rank_score, status, payload_json, record_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(hypothesis_id) DO UPDATE SET updated_at = excluded.updated_at, rank = excluded.rank, rank_score = excluded.rank_score,
		   payload_json = excluded.payload_json, run_id = excluded.run_id`,
		rec.HypothesisID, rec.RunID, ts, ts, rec.Cause, rec.VulnClass, rec.StageID, rec.ArtifactType, rec.Mutation, rec.Rank, rec.RankScore, rec.Status, payload, hash)
	return err
}

// SetHypothesisStatus moves a hypothesis to a new status. A failed or rejected hypothesis stays that way.
func (s *Store) SetHypothesisStatus(ctx context.Context, id, status string) error {
	if !validHypothesisStatus[status] {
		return fmt.Errorf("invalid hypothesis status %q", status)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE hypotheses SET status = ?, updated_at = ? WHERE hypothesis_id = ? AND status NOT IN ('failed', 'rejected')`,
		status, now(), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("hypothesis %s not found or already closed", id)
	}
	return nil
}

// FailedHypothesisIDs returns the IDs the builder must not propose again.
func (s *Store) FailedHypothesisIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hypothesis_id FROM hypotheses WHERE status IN ('failed', 'rejected')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, rows.Err()
}

// ListHypotheses returns hypotheses with the given status ordered by rank. Empty status returns all.
func (s *Store) ListHypotheses(ctx context.Context, status string) ([]HypothesisRecord, error) {
	query := `SELECT hypothesis_id, run_id, cause, vuln_class, stage_id, artifact_type, mutation, rank, rank_score, status, payload_json FROM hypotheses`
	var args []any
	if status != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY rank, hypothesis_id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HypothesisRecord
	for rows.Next() {
		var r HypothesisRecord
		var payload string
		if err := rows.Scan(&r.HypothesisID, &r.RunID, &r.Cause, &r.VulnClass, &r.StageID, &r.ArtifactType, &r.Mutation, &r.Rank, &r.RankScore, &r.Status, &payload); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(payload), &r.Payload); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

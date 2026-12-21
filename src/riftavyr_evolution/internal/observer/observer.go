// Package observer records structured, provenance-preserving execution telemetry.
package observer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"riftavyr_evolution/internal/storage"
)

// Observer binds telemetry to one controller-owned run.
type Observer struct {
	store *storage.Store
	runID string
	env   string
}

// New constructs an observer for a single run.
func New(store *storage.Store, runID, environment string) *Observer {
	return &Observer{store: store, runID: runID, env: environment}
}

// RecordEvent stores a content-fingerprinted observation using an idempotency key.
// Failed and incomplete events are retained as negative evidence by the storage layer.
func (o *Observer) RecordEvent(
	ctx context.Context,
	component, operation, status string,
	duration time.Duration,
	input, output []byte,
	strategyID, benchmarkID, dedupKey string,
	provenance map[string]any,
) (*storage.ObservationRecord, bool, error) {
	if o == nil || o.store == nil || o.runID == "" {
		return nil, false, errors.New("observer is not initialized")
	}
	if strings.TrimSpace(component) == "" || strings.TrimSpace(operation) == "" ||
		strings.TrimSpace(status) == "" || duration < 0 {
		return nil, false, errors.New("observation component, operation, status, and non-negative duration are required")
	}
	if dedupKey == "" {
		return nil, false, errors.New("observation deduplication key is required")
	}
	if o.env == "" {
		o.env = "unknown"
	}
	if !strings.HasPrefix(dedupKey, o.runID+":") {
		dedupKey = o.runID + ":" + dedupKey
	}
	idMaterial := sha256.Sum256([]byte(o.runID + "|" + dedupKey))
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	record := &storage.ObservationRecord{
		ID:                "obs_" + hex.EncodeToString(idMaterial[:16]),
		RunID:             o.runID,
		Timestamp:         time.Now().UTC().Format(time.RFC3339Nano),
		Component:         component,
		Operation:         operation,
		DurationMs:        duration.Milliseconds(),
		Status:            status,
		HeapAllocBytes:    mem.HeapAlloc,
		InputFingerprint:  storage.ComputeSHA256(input),
		OutputFingerprint: storage.ComputeSHA256(output),
		DedupKey:          dedupKey,
		Environment:       o.env,
		StrategyID:        strategyID,
		BenchmarkID:       benchmarkID,
		Provenance:        provenance,
	}
	inserted, err := o.store.InsertObservation(ctx, record)
	if err != nil {
		return nil, false, fmt.Errorf("persist observation: %w", err)
	}
	return record, inserted, nil
}

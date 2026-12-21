package observer

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"riftavyr_evolution/internal/storage"
)

func TestObserverRecordsFingerprintsAndNegativeEvidence(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "obs_leaf.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	_ = store.RecordRunStart(ctx, "run_leaf_1", "unit", "cfg_hash")
	obs := New(store, "run_leaf_1", "linux")

	rec, inserted, err := obs.RecordEvent(
		ctx,
		"scheduler",
		"probe_op",
		"failed",
		25*time.Millisecond,
		[]byte("input_alpha"),
		[]byte("timeout_error"),
		"strat_test_v1",
		"bench_v1",
		"dedup_leaf_1",
		map[string]any{"failure_class": "timeout"},
	)
	if err != nil || !inserted {
		t.Fatalf("expected observation insert, inserted=%v err=%v", inserted, err)
	}
	if !rec.NegativeEvidence || len(rec.InputFingerprint) != 64 || len(rec.RecordHash) != 64 {
		t.Fatalf("unexpected observation metadata: %+v", rec)
	}
}

package soak

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"riftavyr_evolution/internal/loop"
)

func fixture(t *testing.T, mode string) string {
	t.Helper()
	root := t.TempDir()
	files := append([]string{}, loop.ProtectedFiles...)
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join("../..", f))
		if err != nil {
			t.Fatal(err)
		}
		if f == loop.SettingsFile {
			data = []byte("autonomy_mode: " + mode + "\nallowed_directories: [artifacts, logs, proposals, reports, state]\n" +
				"allowed_tools: [python3]\nmax_cycles_per_day: 1000\ncooldown_cycles: 3\nregression_window: 20\n")
		}
		os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o700)
		os.WriteFile(filepath.Join(root, f), data, 0o600)
	}
	if err := loop.Lock(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func engine(t *testing.T, root string, ev loop.Evaluator) *loop.Engine {
	t.Helper()
	e, err := loop.New(root)
	if err != nil {
		t.Fatal(err)
	}
	e.Evaluate = ev
	return e
}

func good(batches ...loop.Batch) loop.Evaluator {
	return func(context.Context, map[string]float64) (*loop.Evaluation, error) {
		base := loop.Metrics{TP: 300, FN: 700, FP: 10, TN: 990}
		better := loop.Metrics{TP: 600, FN: 400, FP: 10, TN: 990}
		return &loop.Evaluation{Holdout: base, Live: batches, Candidates: []loop.Candidate{{ID: "thr_good", Risk: "low",
			Cutoffs: map[string]float64{"*": 0.6}, Holdout: better, RepeatRecalls: []float64{0.6, 0.6}}}}, nil
	}
}

func activeFile(root string) string {
	data, _ := os.ReadFile(filepath.Join(root, "artifacts/active.json"))
	return string(data)
}

func cycle(t *testing.T, e *loop.Engine) {
	t.Helper()
	if _, err := e.RunCycle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSoak(t *testing.T) {
	root := fixture(t, "auto_low_risk")
	rng := rand.New(rand.NewSource(1))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 120; i++ {
		b := loop.Batch{Hash: fmt.Sprint(i), TP: 6 + rng.Intn(3), FN: 1, TN: 3}
		cycle(t, engine(t, root, good(b))) // a new engine each time proves resume from disk
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if after.HeapAlloc > before.HeapAlloc+64<<20 {
		t.Fatal("memory growth")
	}
	if _, err := loop.VerifyAudit(root); err != nil {
		t.Fatal(err)
	}
}

func TestBadPromotionRollsBack(t *testing.T) {
	root := fixture(t, "auto_low_risk")
	cycle(t, engine(t, root, good()))
	applied := activeFile(root)
	cycle(t, engine(t, root, good(loop.Batch{Hash: "bad", TP: 1, FN: 30, FP: 10})))
	if applied == "" || activeFile(root) == applied {
		t.Fatal("no rollback")
	}
}

func TestReviewNeverApplies(t *testing.T) {
	root := fixture(t, "review")
	cycle(t, engine(t, root, good()))
	if activeFile(root) != "" {
		t.Fatal("applied in review mode")
	}
	if _, err := os.Stat(filepath.Join(root, "proposals/loop_thr_good.json")); err != nil {
		t.Fatal(err)
	}
	if err := engine(t, root, good()).Approve(context.Background(), "thr_good"); err != nil || activeFile(root) == "" {
		t.Fatalf("approve failed: %v", err)
	}
}

func TestAdversarial(t *testing.T) {
	root := fixture(t, "auto_full")
	overfit := func(context.Context, map[string]float64) (*loop.Evaluation, error) {
		m := loop.Metrics{TP: 30, FN: 70, FP: 1, TN: 99}
		return &loop.Evaluation{Holdout: m, Candidates: []loop.Candidate{{ID: "thr_overfit", Risk: "low", Holdout: m, RepeatRecalls: []float64{0.3, 0.3}}}}, nil
	}
	cycle(t, engine(t, root, overfit))
	if activeFile(root) != "" {
		t.Fatal("overfit candidate applied")
	}
	os.WriteFile(filepath.Join(root, "state/KILL"), nil, 0o600)
	if _, err := engine(t, root, good()).RunCycle(context.Background()); err == nil {
		t.Fatal("ran with kill switch")
	}
	os.Remove(filepath.Join(root, "state/KILL"))
	os.WriteFile(filepath.Join(root, "internal/promotion/gate_v2.go"), []byte("package promotion"), 0o600)
	if _, err := engine(t, root, good()).RunCycle(context.Background()); err == nil {
		t.Fatal("ran with a tampered gate")
	}
}

func TestCrashDuringEvaluationResumes(t *testing.T) {
	root := fixture(t, "auto_low_risk")
	func() {
		defer func() { recover() }()
		engine(t, root, func(context.Context, map[string]float64) (*loop.Evaluation, error) { panic("crash") }).RunCycle(context.Background())
	}()
	cycle(t, engine(t, root, good()))
}

package promotion

import (
	"errors"
	"testing"
)

func TestBadPromotionRollsBackAutomatically(t *testing.T) {
	rolled, reported := 0, ""
	guard, err := NewGuard(GuardConfig{
		BaselineRecall: 0.5, BaselinePrecision: 0.9, Window: 40, Tolerance: 0.02, HypothesisID: "hyp_x",
		Rollback:   func() error { rolled++; return nil },
		OnRollback: func(id, _ string) { reported = id },
	})
	if err != nil {
		t.Fatal(err)
	}
	state, _ := guard.Observe(Batch{TP: 2, FN: 18})
	if state != GuardRolledBack || rolled != 1 || reported != "hyp_x" {
		t.Fatalf("expected rollback, got %s rolled=%d reported=%q", state, rolled, reported)
	}
	guard.Observe(Batch{TP: 1, FN: 50})
	if rolled != 1 {
		t.Fatal("rollback must happen once")
	}
}

func TestGoodPromotionPassesWindow(t *testing.T) {
	guard, _ := NewGuard(GuardConfig{
		BaselineRecall: 0.5, BaselinePrecision: 0.9, Window: 20, Tolerance: 0.02,
		Rollback: func() error { return nil },
	})
	state, _ := guard.Observe(Batch{TP: 10, FN: 4, FP: 0, TN: 6})
	if state != GuardPassed {
		t.Fatalf("expected passed, got %s", state)
	}
}

func TestPrecisionDropRollsBack(t *testing.T) {
	rolled := false
	guard, _ := NewGuard(GuardConfig{
		BaselineRecall: 0.1, BaselinePrecision: 0.9, Window: 20, Tolerance: 0.02,
		Rollback: func() error { rolled = true; return nil },
	})
	guard.Observe(Batch{TP: 6, FP: 6, TN: 2, FN: 0})
	if !rolled {
		t.Fatal("precision drop must roll back")
	}
}

func TestRollbackErrorIsReported(t *testing.T) {
	guard, _ := NewGuard(GuardConfig{
		BaselineRecall: 0.9, Window: 10, Rollback: func() error { return errors.New("boom") },
	})
	if _, err := guard.Observe(Batch{FN: 10}); err == nil {
		t.Fatal("rollback error must surface")
	}
	if _, err := NewGuard(GuardConfig{}); err == nil {
		t.Fatal("invalid config must fail")
	}
}

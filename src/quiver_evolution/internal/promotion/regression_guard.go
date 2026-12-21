package promotion

import (
	"errors"
	"sync"
)

type Batch struct{ TP, FN, FP, TN int }

type GuardConfig struct {
	BaselineRecall    float64
	BaselinePrecision float64
	Window            int
	Tolerance         float64
	HypothesisID      string
	Rollback          func() error
	OnRollback        func(hypothesisID, reason string)
}

type GuardState string

const (
	GuardWatching   GuardState = "watching"
	GuardPassed     GuardState = "passed"
	GuardRolledBack GuardState = "rolled_back"
)

// Guard watches outcomes after a promotion and rolls back when quality falls below the pre-promotion baseline.
type Guard struct {
	mu    sync.Mutex
	cfg   GuardConfig
	seen  Batch
	state GuardState
}

func NewGuard(cfg GuardConfig) (*Guard, error) {
	if cfg.Window <= 0 || cfg.Rollback == nil {
		return nil, errors.New("guard needs a positive window and a rollback function")
	}
	return &Guard{cfg: cfg, state: GuardWatching}, nil
}

func (g *Guard) State() GuardState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state
}

// Observe adds new outcomes. It returns the state after this batch and any rollback error.
func (g *Guard) Observe(batch Batch) (GuardState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != GuardWatching {
		return g.state, nil
	}
	g.seen.TP += batch.TP
	g.seen.FN += batch.FN
	g.seen.FP += batch.FP
	g.seen.TN += batch.TN
	total := g.seen.TP + g.seen.FN + g.seen.FP + g.seen.TN
	reason := ""
	if recall, ok := ratio(g.seen.TP, g.seen.TP+g.seen.FN); ok &&
		total >= g.cfg.Window/2 && recall < g.cfg.BaselineRecall-g.cfg.Tolerance {
		reason = "recall fell below the pre-promotion baseline"
	}
	if precision, ok := ratio(g.seen.TP, g.seen.TP+g.seen.FP); ok &&
		total >= g.cfg.Window/2 && precision < g.cfg.BaselinePrecision-g.cfg.Tolerance {
		reason = "precision fell below the pre-promotion baseline"
	}
	if reason != "" {
		if err := g.cfg.Rollback(); err != nil {
			// Stay in watching state so the next batch retries the rollback.
			return g.state, err
		}
		g.state = GuardRolledBack
		if g.cfg.OnRollback != nil {
			g.cfg.OnRollback(g.cfg.HypothesisID, reason)
		}
		return g.state, nil
	}
	if total >= g.cfg.Window {
		g.state = GuardPassed
	}
	return g.state, nil
}

package promotion

import "testing"

func base() GateMetrics {
	return GateMetrics{TP: 60, FN: 140, FP: 5, TN: 195, CriticalRecall: map[string]float64{"sqli": 0.3, "ssrf": 0.2}, CPUSeconds: 1, PeakMemMB: 50}
}

func good() GateMetrics {
	return GateMetrics{TP: 140, FN: 60, FP: 5, TN: 195, CriticalRecall: map[string]float64{"sqli": 0.6, "ssrf": 0.5}, CPUSeconds: 1, PeakMemMB: 50}
}

var repeats = []float64{0.7, 0.7, 0.7}

func TestGoodCandidatePromoted(t *testing.T) {
	decision := EvaluateGate(base(), good(), repeats, DefaultGateConfig())
	if !decision.Promote {
		t.Fatalf("expected promotion: %+v", decision.Reasons)
	}
}

func TestEachFailureBlocks(t *testing.T) {
	cfg := DefaultGateConfig()
	cases := map[string]func(*GateMetrics){
		"recall_gain":         func(metrics *GateMetrics) { metrics.TP, metrics.FN = 61, 139 },
		"precision_floor":     func(metrics *GateMetrics) { metrics.FP = 40 },
		"false_positive_rate": func(metrics *GateMetrics) { metrics.FP, metrics.TN = 12, 188 },
		"critical_recall":     func(metrics *GateMetrics) { metrics.CriticalRecall["sqli"] = 0.1 },
		"no_new_crashes":      func(metrics *GateMetrics) { metrics.Crashes = 1 },
		"resource_budget":     func(metrics *GateMetrics) { metrics.CPUSeconds = 500 },
	}
	cfg.CPUBudgetSeconds = 100
	for name, mutate := range cases {
		metrics := good()
		metrics.CriticalRecall = map[string]float64{"sqli": 0.6, "ssrf": 0.5}
		mutate(&metrics)
		decision := EvaluateGate(base(), metrics, repeats, cfg)
		if decision.Promote || decision.Checks[name] {
			t.Errorf("%s did not block: %+v", name, decision)
		}
	}
}

func TestMissingCriticalClassBlocks(t *testing.T) {
	metrics := good()
	delete(metrics.CriticalRecall, "ssrf")
	if EvaluateGate(base(), metrics, repeats, DefaultGateConfig()).Promote {
		t.Fatal("missing critical class must block")
	}
}

func TestIrreproducibleAndSingleRunBlock(t *testing.T) {
	if EvaluateGate(base(), good(), []float64{0.6, 0.8}, DefaultGateConfig()).Promote {
		t.Fatal("unstable recall must block")
	}
	if EvaluateGate(base(), good(), []float64{0.7}, DefaultGateConfig()).Promote {
		t.Fatal("a single run must block")
	}
}

func TestRepeatRecallFloorAllowsBoundedVariation(t *testing.T) {
	decision := EvaluateGate(base(), good(), []float64{0.26, 0.5, 0.75}, DefaultGateConfig())
	if !decision.Checks["reproducible"] {
		t.Fatalf("repeats above the configured floor should pass: %+v", decision)
	}
	decision = EvaluateGate(base(), good(), []float64{0.24, 0.5, 0.75}, DefaultGateConfig())
	if decision.Checks["reproducible"] {
		t.Fatalf("a repeat below the configured floor should fail: %+v", decision)
	}
}

func TestNoiseIsNotSignificant(t *testing.T) {
	before := GateMetrics{TP: 6, FN: 14, FP: 0, TN: 20, CriticalRecall: map[string]float64{}}
	after := GateMetrics{TP: 8, FN: 12, FP: 0, TN: 20, CriticalRecall: map[string]float64{}}
	decision := EvaluateGate(before, after, repeats, DefaultGateConfig())
	if decision.Promote || decision.Checks["significant"] {
		t.Fatalf("tiny sample should not be significant: %+v", decision)
	}
}

func TestUnmeasurableRecallBlocks(t *testing.T) {
	if EvaluateGate(GateMetrics{}, good(), repeats, DefaultGateConfig()).Promote {
		t.Fatal("unmeasurable baseline must block")
	}
}

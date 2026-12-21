package promotion

import (
	"fmt"
	"math"
	"sort"
)

// GateMetrics are holdout measurements for one configuration.
type GateMetrics struct {
	TP, FN, FP, TN int
	CriticalRecall map[string]float64
	Crashes        int
	Timeouts       int
	CPUSeconds     float64
	PeakMemMB      float64
}

type GateConfig struct {
	MinRecallGain       float64
	PrecisionFloor      float64
	MaxFPR              float64
	FPRTolerance        float64
	CriticalTolerance   float64
	CPUBudgetSeconds    float64
	MemBudgetMB         float64
	RepeatTolerance     float64
	RepeatFloorDrop     float64
	RequireSignificance bool
	Z                   float64
}

func DefaultGateConfig() GateConfig {
	return GateConfig{
		MinRecallGain: 0.02, PrecisionFloor: 0.90, MaxFPR: 0.05, FPRTolerance: 0.0,
		CriticalTolerance: 0.0, RepeatTolerance: 0.005, RepeatFloorDrop: 0.05, RequireSignificance: true, Z: 1.96,
	}
}

type GateDecision struct {
	Promote bool            `json:"promote"`
	Checks  map[string]bool `json:"checks"`
	Reasons []string        `json:"reasons"`
}

func ratio(numerator, denominator int) (float64, bool) {
	if denominator <= 0 {
		return 0, false
	}
	return float64(numerator) / float64(denominator), true
}

func wilson(successes, total int, z float64) (float64, float64) {
	p := float64(successes) / float64(total)
	n := float64(total)
	denominator := 1 + z*z/n
	center := (p + z*z/(2*n)) / denominator
	margin := z * math.Sqrt(p*(1-p)/n+z*z/(4*n*n)) / denominator
	return math.Max(0, center-margin), math.Min(1, center+margin)
}

// EvaluateGate decides whether a candidate may be promoted. repeatRecalls are recall values from repeated runs with different orderings.
func EvaluateGate(before, after GateMetrics, repeatRecalls []float64, cfg GateConfig) GateDecision {
	decision := GateDecision{Checks: map[string]bool{}}
	fail := func(name, reason string) {
		decision.Checks[name] = false
		decision.Reasons = append(decision.Reasons, name+": "+reason)
	}
	pass := func(name string) { decision.Checks[name] = true }

	baselineRecall, hasBaseline := ratio(before.TP, before.TP+before.FN)
	candidateRecall, hasCandidate := ratio(after.TP, after.TP+after.FN)
	if !hasBaseline || !hasCandidate {
		fail("recall_measurable", "recall cannot be computed")
		return decision
	}
	if candidateRecall-baselineRecall >= cfg.MinRecallGain {
		pass("recall_gain")
	} else {
		fail("recall_gain", fmt.Sprintf("gain %.4f below %.4f", candidateRecall-baselineRecall, cfg.MinRecallGain))
	}

	if precision, ok := ratio(after.TP, after.TP+after.FP); ok && precision >= cfg.PrecisionFloor {
		pass("precision_floor")
	} else {
		fail("precision_floor", fmt.Sprintf("precision below %.2f or unmeasurable", cfg.PrecisionFloor))
	}

	baselineFPR, _ := ratio(before.FP, before.FP+before.TN)
	if candidateFPR, ok := ratio(after.FP, after.FP+after.TN); ok &&
		candidateFPR <= baselineFPR+cfg.FPRTolerance && candidateFPR <= cfg.MaxFPR {
		pass("false_positive_rate")
	} else {
		fail("false_positive_rate", "false-positive rate rose or exceeds the ceiling")
	}

	classes := make([]string, 0, len(before.CriticalRecall))
	for class := range before.CriticalRecall {
		classes = append(classes, class)
	}
	sort.Strings(classes)
	criticalOK := true
	for _, class := range classes {
		recall, ok := after.CriticalRecall[class]
		if !ok || recall < before.CriticalRecall[class]-cfg.CriticalTolerance {
			criticalOK = false
			decision.Reasons = append(decision.Reasons, "critical_recall: dropped or missing for "+class)
		}
	}
	decision.Checks["critical_recall"] = criticalOK

	if after.Crashes <= before.Crashes && after.Timeouts <= before.Timeouts {
		pass("no_new_crashes")
	} else {
		fail("no_new_crashes", "crashes or timeouts increased")
	}

	if (cfg.CPUBudgetSeconds == 0 || after.CPUSeconds <= cfg.CPUBudgetSeconds) &&
		(cfg.MemBudgetMB == 0 || after.PeakMemMB <= cfg.MemBudgetMB) {
		pass("resource_budget")
	} else {
		fail("resource_budget", "measured CPU or memory above budget")
	}

	if len(repeatRecalls) >= 2 {
		low, high := repeatRecalls[0], repeatRecalls[0]
		for _, recall := range repeatRecalls {
			low, high = math.Min(low, recall), math.Max(high, recall)
		}
		floor := 0.0
		if before.TP+before.FN > 0 {
			floor = float64(before.TP)/float64(before.TP+before.FN) - cfg.RepeatFloorDrop
		}
		if high-low <= cfg.RepeatTolerance || (len(repeatRecalls) >= 3 && low >= floor) {
			pass("reproducible")
		} else {
			fail("reproducible", fmt.Sprintf("recall varied by %.4f across runs and fell below %.4f", high-low, floor))
		}
	} else {
		fail("reproducible", "fewer than two repeat runs supplied")
	}

	if cfg.RequireSignificance {
		_, baselineUpper := wilson(before.TP, before.TP+before.FN, cfg.Z)
		candidateLower, _ := wilson(after.TP, after.TP+after.FN, cfg.Z)
		lower := candidateRecall - baselineRecall -
			math.Sqrt(math.Pow(candidateRecall-candidateLower, 2)+math.Pow(baselineUpper-baselineRecall, 2))
		if lower > 0 {
			pass("significant")
		} else {
			fail("significant", fmt.Sprintf("difference interval lower bound %.4f is not above zero", lower))
		}
	}

	decision.Promote = true
	for _, passed := range decision.Checks {
		if !passed {
			decision.Promote = false
		}
	}
	return decision
}

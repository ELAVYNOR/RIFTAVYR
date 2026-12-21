package autonomy

import "testing"

func TestEveryModeAndRisk(t *testing.T) {
	want := map[string][3]Decision{ // low, medium, high
		"off":           {Reject, Reject, Reject},
		"review":        {Propose, Propose, Propose},
		"auto_low_risk": {Apply, Propose, Propose},
		"auto_full":     {Apply, Apply, Apply},
		"bogus":         {Reject, Reject, Reject},
	}
	for mode, row := range want {
		for i, risk := range []string{"low", "medium", "high"} {
			if got := Decide(Request{Mode: mode, Risk: risk, GatePassed: true}); got != row[i] {
				t.Fatalf("%s/%s = %s", mode, risk, got)
			}
			if Decide(Request{Mode: mode, Risk: risk}) != Reject {
				t.Fatal("failed gate must reject")
			}
		}
	}
	if Decide(Request{Mode: "auto_full", Risk: "high", GatePassed: true, IsCode: true}) == Apply {
		t.Fatal("code applied without permission")
	}
}

// Package autonomy decides what the engine may do with a candidate.
package autonomy

type Decision string

const (
	Reject  Decision = "reject"
	Propose Decision = "propose"
	Apply   Decision = "apply"
)

type Request struct {
	Mode        string
	Risk        string // low, medium, high
	GatePassed  bool
	IsCode      bool
	CodeAllowed bool
}

// Decide is the whole policy. Anything unknown is rejected.
func Decide(r Request) Decision {
	if !r.GatePassed || (r.Risk != "low" && r.Risk != "medium" && r.Risk != "high") {
		return Reject
	}
	switch r.Mode {
	case "review":
		return Propose
	case "auto_low_risk":
		if r.Risk == "low" && !r.IsCode {
			return Apply
		}
		return Propose
	case "auto_full":
		if r.IsCode && !r.CodeAllowed {
			return Propose
		}
		return Apply
	}
	return Reject
}

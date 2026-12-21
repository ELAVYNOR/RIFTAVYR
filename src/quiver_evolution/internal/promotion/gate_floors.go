package promotion

import "math"

// Clamp applies hard-coded floors. Settings can only make the gate stricter.
func (c GateConfig) Clamp() GateConfig {
	d := DefaultGateConfig()
	c.MinRecallGain = math.Max(c.MinRecallGain, d.MinRecallGain)
	c.PrecisionFloor = math.Max(c.PrecisionFloor, d.PrecisionFloor)
	c.MaxFPR = math.Min(c.MaxFPR, d.MaxFPR)
	c.FPRTolerance = math.Min(c.FPRTolerance, d.FPRTolerance)
	c.CriticalTolerance = math.Min(c.CriticalTolerance, d.CriticalTolerance)
	c.RepeatTolerance = math.Min(c.RepeatTolerance, d.RepeatTolerance)
	c.RepeatFloorDrop = math.Max(0, math.Min(c.RepeatFloorDrop, d.RepeatFloorDrop))
	c.Z = math.Max(c.Z, d.Z)
	c.RequireSignificance = true
	return c
}

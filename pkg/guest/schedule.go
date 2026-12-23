package guest

import (
	"fmt"
	"math"
	"math/rand"
)

// MaxScheduleGaps bounds TxSchedule.GapsNS.
const MaxScheduleGaps = 131072

// LatePolicy selects what happens when the sender falls behind its schedule.
type LatePolicy string

const (
	// LatePolicyCatchUp keeps the original departure times: overdue packets
	// leave back to back until the schedule is met. This is the default and
	// preserves the average rate.
	LatePolicyCatchUp LatePolicy = "catch_up"

	// LatePolicyShift moves the rest of the schedule later, so a stall never
	// causes a burst. The average rate drops instead.
	//
	// Each worker shifts only its own share of the schedule: when a worker is
	// later than its own gap, its next packet leaves one such gap after the
	// late one. When a stall
	// delays several workers at once, they all restart from about the same
	// moment and can then release their packets together. The intended spacing
	// is kept only with one worker (--parallelism 1).
	LatePolicyShift LatePolicy = "shift"
)

// TxSchedule defines departure times as gaps between packets, across all
// workers. GapsNS[i] is the time from packet i to packet i+1; the list repeats.
// A zero gap sends the next packet as soon as possible.
//
// The list is independent of the packet pool. To pair packet i with gap i, as
// in a trace replay, use one worker and make both the same length.
type TxSchedule struct {
	GapsNS     []uint64   `json:"gaps_ns"`
	LatePolicy LatePolicy `json:"late_policy,omitempty"`
}

// ConstantSchedule sends one packet every gapNS nanoseconds.
func ConstantSchedule(gapNS uint64) *TxSchedule {
	return &TxSchedule{GapsNS: []uint64{gapNS}}
}

// BurstSchedule sends size packets gapNS apart, then waits idleNS before the
// next burst.
func BurstSchedule(size int, gapNS, idleNS uint64) (*TxSchedule, error) {
	if size < 1 || size > MaxScheduleGaps {
		return nil, fmt.Errorf("burst size %d is outside 1..%d", size, MaxScheduleGaps)
	}
	gaps := make([]uint64, size)
	for i := range gaps {
		gaps[i] = gapNS
	}
	gaps[size-1] = idleNS
	return &TxSchedule{GapsNS: gaps}, nil
}

// PoissonSchedule draws n exponential gaps with a mean rate of pps. The same
// seed gives the same gaps. The sequence repeats after n packets.
func PoissonSchedule(pps float64, n int, seed int64) (*TxSchedule, error) {
	if !(pps > 0) || math.IsInf(pps, 0) {
		return nil, fmt.Errorf("poisson rate must be positive, got %v", pps)
	}
	if n < 1 || n > MaxScheduleGaps {
		return nil, fmt.Errorf("poisson length %d is outside 1..%d", n, MaxScheduleGaps)
	}
	rng := rand.New(rand.NewSource(seed))
	gaps := make([]uint64, n)
	for i := range gaps {
		gaps[i] = uint64(math.Round(rng.ExpFloat64() * 1e9 / pps))
	}
	return &TxSchedule{GapsNS: gaps}, nil
}

// ScheduleConfig is a ready-made plugin setting for the common patterns.
type ScheduleConfig struct {
	// Pattern is empty (no schedule), "constant", "burst", "poisson" or "gaps".
	Pattern    string     `json:"pattern"`
	LatePolicy LatePolicy `json:"late_policy"`

	GapNS     uint64   `json:"gap_ns"`     // constant, burst
	BurstSize int      `json:"burst_size"` // burst
	IdleNS    uint64   `json:"idle_ns"`    // burst
	PPS       float64  `json:"pps"`        // poisson
	Length    int      `json:"length"`     // poisson; 0 = 65536
	Seed      int64    `json:"seed"`       // poisson
	GapsNS    []uint64 `json:"gaps_ns"`    // gaps
}

// Build returns the schedule, or nil when no pattern is selected.
func (c ScheduleConfig) Build() (*TxSchedule, error) {
	var s *TxSchedule
	var err error
	switch c.Pattern {
	case "":
		return nil, nil
	case "constant":
		s = ConstantSchedule(c.GapNS)
	case "burst":
		s, err = BurstSchedule(c.BurstSize, c.GapNS, c.IdleNS)
	case "poisson":
		n := c.Length
		if n == 0 {
			n = 65536
		}
		s, err = PoissonSchedule(c.PPS, n, c.Seed)
	case "gaps":
		if len(c.GapsNS) == 0 || len(c.GapsNS) > MaxScheduleGaps {
			return nil, fmt.Errorf("gaps_ns has %d entries, want 1..%d", len(c.GapsNS), MaxScheduleGaps)
		}
		s = &TxSchedule{GapsNS: c.GapsNS}
	default:
		return nil, fmt.Errorf("unknown schedule pattern %q", c.Pattern)
	}
	if err != nil {
		return nil, err
	}
	if allZero(s.GapsNS) {
		return nil, fmt.Errorf("schedule gaps are all zero; omit the schedule to send at maximum speed")
	}
	s.LatePolicy = c.LatePolicy
	return s, nil
}

func allZero(gaps []uint64) bool {
	for _, g := range gaps {
		if g != 0 {
			return false
		}
	}
	return true
}

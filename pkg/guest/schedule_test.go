package guest

import (
	"math"
	"slices"
	"testing"
)

func TestScheduleConfig(t *testing.T) {
	if s, err := (ScheduleConfig{}).Build(); s != nil || err != nil {
		t.Fatalf("empty pattern = %v, %v", s, err)
	}
	s, err := ScheduleConfig{Pattern: "burst", BurstSize: 3, GapNS: 10, IdleNS: 1000, LatePolicy: LatePolicyShift}.Build()
	if err != nil || !slices.Equal(s.GapsNS, []uint64{10, 10, 1000}) || s.LatePolicy != LatePolicyShift {
		t.Fatalf("burst = %+v, %v", s, err)
	}
	for _, c := range []ScheduleConfig{
		{Pattern: "typo"}, {Pattern: "burst"}, {Pattern: "poisson"}, {Pattern: "poisson", PPS: math.NaN()},
		{Pattern: "poisson", PPS: 1, Length: MaxScheduleGaps + 1},
		{Pattern: "gaps"}, {Pattern: "gaps", GapsNS: []uint64{0, 0}}, {Pattern: "constant"},
		{Pattern: "burst", BurstSize: 4},
	} {
		if _, err := c.Build(); err == nil {
			t.Errorf("%+v: no error", c)
		}
	}
}

func TestPoissonSchedule(t *testing.T) {
	s, err := PoissonSchedule(1e5, 65536, 1)
	if err != nil {
		t.Fatal(err)
	}
	var sum, squares float64
	for _, gap := range s.GapsNS {
		sum += float64(gap)
		squares += float64(gap) * float64(gap)
	}
	mean := sum / 65536
	cv := math.Sqrt(squares/65536-mean*mean) / mean
	if math.Abs(mean-1e4) > 200 || math.Abs(cv-1) > 0.03 {
		t.Fatalf("mean %.1f ns, coefficient of variation %.3f; want 10000 and 1", mean, cv)
	}
	again, _ := PoissonSchedule(1e5, 65536, 1)
	if !slices.Equal(s.GapsNS, again.GapsNS) {
		t.Fatal("the same seed gave different gaps")
	}
}

package check

import (
	"math/rand"
	"strconv"
	"strings"
	"testing"

	"github.com/takehaya/xdperf/pkg/guest"
)

func field(t *testing.T, r, name string) float64 {
	h, v := strings.Split(TimingHeader, ","), strings.Split(r, ",")
	if len(h) != len(v) {
		t.Fatalf("%d fields, want %d: %s", len(v), len(h), r)
	}
	for i := range h {
		if h[i] == name {
			f, err := strconv.ParseFloat(v[i], 64)
			if err != nil {
				return -1 // empty or text
			}
			return f
		}
	}
	t.Fatal(name)
	return 0
}

func TestRow(t *testing.T) {
	burst, _ := guest.BurstSchedule(32, 1000, 500000)
	poisson, _ := guest.PoissonSchedule(1e5, 65536, 1)
	for name, s := range map[string]*guest.TxSchedule{"cbr": guest.ConstantSchedule(1000), "burst": burst, "poisson": poisson} {
		// A clock 40 ppm fast with 0..100 ns of jitter, delivered out of order.
		const n = 200000
		st := make([]uint64, n)
		now := 1.7e18
		base := uint64(now)
		var at float64
		for i := range st {
			st[i] = base + uint64(at*1.00004+rand.Float64()*100)
			at += float64(s.GapsNS[i%len(s.GapsNS)])
		}
		rand.Shuffle(n, func(i, j int) { st[i], st[j] = st[j], st[i] })
		r := row("hw", st, n, 0, n, s)
		if e := field(t, r, "err_max_ns"); e > 60 {
			t.Errorf("%s: max error %v: %s", name, e, r)
		}
		if p := field(t, r, "clock_ppm"); p < 39 || p > 41 {
			t.Errorf("%s: clock %v ppm", name, p)
		}
		if a, b := field(t, r, "gap_cv"), field(t, r, "ideal_cv"); a-b > .05 || b-a > .05 {
			t.Errorf("%s: cv %v, ideal %v", name, a, b)
		}
		if e := field(t, row("hw", st[:n-1], n-1, 0, n, s), "err_max_ns"); e != -1 {
			t.Errorf("%s: error %v reported despite a lost packet", name, e)
		}
	}
	field(t, row("sw", nil, 0, 5, 9, nil), "clock")
	field(t, row("sw", []uint64{1, 2, 3, 9}, 4, 0, 4, nil), "clock")
}

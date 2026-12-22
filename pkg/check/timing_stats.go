package check

import (
	"fmt"
	"math"
	"slices"

	"github.com/takehaya/xdperf/pkg/guest"
)

// TimingHeader names the columns of the row Timing prints;
// docs/ja/tx_schedule_measurement.md defines them.
const TimingHeader = "clock,arrived,missing_ts,rate_pps,gap_p1_ns,gap_p50_ns,gap_p99_ns,gap_p999_ns,gap_max_ns,gap_cv,ideal_cv,max_per_10ms,err_p50_ns,err_p99_ns,err_max_ns,clock_ppm"

func quantile(sorted []float64, q float64) float64 {
	return sorted[min(int(q*float64(len(sorted))), len(sorted)-1)]
}

func cv(v []float64) float64 {
	var sum, sq float64
	for _, x := range v {
		sum += x
	}
	mean := sum / float64(len(v))
	for _, x := range v {
		sq += (x - mean) * (x - mean)
	}
	return math.Sqrt(sq/float64(len(v))) / mean
}

// row summarises the arrival times as the columns of TimingHeader. sent is the number
// of packets sent; the schedule error needs every one of them, because a lost
// packet shifts the rest. arrived can exceed len(stamps) when records ran out.
func row(clock string, stamps []uint64, arrived, missing, sent uint64, s *guest.TxSchedule) string {
	if len(stamps) < 3 {
		return fmt.Sprintf("%s,%d,%d,,,,,,,,,,,,,", clock, arrived, missing)
	}
	slices.Sort(stamps) // receive queues interleave
	n := len(stamps)
	at := make([]float64, n)
	for i, t := range stamps {
		at[i] = float64(t - stamps[0])
	}
	gaps := make([]float64, n-1)
	for i := range gaps {
		gaps[i] = at[i+1] - at[i]
	}
	gapCV := cv(gaps)
	slices.Sort(gaps)
	burst, tail := 0, 0
	for i := range at {
		for at[i]-at[tail] >= 10e6 {
			tail++
		}
		burst = max(burst, i-tail+1)
	}
	out := fmt.Sprintf("%s,%d,%d,%.3f,%.0f,%.0f,%.0f,%.0f,%.0f,%.4f", clock, arrived, missing, float64(n-1)/at[n-1]*1e9,
		quantile(gaps, .01), quantile(gaps, .5), quantile(gaps, .99), quantile(gaps, .999), gaps[len(gaps)-1], gapCV)
	if s == nil {
		return out + fmt.Sprintf(",,%d,,,,", burst)
	}

	ideal := make([]float64, n)
	want := make([]float64, n-1)
	for i := range want {
		want[i] = float64(s.GapsNS[i%len(s.GapsNS)])
		ideal[i+1] = ideal[i] + want[i]
	}
	out += fmt.Sprintf(",%.4f,%d", cv(want), burst)
	if arrived != sent || missing != 0 || uint64(n) != sent {
		return out + ",,,,"
	}
	// The NIC clock and the sender's clock differ in rate and offset, so fit a
	// line and report the remaining error of each packet.
	var mx, my float64
	for i := range at {
		mx += ideal[i] / float64(n)
		my += at[i] / float64(n)
	}
	var sxx, sxy float64
	for i := range at {
		sxx += (ideal[i] - mx) * (ideal[i] - mx)
		sxy += (ideal[i] - mx) * (at[i] - my)
	}
	slope := sxy / sxx
	errs := make([]float64, n)
	for i := range at {
		errs[i] = at[i] - my - slope*(ideal[i]-mx)
	}
	slices.Sort(errs)
	median := quantile(errs, .5)
	for i := range errs {
		errs[i] = math.Abs(errs[i] - median)
	}
	slices.Sort(errs)
	return out + fmt.Sprintf(",%.0f,%.0f,%.0f,%.2f", quantile(errs, .5), quantile(errs, .99), errs[n-1], (slope-1)*1e6)
}

package xdperf

import (
	"context"
	"errors"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/takehaya/xdperf/pkg/guest"
)

// departures replays the per-worker tables and returns the merged times.
func departures(p *txPacing, perWorker int) []uint64 {
	var all []uint64
	for w, gaps := range p.gapsPS {
		t := p.firstPS[w]
		for i := range perWorker {
			all = append(all, t)
			t += gaps[i%len(gaps)]
		}
	}
	slices.Sort(all)
	return all
}

func TestPacingFromSchedule(t *testing.T) {
	gaps := []uint64{100, 0, 0, 700, 50, 9}
	for _, workers := range []int{1, 2, 3, 4, 5, 6, 7, 64} {
		p, err := pacingFromSchedule(&guest.TxSchedule{GapsNS: gaps}, workers)
		if err != nil {
			t.Fatal(err)
		}
		for w, table := range p.gapsPS {
			if len(table) != len(p.gapsPS[0]) || len(table) > len(gaps) {
				t.Fatalf("%d workers: worker %d has %d entries", workers, w, len(table))
			}
		}
		got := departures(p, 24)
		var want uint64
		for i := range got {
			if got[i] != want {
				t.Fatalf("%d workers: packet %d departs at %d ps, want %d", workers, i, got[i], want)
			}
			want += gaps[i%len(gaps)] * 1000
		}
	}
}

func TestPacingFromScheduleLongestGaps(t *testing.T) {
	gaps := slices.Repeat([]uint64{uint64(maxScheduleGap)}, guest.MaxScheduleGaps)
	p, err := pacingFromSchedule(&guest.TxSchedule{GapsNS: gaps, LatePolicy: guest.LatePolicyShift}, 127)
	if err != nil {
		t.Fatal(err)
	}
	if !p.shift {
		t.Fatal("late policy was dropped")
	}
	for _, table := range p.gapsPS {
		for i, gap := range table {
			if gap != 127*uint64(maxScheduleGap)*1000 {
				t.Fatalf("entry %d wrapped to %d", i, gap)
			}
		}
	}
}

func TestPacingFromScheduleErrors(t *testing.T) {
	for name, s := range map[string]*guest.TxSchedule{
		"empty":    {},
		"too long": {GapsNS: make([]uint64, guest.MaxScheduleGaps+1)},
		"all zero": {GapsNS: []uint64{0, 0}},
		"huge gap": {GapsNS: []uint64{math.MaxUint64}},
		"policy":   {GapsNS: []uint64{1}, LatePolicy: "drop"},
	} {
		if _, err := pacingFromSchedule(s, 2); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPacingFromPPS(t *testing.T) {
	// 3 Mpps needs sub-nanosecond gaps; 2 pps over 4 workers needs gaps above 1 s.
	for _, tt := range []struct {
		pps     uint64
		workers int
	}{{3_000_000, 1}, {3_000_000, 7}, {2, 4}, {148_809_523, 16}} {
		p := pacingFromPPS(tt.pps, tt.workers)
		got := departures(p, 1000)
		last := len(got) - 1
		want := float64(last) * 1e12 / float64(tt.pps)
		if diff := math.Abs(float64(got[last]) - want); diff > want*1e-3 {
			t.Errorf("%d pps, %d workers: packet %d departs at %d ps, want %.0f", tt.pps, tt.workers, last, got[last], want)
		}
	}
}

// fakeGate models the BPF gate on the synctest clock.
type fakeGate struct {
	start time.Time
	stop  atomic.Bool

	mu        sync.Mutex // guards next and remaining, like the BPF map
	next, gap time.Duration
	remaining uint64

	calls  int
	inCall time.Duration
	sent   []time.Duration
}

const (
	fakeIteration = 10 * time.Microsecond
	fakeEntry     = 20 * time.Millisecond // RCU wait on entry and exit
)

func (g *fakeGate) run() error {
	g.calls++
	entered := time.Now()
	time.Sleep(fakeEntry)
	g.stop.Store(false) // signals before the loop are lost
	for !g.stop.Load() {
		time.Sleep(fakeIteration)
		g.mu.Lock()
		if now := time.Since(g.start); g.remaining > 0 && now >= g.next {
			g.sent = append(g.sent, now)
			g.next += g.gap
			g.remaining--
		}
		g.mu.Unlock()
	}
	time.Sleep(fakeEntry)
	g.inCall += time.Since(entered)
	return nil
}

func (g *fakeGate) worker() *pacedWorker {
	return &pacedWorker{limited: true, run: g.run, interrupt: func() { g.stop.Store(true) },
		pause: func() { time.Sleep(fakeIteration) }, // the fake clock stands still otherwise
		progress: func() (time.Duration, uint64, error) {
			g.mu.Lock()
			defer g.mu.Unlock()
			return g.next - time.Since(g.start), g.remaining, nil
		}}
}

func TestPacedWorker(t *testing.T) {
	for _, tt := range []struct {
		name     string
		gap      time.Duration
		count    uint64
		maxCalls int
	}{
		// Every extra call would pause the schedule.
		{"dense", 100 * time.Microsecond, 5000, 1},
		{"spins between packets", 150 * time.Millisecond, 10, 1},
		{"sleeps between packets", 2 * time.Second, 10, 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &fakeGate{start: time.Now().Add(startDelay), gap: tt.gap, remaining: tt.count}
				if err := g.worker().loop(t.Context()); err != nil {
					t.Fatal(err)
				}
				if uint64(len(g.sent)) != tt.count {
					t.Fatalf("sent %d packets, want %d", len(g.sent), tt.count)
				}
				for i, at := range g.sent {
					if late := at - time.Duration(i)*tt.gap; late < 0 || late > fakeIteration {
						t.Fatalf("packet %d is %v late", i, late)
					}
				}
				if g.calls > tt.maxCalls {
					t.Fatalf("%d calls, want at most %d", g.calls, tt.maxCalls)
				}
				if elapsed := time.Since(g.start); tt.maxCalls > 1 && g.inCall > elapsed/10 {
					t.Fatalf("spent %v of %v in calls", g.inCall, elapsed)
				}
			})
		})
	}
}

func TestPacedWorkerStops(t *testing.T) {
	for name, gap := range map[string]time.Duration{"sleeping": time.Hour, "spinning": time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				g := &fakeGate{start: time.Now(), next: gap, gap: gap, remaining: math.MaxUint64}
				started := time.Now()
				if err := g.worker().loop(ctx); err != nil {
					t.Fatal(err)
				}
				if took := time.Since(started); took > time.Second+2*fakeEntry {
					t.Fatalf("stopped after %v", took)
				}
			})
		})
	}
}

func TestPacedWorkerErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("failed")
		g := &fakeGate{start: time.Now(), gap: time.Millisecond, remaining: 1000}
		w := g.worker()
		w.run = func() error { return failure }
		if err := w.loop(t.Context()); !errors.Is(err, failure) {
			t.Fatalf("run error = %v", err)
		}
		// A failure while the call is running must end it.
		w = g.worker()
		progress, polls := w.progress, 0
		w.progress = func() (time.Duration, uint64, error) {
			if polls++; polls > 3 {
				return 0, 0, failure
			}
			return progress()
		}
		if err := w.loop(t.Context()); !errors.Is(err, failure) {
			t.Fatalf("progress error = %v", err)
		}
	})
}

func TestPacedWorkerRenewAt(t *testing.T) {
	epoch := time.Unix(1000, 0)
	w := pacedWorker{renewEvery: time.Second, epoch: epoch, phase: 300 * time.Millisecond}
	for _, tt := range []struct{ entered, want time.Duration }{
		{0, 1300 * time.Millisecond},
		{700 * time.Millisecond, 1300 * time.Millisecond},
		// Less than half a period before the boundary: wait for the next one.
		{900 * time.Millisecond, 2300 * time.Millisecond},
		{1300 * time.Millisecond, 2300 * time.Millisecond},
		{-5 * time.Second, 1300 * time.Millisecond},
	} {
		if got := w.renewAt(epoch.Add(tt.entered)).Sub(epoch); got != tt.want {
			t.Errorf("call entered at %v ends at %v, want %v", tt.entered, got, tt.want)
		}
	}
	if got := (&pacedWorker{}).renewAt(epoch); !got.IsZero() {
		t.Errorf("renewAt without a period = %v, want never", got)
	}
}

// A call must not outlive paceCallMax by much, or RCU grace periods wait for it.
func TestPacedWorkerRenewsCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const gap = 5 * time.Millisecond
		g := &fakeGate{start: time.Now().Add(startDelay), gap: gap, remaining: 1000} // 5 s of sending
		w := g.worker()
		w.renewEvery, w.epoch, w.phase = time.Second, time.Now(), 300*time.Millisecond
		var covers int
		var renewing bool
		var afterDeparture []time.Duration
		w.cover = func() {
			covers++
			renewing = true
			time.Sleep(paceCoverLead)
		}
		interrupt := w.interrupt
		w.interrupt = func() {
			g.mu.Lock()
			if renewing && len(g.sent) > 0 {
				afterDeparture = append(afterDeparture, time.Since(g.start)-g.sent[len(g.sent)-1])
				renewing = false
			}
			g.mu.Unlock()
			interrupt()
		}
		if err := w.loop(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(g.sent) != 1000 {
			t.Fatalf("sent %d packets, want 1000", len(g.sent))
		}
		// Calls end at 1.3, 2.3, 3.3 and 4.3 s; the fifth ends with the last packet.
		if g.calls != 5 || covers != 4 {
			t.Fatalf("%d calls and %d covers, want 5 and 4", g.calls, covers)
		}
		// Each renewal starts right after a departure, leaving the gap for it.
		for i, d := range afterDeparture {
			if d < 0 || d > 3*fakeIteration {
				t.Fatalf("renewal %d started %v after a departure", i, d)
			}
		}
		if len(afterDeparture) != 4 {
			t.Fatalf("saw %d renewals, want 4", len(afterDeparture))
		}
	})
}

// A worker asks for the keeper only when no other worker is inside a call.
func TestPacedWorkerCoversWhenAlone(t *testing.T) {
	for _, others := range []int32{0, 1} {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGate{start: time.Now().Add(startDelay), gap: 5 * time.Millisecond, remaining: 1000}
			w := g.worker()
			var live atomic.Int32
			live.Store(others)
			var covers int
			w.renewEvery, w.epoch, w.phase, w.live = time.Second, time.Now(), 300*time.Millisecond, &live
			w.cover = func() { covers++ }
			if err := w.loop(t.Context()); err != nil {
				t.Fatal(err)
			}
			// Renewals do not depend on the other workers; only the cover does.
			if g.calls != 5 {
				t.Fatalf("%d other workers inside: %d calls, want 5", others, g.calls)
			}
			if want := 4 * int(1-others); covers != want {
				t.Fatalf("%d other workers inside: %d covers, want %d", others, covers, want)
			}
			if live.Load() != others {
				t.Fatalf("live = %d after the run, want %d", live.Load(), others)
			}
		})
	}
}

// The program must stay in the dispatcher while a lone worker renews its call:
// the keeper has to be inside from before the worker leaves until after it is
// back, or each renewal costs two RCU grace periods.
func TestPaceKeeperCoversRenewals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var inside, emptied atomic.Int32 // live calls of the program; times the last one ended
		enter := func() { inside.Add(1) }
		leave := func() {
			if inside.Add(-1) == 0 {
				emptied.Add(1)
			}
		}
		k := newPaceKeeper()
		var stop atomic.Bool
		keeperDone := make(chan error, 1)
		go func() {
			keeperDone <- k.loop(ctx, func() error {
				time.Sleep(time.Millisecond) // waking up and entering the call
				enter()
				defer leave()
				for stop.Store(false); !stop.Load(); {
					time.Sleep(fakeIteration)
				}
				return nil
			}, func() { stop.Store(true) })
		}()

		g := &fakeGate{start: time.Now().Add(startDelay), gap: 5 * time.Millisecond, remaining: 1000}
		w := g.worker()
		var live atomic.Int32
		w.renewEvery, w.epoch, w.phase, w.live, w.cover = time.Second, time.Now(), 300*time.Millisecond, &live, k.cover
		run := w.run
		w.run = func() error {
			enter()
			defer leave()
			return run()
		}
		if err := w.loop(ctx); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := <-keeperDone; err != nil {
			t.Fatal(err)
		}
		// Four renewals; only the end of the run may leave no call behind.
		if g.calls != 5 || emptied.Load() != 1 {
			t.Fatalf("%d calls, the dispatcher was emptied %d times, want 5 and 1", g.calls, emptied.Load())
		}
	})
}

func TestPaceKeeper(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		k := newPaceKeeper()
		var stop atomic.Bool
		var inside atomic.Bool
		var calls, spent atomic.Int64
		run := func() error {
			calls.Add(1)
			entered := time.Now()
			stop.Store(false)
			inside.Store(true)
			for !stop.Load() {
				time.Sleep(fakeIteration)
			}
			inside.Store(false)
			spent.Add(int64(time.Since(entered)))
			return nil
		}
		done := make(chan error, 1)
		go func() { done <- k.loop(ctx, run, func() { stop.Store(true) }) }()

		for range 3 {
			k.cover()
			if !inside.Load() {
				t.Fatal("keeper is not inside its call after cover")
			}
			// A second request during the same call does not start another.
			k.cover()
			time.Sleep(time.Second)
			if inside.Load() {
				t.Fatal("keeper is still inside its call a second later")
			}
		}
		// A pair of requests is one call, or two when the second request arrives
		// after the keeper has taken the first; none lasts long.
		n, inCalls := calls.Load(), time.Duration(spent.Load())
		if n < 3 || n > 6 || inCalls > time.Duration(n)*(paceCoverHold+2*time.Millisecond) {
			t.Fatalf("%d calls, %v inside", n, inCalls)
		}
		k.cover()
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if inside.Load() {
			t.Fatal("keeper did not leave its call when the run ended")
		}
	})
}

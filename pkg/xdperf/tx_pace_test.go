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

	maxLate time.Duration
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
		g.iterate()
	}
	time.Sleep(fakeEntry)
	g.inCall += time.Since(entered)
	return nil
}

func (g *fakeGate) iterate() {
	time.Sleep(fakeIteration)
	g.mu.Lock()
	defer g.mu.Unlock()
	if now := time.Since(g.start); g.remaining > 0 && now >= g.next {
		g.sent = append(g.sent, now)
		g.maxLate = max(g.maxLate, now-g.next)
		g.next += g.gap
		g.remaining--
	}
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

// fakeDispatcher models the kernel's XDP dispatcher: a change of its program
// list holds the mutex for a grace period, which needs every call that is
// running at that moment to leave its loop once.
type fakeDispatcher struct {
	mutex chan struct{} // serves its waiters in order

	mu      sync.Mutex // guards the fields below
	users   int
	emptied int // times the last user left
	readers map[chan struct{}]struct{}
}

const fakeGrace = 5 * time.Millisecond

func newFakeDispatcher() *fakeDispatcher {
	return &fakeDispatcher{mutex: make(chan struct{}, 1), readers: make(map[chan struct{}]struct{})}
}

func (d *fakeDispatcher) gracePeriod() {
	d.mu.Lock()
	var running []chan struct{}
	for r := range d.readers {
		running = append(running, r)
	}
	d.mu.Unlock()
	for _, r := range running {
		<-r
	}
	time.Sleep(fakeGrace)
}

// foreignUpdate is an attach or detach by someone else.
func (d *fakeDispatcher) foreignUpdate() {
	d.mutex <- struct{}{}
	d.gracePeriod()
	<-d.mutex
}

func (d *fakeDispatcher) change(delta int) {
	d.mutex <- struct{}{}
	d.mu.Lock()
	before := d.users
	d.users += delta
	after := d.users
	if after == 0 {
		d.emptied++
	}
	d.mu.Unlock()
	if before == 0 || after == 0 {
		d.gracePeriod()
	}
	<-d.mutex
}

// call models BPF_PROG_RUN: a signal that arrives while the call waits for the
// mutex ends the loop after its first iteration.
func (d *fakeDispatcher) call(stop *atomic.Bool, iterate func()) error {
	stop.Store(false)
	d.change(1)
	reader := make(chan struct{})
	d.mu.Lock()
	d.readers[reader] = struct{}{}
	d.mu.Unlock()
	for {
		iterate()
		if stop.Load() {
			break
		}
	}
	d.mu.Lock()
	delete(d.readers, reader)
	d.mu.Unlock()
	close(reader)
	d.change(-1)
	return nil
}

type fakeFlow struct {
	gap   time.Duration
	count uint64
	enter time.Duration // user space time before each call

	lostAt, lostFor time.Duration // the CPU is taken away once, inside a call
}

type fakeRunResult struct {
	maxLate   time.Duration
	reactions int
	emptied   int
}

// runFakeWorkers runs one worker per flow on a shared dispatcher, with the
// keeper and, if wanted, the watchdog. disturb runs beside them.
func runFakeWorkers(t *testing.T, flows []fakeFlow, watchdog bool, disturb func(*fakeDispatcher)) fakeRunResult {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := newFakeDispatcher()
	var helpers, workers sync.WaitGroup
	k := newPaceKeeper()
	var keeperStop atomic.Bool
	helpers.Go(func() {
		_ = k.loop(ctx, func() error {
			time.Sleep(time.Millisecond) // waking up
			return d.call(&keeperStop, func() { time.Sleep(fakeIteration) })
		}, func() { keeperStop.Store(true) })
	})

	var live atomic.Int32
	epoch, start := time.Now(), time.Now().Add(startDelay)
	calls := make([]pacedCall, len(flows))
	gates := make([]*fakeGate, len(flows))
	for i, f := range flows {
		// The workers' departures interleave, as with --pps.
		g := &fakeGate{start: start, next: f.gap * time.Duration(i) / time.Duration(len(flows)), gap: f.gap, remaining: f.count}
		gates[i] = g
		w := g.worker()
		w.run = func() error {
			time.Sleep(f.enter)
			return d.call(&g.stop, func() {
				if f.lostFor > 0 && time.Since(epoch) >= f.lostAt {
					time.Sleep(f.lostFor)
					f.lostFor = 0
				}
				g.iterate()
			})
		}
		w.renewEvery, w.epoch, w.phase = time.Second, epoch, time.Second*time.Duration(i)/time.Duration(len(flows))
		w.live, w.cover, w.call = &live, k.cover, &calls[i]
		workers.Go(func() {
			if err := w.loop(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	var res fakeRunResult
	if watchdog {
		wd := paceWatchdog{
			calls: calls,
			cover: k.cover,
			sample: func(samples []paceSample) error {
				for i, g := range gates {
					g.mu.Lock()
					samples[i] = paceSample{wait: g.next - time.Since(g.start), sent: uint64(len(g.sent)), pending: g.remaining > 0}
					g.mu.Unlock()
				}
				return nil
			},
			fired: func(int, time.Duration) { res.reactions++ },
		}
		helpers.Go(func() { wd.loop(ctx) })
	}
	if disturb != nil {
		workers.Go(func() { disturb(d) })
	}
	workers.Wait()
	cancel()
	helpers.Wait()
	d.mu.Lock()
	res.emptied = d.emptied // the end of the run counts once
	d.mu.Unlock()
	for i, g := range gates {
		if uint64(len(g.sent)) != flows[i].count {
			t.Errorf("worker %d sent %d packets, want %d", i, len(g.sent), flows[i].count)
		}
		res.maxLate = max(res.maxLate, g.maxLate)
	}
	return res
}

// A foreign dispatcher update must not stop a worker until the last of the
// others renews its call.
func TestPaceWatchdogBoundsForeignUpdate(t *testing.T) {
	flows := slices.Repeat([]fakeFlow{{gap: 4 * time.Millisecond, count: 550}}, 4) // 2.2 s
	// A second update that is queued before the others are back inside: worker 1
	// has caused the reaction, and is stuck again while it enters its next call.
	// The next reaction has to wait for the rate limit and for the keeper, which
	// is itself stuck behind the update.
	slowEntry := slices.Repeat([]fakeFlow{{gap: 4 * time.Millisecond, count: 550, enter: 10 * time.Microsecond}}, 2)
	slowEntry[1].enter = 150 * time.Microsecond
	for _, tt := range []struct {
		name      string
		flows     []fakeFlow
		pauses    []time.Duration // before each update
		limit     time.Duration
		reactions int
	}{
		{"one update", flows, []time.Duration{0}, 30 * time.Millisecond, 1},
		// The second update is next in line for the mutex: it waits for the
		// keeper's call, and the workers wait outside.
		{"detach at once", flows, []time.Duration{0, 0}, 70 * time.Millisecond, 1},
		// The workers are back in their calls: one of them gets stuck again.
		{"detach a little later", flows, []time.Duration{0, 50 * time.Millisecond}, 30 * time.Millisecond, 2},
		{"detach during the entry", slowEntry, []time.Duration{0, 80 * time.Microsecond}, 180 * time.Millisecond, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Just after worker 0 renewed: the next to renew is worker 1 at 1.25 s,
			// and worker 0 is the last, at 2 s.
			disturb := func(d *fakeDispatcher) {
				time.Sleep(1050 * time.Millisecond)
				for _, pause := range tt.pauses {
					time.Sleep(pause)
					d.foreignUpdate()
				}
			}
			synctest.Test(t, func(t *testing.T) {
				if res := runFakeWorkers(t, tt.flows, false, disturb); res.maxLate < 400*time.Millisecond {
					t.Errorf("without the watchdog the longest delay is %v; the model does not show the problem", res.maxLate)
				}
			})
			synctest.Test(t, func(t *testing.T) {
				res := runFakeWorkers(t, tt.flows, true, disturb)
				if res.maxLate > tt.limit {
					t.Errorf("a packet was %v late, want at most %v", res.maxLate, tt.limit)
				}
				if res.reactions != tt.reactions {
					t.Errorf("%d reactions, want %d", res.reactions, tt.reactions)
				}
				// The keeper holds the program in the dispatcher until the run ends.
				if res.emptied != 1 {
					t.Errorf("the dispatcher was emptied %d times, want once", res.emptied)
				}
			})
		})
	}
}

// A worker that loses its CPU inside its call looks stuck until it runs again.
// Nothing blocks the others, so one early renewal of each is all it may cost.
func TestPaceWatchdogReactsOnceToLostCPU(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		flows := slices.Repeat([]fakeFlow{{gap: 4 * time.Millisecond, count: 550}}, 4)
		flows[0].lostAt, flows[0].lostFor = 1100*time.Millisecond, 500*time.Millisecond
		if res := runFakeWorkers(t, flows, true, nil); res.reactions != 1 || res.emptied != 1 {
			t.Errorf("%d reactions, the dispatcher was emptied %d times, want 1 and 1", res.reactions, res.emptied)
		}
	})
}

func TestPaceWatchdogStaysQuiet(t *testing.T) {
	steady := fakeFlow{gap: 5 * time.Millisecond, count: 400} // 2 s, always inside a call
	for _, tt := range []struct {
		name  string
		other fakeFlow
	}{
		{"steady", steady},
		{"overload", fakeFlow{gap: fakeIteration / 2, count: 100_000}}, // needs twice the time
		{"long sleeps", fakeFlow{gap: 700 * time.Millisecond, count: 3}},
		{"finished early", fakeFlow{gap: 5 * time.Millisecond, count: 100}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				if res := runFakeWorkers(t, []fakeFlow{steady, tt.other}, true, nil); res.reactions != 0 {
					t.Fatalf("%d reactions, want none", res.reactions)
				}
			})
		})
	}
}

// fakeWatch runs the watchdog on given samples of two workers.
type fakeWatch struct {
	sample func([]paceSample) error
	inside [2]bool // workers inside a call
	stays  bool    // an ended call does not return; otherwise the worker enters a new one
	cover  func(calls []pacedCall)
}

type fakeWatchResult struct {
	reactions []time.Duration // since the start
	ended     [2]int          // calls ended, per worker
	failed    []error
}

func (f fakeWatch) run(t *testing.T, d time.Duration) (res fakeWatchResult) {
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	start := time.Now()
	calls := make([]pacedCall, 2)
	for i := range calls {
		if f.inside[i] {
			var end context.CancelFunc
			end = func() {
				res.ended[i]++
				if !f.stays {
					calls[i].end.Store(&end)
				}
			}
			calls[i].end.Store(&end)
		}
	}
	wd := paceWatchdog{
		calls: calls, sample: f.sample,
		fired:  func(int, time.Duration) { res.reactions = append(res.reactions, time.Since(start)) },
		failed: func(err error) { res.failed = append(res.failed, err) },
	}
	if f.cover != nil {
		wd.cover = func() { f.cover(calls) }
	}
	wd.loop(ctx)
	return res
}

func TestPaceWatchdogReactions(t *testing.T) {
	stuck := paceSample{wait: -time.Millisecond, pending: true}
	idle := paceSample{wait: time.Millisecond, pending: true}
	oneStuck := func(s []paceSample) error { s[0], s[1] = stuck, idle; return nil }
	// stuckDuring has worker 0 stuck from 102 ms on, between two samples.
	stuckDuring := func(d time.Duration) func([]paceSample) error {
		start := time.Now()
		return func(s []paceSample) error {
			s[0], s[1] = idle, idle
			if at := time.Since(start) - 102*time.Millisecond; at >= 0 && at < d {
				s[0] = stuck
			}
			return nil
		}
	}
	both := [2]bool{true, true}

	t.Run("15 ms", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			if res := (fakeWatch{sample: stuckDuring(15 * time.Millisecond), inside: both}).run(t, time.Second); len(res.reactions) != 0 {
				t.Errorf("reactions at %v, want none", res.reactions)
			}
		})
	})
	t.Run("30 ms", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			res := fakeWatch{sample: stuckDuring(30 * time.Millisecond), inside: both}.run(t, time.Second)
			if len(res.reactions) != 1 || res.reactions[0] > 122*time.Millisecond {
				t.Errorf("reactions at %v, want one within 20 ms from 102 ms", res.reactions)
			}
		})
	})
	t.Run("once per episode", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			res := fakeWatch{sample: stuckDuring(500 * time.Millisecond), inside: both}.run(t, time.Second)
			// The stuck worker is not signalled: it would leave the call it enters.
			if len(res.reactions) != 1 || res.ended != [2]int{0, 1} {
				t.Errorf("reactions at %v ended the calls %v times, want one and [0 1]", res.reactions, res.ended)
			}
		})
	})
	t.Run("already ended", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// The ended call cannot return, and the stuck worker is released and
			// stuck again: there is nothing more to end.
			start := time.Now()
			res := fakeWatch{inside: both, stays: true, sample: func(s []paceSample) error {
				s[0], s[1] = stuck, idle
				if time.Since(start) == 200*time.Millisecond {
					s[0] = idle
				}
				return nil
			}}.run(t, time.Second)
			if len(res.reactions) != 1 || res.ended != [2]int{0, 1} {
				t.Errorf("reactions at %v ended the calls %v times, want one and [0 1]", res.reactions, res.ended)
			}
		})
	})
	t.Run("rate limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Stuck for 30 ms, then released for 10 ms, over and over.
			start := time.Now()
			res := fakeWatch{inside: both, sample: func(s []paceSample) error {
				s[0], s[1] = stuck, idle
				if time.Since(start)%(40*time.Millisecond) >= 30*time.Millisecond {
					s[0] = idle
				}
				return nil
			}}.run(t, time.Second)
			if n := len(res.reactions); n < 5 || n > 10 {
				t.Errorf("%d reactions in a second, want 5 to 10", n)
			}
			for i := 1; i < len(res.reactions); i++ {
				if apart := res.reactions[i] - res.reactions[i-1]; apart < 100*time.Millisecond {
					t.Errorf("reactions %v apart, want at least 100 ms", apart)
				}
			}
		})
	})
	t.Run("nobody to end", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			covers := 0
			res := fakeWatch{sample: oneStuck, inside: [2]bool{true, false}, cover: func([]pacedCall) { covers++ }}.run(t, time.Second)
			if len(res.reactions) != 0 || covers != 0 {
				t.Errorf("reactions at %v, keeper asked %d times without another call, want none", res.reactions, covers)
			}
		})
	})
	t.Run("left during cover", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// The other worker leaves by itself while the keeper is asked for, and
			// is back 50 ms later. Only the attempt that ends its call counts.
			covers := 0
			res := fakeWatch{sample: oneStuck, inside: both, cover: func(calls []pacedCall) {
				if covers++; covers == 1 {
					end := calls[1].end.Swap(nil)
					time.AfterFunc(50*time.Millisecond, func() { calls[1].end.Store(end) })
				}
			}}.run(t, time.Second)
			if len(res.reactions) != 1 || res.ended != [2]int{0, 1} || res.reactions[0] > 80*time.Millisecond {
				t.Errorf("reactions at %v ended the calls %v times, want one by 80 ms and [0 1]", res.reactions, res.ended)
			}
		})
	})
	t.Run("new call during cover", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// The stuck worker gets out of its call while the keeper is asked for,
			// and is stuck again in the next one.
			covers := 0
			res := fakeWatch{sample: oneStuck, inside: both, cover: func(calls []pacedCall) {
				if covers++; covers == 1 {
					next := context.CancelFunc(func() {})
					calls[0].end.Store(&next)
				}
			}}.run(t, time.Second)
			if len(res.reactions) != 2 {
				t.Errorf("reactions at %v, want one per call", res.reactions)
			}
		})
	})
	t.Run("host stall", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// The watchdog itself stands still for 200 ms, and the first thing it
			// sees is a worker that has not caught up yet.
			polls := 0
			res := fakeWatch{inside: both, sample: func(s []paceSample) error {
				s[0], s[1] = idle, idle
				if polls++; polls == 10 {
					time.Sleep(200 * time.Millisecond)
					s[0] = stuck
				}
				return nil
			}}.run(t, time.Second)
			if len(res.reactions) != 0 {
				t.Errorf("reactions at %v after a host stall, want none", res.reactions)
			}
		})
	})
	t.Run("failed reads", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			failure := errors.New("failed")
			polls := 0
			res := fakeWatch{inside: both, sample: func(s []paceSample) error {
				if polls++; polls <= 3 {
					return failure
				}
				return oneStuck(s)
			}}.run(t, time.Second)
			if len(res.failed) != 1 || !errors.Is(res.failed[0], failure) || len(res.reactions) != 1 {
				t.Errorf("reported %v, reactions at %v, want one of each", res.failed, res.reactions)
			}
		})
	})
}

// A worker without peers has nobody to end, so nothing may run beside it.
func TestPaceWatchdogNeedsTwoWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := &Xdperf{paceCalls: make([]pacedCall, 1)}
		x.startPaceWatchdog(t.Context())() // a started watchdog would read the missing BPF maps and panic
	})
}

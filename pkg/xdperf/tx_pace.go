package xdperf

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

const (
	psPerNS     = 1000
	psPerSecond = uint64(time.Second) * psPerNS

	// maxScheduleGap keeps every worker's gap sum within uint64 picoseconds.
	maxScheduleGap = time.Hour

	// The first BPF_PROG_RUN of the gate adds it to the kernel's XDP dispatcher
	// (bpf_prog_change_xdp), which waits for an RCU grace period: milliseconds.
	// Schedule zero leaves time for all workers to enter their calls.
	startDelay = 100 * time.Millisecond

	// Only waits longer than paceSleepAbove leave the call and sleep, returning
	// paceWakeEarly before the departure. Shorter waits spin in BPF.
	paceSleepAbove = 200 * time.Millisecond
	paceWakeEarly  = 100 * time.Millisecond

	// How often a running call is checked for completion or a long wait.
	pacePollInterval = 10 * time.Millisecond

	// A call holds the kernel's RCU read lock while it runs. The test-run loop
	// drops it only when it sees need_resched(), and a preemptible kernel (lazy
	// or full preemption) preempts the task before the loop looks. Every RCU
	// grace period on the host would then wait for the run to end, so a call
	// ends after paceCallMax and the worker enters a new one.
	paceCallMax = time.Second
	// A call is ended right after a departure when at least paceRenewGap is
	// left until the next one, so that the gap covers the time outside the
	// call (about 0.25 ms). Seeing the departure takes up to about 0.1 ms, so
	// the gap has to be about 0.4 ms. A Go timer can fire a millisecond late, so the watcher
	// sleeps only until paceWatchBefore ahead of the departure and then polls
	// the gate for it, pausing pacePollPause between two polls: polling back
	// to back would take the CPU from a worker where no CPU is idle.
	paceRenewGap    = 300 * time.Microsecond
	paceWatchBefore = 2 * time.Millisecond
	pacePollPause   = 20 * time.Microsecond
	// A worker that is alone waits up to paceCoverWait for the keeper's thread
	// to wake up, gives it paceCoverLead to enter its call, and then leaves its
	// own. The keeper stays for paceCoverHold.
	paceCoverWait = 50 * time.Millisecond
	paceCoverLead = 2 * time.Millisecond
	paceCoverHold = 40 * time.Millisecond

	// A worker with an overdue packet that has released nothing for
	// paceStallAfter is stuck, and the others end their calls (see
	// paceWatchdog): once per stuck worker, and at most once per
	// paceStallEvery.
	paceStallPoll  = 5 * time.Millisecond
	paceStallAfter = 20 * time.Millisecond
	paceStallEvery = 100 * time.Millisecond
)

// txPacing is the gap table of every worker, in picoseconds.
type txPacing struct {
	firstPS []uint64   // first departure, per worker
	gapsPS  [][]uint64 // repeating gaps, per worker
	shift   bool
}

// pacingFromPPS spaces packets evenly across all workers.
func pacingFromPPS(pps uint64, workers int) *txPacing {
	p := &txPacing{firstPS: make([]uint64, workers), gapsPS: make([][]uint64, workers)}
	for w := range workers {
		p.firstPS[w] = mulDiv(uint64(w), psPerSecond, pps)
		p.gapsPS[w] = []uint64{mulDiv(uint64(workers), psPerSecond, pps)}
	}
	return p
}

// mulDiv returns a*b/c without overflowing the product. The callers' quotients
// fit: a is a worker number and c is at least 1.
func mulDiv(a, b, c uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	q, _ := bits.Div64(hi, lo, c)
	return q
}

// pacingFromSchedule deals the global schedule out round-robin: worker w sends
// packets w, w+N, w+2N, ... at their original departure times. A worker's gaps
// repeat after lcm(len, N)/N entries, which never exceeds len.
func pacingFromSchedule(s *guest.TxSchedule, workers int) (*txPacing, error) {
	n := len(s.GapsNS)
	if n == 0 || n > guest.MaxScheduleGaps {
		return nil, fmt.Errorf("schedule has %d gaps, want 1..%d", n, guest.MaxScheduleGaps)
	}
	p := &txPacing{firstPS: make([]uint64, workers), gapsPS: make([][]uint64, workers)}
	switch s.LatePolicy {
	case "", guest.LatePolicyCatchUp:
	case guest.LatePolicyShift:
		p.shift = true
	default:
		return nil, fmt.Errorf("unknown schedule late_policy %q", s.LatePolicy)
	}

	// at(i) is the departure of packet i modulo 2^64. Only differences between
	// packets at most `workers` apart are used, so wraparound cancels out.
	prefix := make([]uint64, n+1)
	for i, gap := range s.GapsNS {
		if gap > uint64(maxScheduleGap) {
			return nil, fmt.Errorf("schedule gap %d is %d ns, above the limit of %v", i, gap, maxScheduleGap)
		}
		prefix[i+1] = prefix[i] + gap*psPerNS
	}
	if prefix[n] == 0 {
		return nil, fmt.Errorf("schedule gaps are all zero; omit the schedule to send at maximum speed")
	}
	at := func(i int) uint64 { return uint64(i/n)*prefix[n] + prefix[i%n] }

	entries := n / gcd(n, workers)
	for w := range workers {
		p.firstPS[w] = at(w)
		p.gapsPS[w] = make([]uint64, entries)
		for j := range entries {
			p.gapsPS[w][j] = at(w+(j+1)*workers) - at(w+j*workers)
		}
	}
	return p, nil
}

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// preparePacing selects the pacing of a packet-only run; nil means maximum speed.
func (x *Xdperf) preparePacing(resp *guest.GeneratorProcessResponse) error {
	if resp.Schedule != nil {
		if x.cfg.PPS > 0 {
			return fmt.Errorf("the plugin sets a schedule, which cannot be combined with --pps or --duration; use --count")
		}
		p, err := pacingFromSchedule(resp.Schedule, len(x.cpus))
		if err != nil {
			return err
		}
		x.pacing = p
	} else if x.cfg.PPS > 0 && !x.cfg.Infinite {
		x.pacing = pacingFromPPS(x.cfg.PPS, len(x.cpus))
	}
	if x.pacing == nil {
		return nil
	}
	return x.initPacingMaps()
}

func (x *Xdperf) initPacingMaps() error {
	numCPUs, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("failed to get possible CPU: %w", err)
	}
	entries := len(x.pacing.gapsPS[0]) // equal for all workers
	if err := coreelf.LoadPacedProgram(x.bpfobjs, x.bpfSpec, uint32(entries), x.cfg.DebugMode > 0); err != nil {
		return err
	}
	row := make([]uint64, numCPUs)
	for i := range entries {
		for slot, cpu := range x.cpus {
			row[cpu] = x.pacing.gapsPS[slot][i]
		}
		if err := x.bpfobjs.PaceGapMap.Put(uint32(i), row); err != nil {
			return fmt.Errorf("write gap %d: %w", i, err)
		}
	}
	states := make([]coreelf.BpfPaceState, numCPUs)
	for cpu := range states {
		// CPUs without a worker never release a packet (see paceKeeper).
		states[cpu].NextPs = math.MaxUint64
	}
	for slot, cpu := range x.cpus {
		states[cpu] = coreelf.BpfPaceState{
			NextPs:    x.pacing.firstPS[slot],
			Remaining: calculatePacketBatchPlan(x.cfg, slot).packets,
			Count:     uint32(entries),
		}
	}
	if err := x.bpfobjs.PaceStateMap.Put(uint32(0), states); err != nil {
		return fmt.Errorf("write pacing state: %w", err)
	}
	x.Logger.Info("TX schedule initialized", zap.Int("gaps_per_worker", entries), zap.Bool("shift_when_late", x.pacing.shift))
	return nil
}

// startPacing fixes schedule zero just before the workers start.
func (x *Xdperf) startPacing() error {
	now, err := monotonicNS()
	if err != nil {
		return err
	}
	cfg := coreelf.BpfPaceCfg{StartNs: now + uint64(startDelay), Limited: 1}
	if x.cfg.Infinite {
		cfg.Limited = 0
	}
	if x.pacing.shift {
		cfg.Shift = 1
	}
	x.pacingStart = cfg.StartNs
	x.pacingEpoch = time.Now()
	if err := x.bpfobjs.PaceCfgMap.Put(uint32(0), cfg); err != nil {
		return fmt.Errorf("start TX schedule: %w", err)
	}
	return nil
}

// monotonicNS reads the clock behind bpf_ktime_get_ns.
func monotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("read monotonic clock: %w", err)
	}
	return uint64(ts.Nano()), nil
}

// runPaced must be called on a locked OS thread, which receives the signals
// that end a call.
func (x *Xdperf) runPaced(ctx context.Context, cpu int, prog *ebpf.Program, data []byte, md coreelf.XdpMd) error {
	states := make([]coreelf.BpfPaceState, ebpf.MustPossibleCPU())
	pid, tid := unix.Getpid(), unix.Gettid()
	slot := slices.Index(x.cpus, cpu)
	w := pacedWorker{
		limited:    !x.cfg.Infinite,
		renewEvery: paceCallMax,
		epoch:      x.pacingEpoch,
		live:       &x.paceLive,
		call:       &x.paceCalls[slot],
		pause: func() {
			ts := unix.NsecToTimespec(int64(pacePollPause))
			_ = unix.Nanosleep(&ts, nil)
		},
		// Workers leave at different times, so that another one normally keeps
		// the program in the dispatcher (see paceKeeper).
		phase: paceCallMax * time.Duration(slot) / time.Duration(len(x.cpus)),
		run: func() error {
			// Flush every iteration: a larger batch would hold a released packet
			// until the batch ends.
			_, err := coreelf.RunLiveUntilSignal(prog, data, md, math.MaxUint32, 1)
			return err
		},
		// The Go runtime always handles SIGURG and ignores spurious ones.
		interrupt: func() { _ = unix.Tgkill(pid, tid, unix.SIGURG) },
		progress: func() (time.Duration, uint64, error) {
			if err := x.bpfobjs.PaceStateMap.Lookup(uint32(0), &states); err != nil {
				return 0, 0, fmt.Errorf("read pacing state: %w", err)
			}
			now, err := monotonicNS()
			if err != nil {
				return 0, 0, err
			}
			return x.departureWait(states[cpu], now), states[cpu].Remaining, nil
		},
	}
	if x.paceKeeper != nil {
		w.cover = x.paceKeeper.cover
	}
	return w.loop(ctx)
}

// pacedCall is a worker's current call, as the watchdog sees it.
type pacedCall struct {
	end atomic.Pointer[context.CancelFunc] // nil outside a call
}

func (c *pacedCall) active() bool { return c.end.Load() != nil }

// evict ends the call at once, without waiting for a departure or a cover. It
// reports whether there was a call to end; each call can be ended only once.
func (c *pacedCall) evict() bool {
	end := c.end.Swap(nil)
	if end == nil {
		return false
	}
	(*end)()
	return true
}

// pacedWorker keeps the BPF gate running until its packets are sent.
type pacedWorker struct {
	limited   bool
	run       func() error // blocks until interrupted or out of iterations
	interrupt func()       // ends run; harmless when it is not running
	// progress returns the time until the next departure (negative when
	// overdue) and the packets left. It is never called concurrently.
	progress func() (time.Duration, uint64, error)

	// A call ends at epoch + phase + n*renewEvery; zero renewEvery never ends
	// it. live, when set, counts the workers inside a call. cover, when set,
	// is called before a worker that is alone ends its call and keeps another
	// call of the program running meanwhile.
	renewEvery time.Duration
	epoch      time.Time
	phase      time.Duration
	live       *atomic.Int32
	cover      func()
	// call, when set, lets the watchdog end the current call.
	call *pacedCall
	// pause runs between two polls for a departure.
	pause func()
}

// renewAt returns when a call entered at `entered` has to end; the zero time
// means never. A call younger than half a period waits for the next one.
func (w *pacedWorker) renewAt(entered time.Time) time.Time {
	if w.renewEvery <= 0 {
		return time.Time{}
	}
	first := w.epoch.Add(w.phase)
	n := entered.Add(w.renewEvery/2).Sub(first)/w.renewEvery + 1
	return first.Add(max(n, 1) * w.renewEvery)
}

// renew gets ready to end the call and returns when it should end.
func (w *pacedWorker) renew(ctx context.Context, returned <-chan struct{}) error {
	// Another worker's call keeps the program in the dispatcher. A worker whose
	// peers are asleep or done is alone, like the worker of a one-worker run.
	if w.cover != nil && (w.live == nil || w.live.Load() <= 1) {
		w.cover()
	}
	wait, _, err := w.progress()
	if err != nil {
		return err
	}
	// A distant departure leaves enough time as it is.
	if wait > pacePollInterval {
		return nil
	}
	if wait > paceWatchBefore {
		select {
		case <-time.After(wait - paceWatchBefore):
		case <-returned:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
	// Leave right after a departure, when the wait has jumped to the next gap
	// and that gap covers the time outside the call. In a burst this waits for
	// the pause after it. A dense schedule has no such gap: after one poll
	// interval the call ends anyway, and the packets due meanwhile leave late.
	giveUp := time.Now().Add(pacePollInterval)
	for prev := wait; time.Now().Before(giveUp); {
		select {
		case <-returned:
			return nil
		case <-ctx.Done():
			return nil
		default:
		}
		wait, _, err := w.progress()
		if err != nil || (wait > prev && wait >= paceRenewGap) {
			return err
		}
		prev = wait
		w.pause()
	}
	return nil
}

func (w *pacedWorker) loop(ctx context.Context) error {
	for ctx.Err() == nil {
		wait, remaining, err := w.progress()
		if err != nil {
			return err
		}
		if w.limited && remaining == 0 {
			return nil
		}
		if wait > paceSleepAbove {
			select {
			case <-time.After(wait - paceWakeEarly):
			case <-ctx.Done():
			}
			continue
		}
		if err := w.runWatched(ctx); err != nil {
			return err
		}
	}
	return nil
}

// runWatched enters one call and ends it when there is nothing to do soon.
func (w *pacedWorker) runWatched(ctx context.Context) error {
	ctx, end := context.WithCancel(ctx)
	defer end()
	if w.call != nil {
		w.call.end.Store(&end)
		defer w.call.end.Store(nil)
	}
	returned := make(chan struct{})
	watched := make(chan error, 1)
	go func() {
		err := w.watch(ctx, returned)
		interruptUntil(returned, w.interrupt)
		watched <- err
	}()
	if w.live != nil {
		w.live.Add(1)
	}
	err := w.run()
	if w.live != nil {
		w.live.Add(-1)
	}
	close(returned)
	return errors.Join(err, <-watched)
}

// watch returns when the call should end or has ended.
func (w *pacedWorker) watch(ctx context.Context, returned <-chan struct{}) error {
	tick := time.NewTicker(pacePollInterval)
	defer tick.Stop()
	renewAt := w.renewAt(time.Now())
	for {
		select {
		case <-returned:
			return nil
		case <-ctx.Done():
			return nil
		case <-tick.C:
			wait, remaining, err := w.progress()
			if err != nil || (w.limited && remaining == 0) || wait > paceSleepAbove {
				return err
			}
			if !renewAt.IsZero() && !time.Now().Before(renewAt) {
				return w.renew(ctx, returned)
			}
		}
	}
}

// paceSample is one worker's progress as the watchdog sees it.
type paceSample struct {
	wait    time.Duration // until the next departure, negative when overdue
	sent    uint64
	pending bool // packets are left
}

// paceWatchdog bounds how long a foreign update of the kernel's XDP dispatcher
// stops the workers. Such an update (an XDP attach or detach, another xdperf)
// holds the dispatcher's mutex while it waits for an RCU grace period, which
// needs every running call to end once. The first worker that renews its call
// blocks on that mutex, and would stay blocked until the last one has renewed,
// up to a second later. When the watchdog sees a stuck worker it ends the calls
// of all the others at once.
//
// It asks for the keeper first. The mutex serves its waiters roughly in order,
// so the keeper joins the dispatcher before the workers leave it, and the
// program is not dropped and added again (two more grace periods).
//
// Nothing more can be done for a worker that stays stuck, so it causes one
// reaction until it is released: it sends a packet, or it gets out of its call
// and may then be stuck behind the next update while it enters a new one. A
// false alarm (a worker that lost its CPU) costs one early renewal per worker.
type paceWatchdog struct {
	sample func([]paceSample) error
	calls  []pacedCall // per worker
	cover  func()      // nil without a keeper
	fired  func(worker int, stalled time.Duration)
	failed func(error) // the first error of sample
}

// paceStall is what the watchdog keeps of one worker between two samples.
type paceStall struct {
	sent    uint64
	stalled time.Duration
	// The worker caused a reaction and is still stuck, and its call then.
	served   bool
	servedIn *context.CancelFunc
}

func (d *paceWatchdog) loop(ctx context.Context) {
	tick := time.NewTicker(paceStallPoll)
	defer tick.Stop()
	samples := make([]paceSample, len(d.calls))
	workers := make([]paceStall, len(d.calls))
	prev := time.Now()
	var last time.Time // of the last reaction
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := d.sample(samples); err != nil {
			if !failed {
				d.failed(err)
			}
			failed = true
			continue
		}
		// When the whole host stalls, so does this loop: the time it missed says
		// nothing about a worker.
		now := time.Now()
		step := min(now.Sub(prev), 2*paceStallPoll)
		prev = now
		worst, others := d.track(workers, samples, step)
		if worst < 0 || !others || (!last.IsZero() && now.Sub(last) < paceStallEvery) {
			continue
		}
		// Read before endOthers: the stuck worker may enter a new call while the
		// keeper is asked for.
		stuckIn := d.calls[worst].end.Load()
		if d.endOthers(workers) {
			w := &workers[worst]
			last, w.served, w.servedIn = now, true, stuckIn
			d.fired(worst, w.stalled)
		}
	}
}

// track updates every worker from its sample. It returns the worker that has
// been stuck the longest, for at least paceStallAfter and without a reaction
// yet, or -1, and whether a worker that is not stuck is inside a call.
func (d *paceWatchdog) track(workers []paceStall, samples []paceSample, step time.Duration) (worst int, others bool) {
	worst = -1
	for i, s := range samples {
		w := &workers[i]
		// An overloaded worker is always late but keeps releasing packets.
		if s.pending && s.wait < 0 && s.sent == w.sent {
			w.stalled += step
		} else {
			w.stalled, w.served = 0, false
			others = others || d.calls[i].active()
		}
		w.sent = s.sent
		if d.calls[i].end.Load() != w.servedIn {
			w.served = false
		}
		if w.stalled >= paceStallAfter && !w.served && (worst < 0 || w.stalled > workers[worst].stalled) {
			worst = i
		}
	}
	return worst, others
}

// endOthers asks for the keeper and then ends the calls of the workers that are
// not stalled. It reports whether there was a call to end, which is false when
// the others left their calls by themselves while the keeper was asked for.
func (d *paceWatchdog) endOthers(workers []paceStall) bool {
	if d.cover != nil {
		d.cover()
	}
	// A stuck worker holds no RCU read lock. A signal would only end the
	// call it is about to enter.
	ended := false
	for i := range d.calls {
		if workers[i].stalled == 0 && d.calls[i].evict() {
			ended = true
		}
	}
	return ended
}

// startPaceWatchdog starts the watchdog if there are other workers whose calls
// it could end. The returned function waits for it after ctx ends.
func (x *Xdperf) startPaceWatchdog(ctx context.Context) (wait func()) {
	if len(x.paceCalls) < 2 {
		return func() {}
	}
	states := make([]coreelf.BpfPaceState, ebpf.MustPossibleCPU())
	d := paceWatchdog{
		calls: x.paceCalls,
		sample: func(samples []paceSample) error {
			if err := x.bpfobjs.PaceStateMap.Lookup(uint32(0), &states); err != nil {
				return fmt.Errorf("read pacing state: %w", err)
			}
			now, err := monotonicNS()
			if err != nil {
				return err
			}
			for slot, cpu := range x.cpus {
				st := states[cpu]
				samples[slot] = paceSample{
					wait:    x.departureWait(st, now),
					sent:    st.Sent,
					pending: x.cfg.Infinite || st.Remaining > 0,
				}
			}
			return nil
		},
		fired: func(slot int, stalled time.Duration) {
			x.paceReactions.Add(1)
			x.Logger.Warn("a worker of the TX schedule is stuck, probably behind an XDP attach, detach or another xdperf on this host; ended the other workers' calls to release it",
				zap.Int("cpu", x.cpus[slot]), zap.Duration("stalled", stalled))
		},
		failed: func(err error) {
			x.Logger.Warn("the TX schedule watchdog could not check the workers; it keeps trying", zap.Error(err))
		},
	}
	if x.paceKeeper != nil {
		d.cover = x.paceKeeper.cover
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.loop(ctx)
	}()
	return func() { <-done }
}

// departureWait returns the time from now (CLOCK_MONOTONIC) until the next
// departure, negative when it is overdue.
func (x *Xdperf) departureWait(st coreelf.BpfPaceState, now uint64) time.Duration {
	return time.Duration(int64(x.pacingStart + st.NextPs/psPerNS - now))
}

// paceKeeper keeps a second call of the gate running while a worker that is
// alone renews its own. The kernel's XDP dispatcher drops a program when its
// last live run ends and adds it again for the next one, and each change waits
// for an RCU grace period: 10 to 30 ms in which nothing is sent. With two or
// more workers another worker's call normally keeps the program in the
// dispatcher, because they renew at different times; the keeper is needed for
// a one-worker run and while the other workers sleep through a long gap. It
// runs on a CPU without a worker, where the gate never releases a packet.
type paceKeeper struct {
	requests chan struct{}
	entering chan struct{} // the keeper is about to enter a call
	done     chan struct{} // closed when the keeper is gone
}

func newPaceKeeper() *paceKeeper {
	return &paceKeeper{requests: make(chan struct{}, 1), entering: make(chan struct{}, 1), done: make(chan struct{})}
}

// cover asks the keeper for a call, waits until its thread is about to enter
// one and gives it paceCoverLead to get inside. A keeper that is still in an
// earlier call ends that one first. The kernel does not tell when a call is
// live, so a thread that stalls right before the system call is not noticed.
func (k *paceKeeper) cover() {
	select {
	case <-k.entering: // left over from an earlier call
	default:
	}
	select {
	case k.requests <- struct{}{}:
	default: // already asked
	}
	select {
	case <-k.entering:
		time.Sleep(paceCoverLead)
	case <-k.done:
	case <-time.After(paceCoverWait):
	}
}

// loop serves cover requests until ctx ends. run blocks until interrupt.
func (k *paceKeeper) loop(ctx context.Context, run func() error, interrupt func()) error {
	defer close(k.done)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-k.requests:
		}
		returned := make(chan struct{})
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			select {
			case <-time.After(paceCoverHold):
			case <-ctx.Done():
			case <-returned:
			}
			interruptUntil(returned, interrupt)
		}()
		select {
		case k.entering <- struct{}{}:
		default:
		}
		err := run()
		close(returned)
		<-stopped
		if err != nil {
			return err
		}
	}
}

// spareCPU returns a CPU this process may use that has no worker, or -1.
func spareCPU(workers []int) int {
	var allowed unix.CPUSet
	// The main thread keeps the affinity the process was started with. A
	// failure (a host with more CPUs than the set holds) means no spare CPU.
	if err := unix.SchedGetaffinity(unix.Getpid(), &allowed); err != nil {
		return -1
	}
	for cpu := len(allowed)*64 - 1; cpu >= 0; cpu-- {
		if allowed.IsSet(cpu) && !slices.Contains(workers, cpu) {
			return cpu
		}
	}
	return -1
}

// startPaceKeeper starts the keeper. The returned function waits for it after
// ctx ends. Without a spare CPU there is no keeper, and every renewal of a
// worker that is alone pauses the schedule for two grace periods.
func (x *Xdperf) startPaceKeeper(ctx context.Context, prog *ebpf.Program, data []byte, md coreelf.XdpMd) (wait func(), err error) {
	cpu := spareCPU(x.cpus)
	if cpu < 0 {
		if len(x.cpus) == 1 {
			x.Logger.Warn("no CPU is free beside the worker; the schedule pauses for 10 to 30 ms about once a second, and the packets due meanwhile leave late")
		}
		return func() {}, nil
	}
	p, err := prog.Clone()
	if err != nil {
		return nil, fmt.Errorf("failed to clone XDP program: %w", err)
	}
	k := newPaceKeeper()
	x.paceKeeper = k
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer p.Close()
		runtime.LockOSThread() // never unlocked: the pinned thread ends with the goroutine
		var cpuset unix.CPUSet
		cpuset.Set(cpu)
		if err := unix.SchedSetaffinity(unix.Gettid(), &cpuset); err != nil {
			x.Logger.Warn("TX schedule keeper could not pin its CPU", zap.Int("cpu", cpu), zap.Error(err))
			close(k.done)
			return
		}
		pid, tid := unix.Getpid(), unix.Gettid()
		err := k.loop(ctx, func() error {
			_, err := coreelf.RunLiveUntilSignal(p, data, md, math.MaxUint32, 1)
			return err
		}, func() { _ = unix.Tgkill(pid, tid, unix.SIGURG) })
		if err != nil {
			x.Logger.Warn("TX schedule keeper stopped", zap.Error(err))
		}
	}()
	return func() { <-done }, nil
}

// pacingSummary reports how closely the gate followed the schedule. It covers
// the release decision only, not the driver, the NIC or the wire.
type pacingSummary struct {
	Packets    uint64  `json:"packets"`
	LateMeanNS float64 `json:"late_mean_ns"`
	LateMaxNS  uint64  `json:"late_max_ns"`
	// LateOverflow is set when a worker's lateness sum reached its limit;
	// late_mean_ns is then a lower bound.
	LateOverflow bool `json:"late_overflow,omitempty"`
	// StallReactions counts how often a stuck worker made the others end their
	// calls (see paceWatchdog).
	StallReactions uint64 `json:"stall_reactions"`
}

func (x *Xdperf) readPacingSummary() (*pacingSummary, error) {
	states := make([]coreelf.BpfPaceState, ebpf.MustPossibleCPU())
	if err := x.bpfobjs.PaceStateMap.Lookup(uint32(0), &states); err != nil {
		return nil, fmt.Errorf("read pacing state: %w", err)
	}
	s := &pacingSummary{StallReactions: x.paceReactions.Load()}
	var sum float64
	for _, st := range states {
		s.Packets += st.Sent
		sum += float64(st.LateSumNs)
		s.LateMaxNS = max(s.LateMaxNS, st.LateMaxNs)
		s.LateOverflow = s.LateOverflow || st.LateSumNs == math.MaxUint64
	}
	if s.Packets > 0 {
		s.LateMeanNS = sum / float64(s.Packets)
	}
	return s, nil
}

package xdperf

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/bits"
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

	// Entering and leaving BPF_PROG_RUN each wait for an RCU grace period
	// (bpf_prog_change_xdp), which takes milliseconds. Workers therefore stay in
	// one call, and schedule zero leaves time to enter it.
	startDelay = 100 * time.Millisecond

	// Only waits longer than paceSleepAbove leave the call and sleep, returning
	// paceWakeEarly before the departure. Shorter waits spin in BPF.
	paceSleepAbove = 200 * time.Millisecond
	paceWakeEarly  = 100 * time.Millisecond

	// How often a running call is checked for completion or a long wait.
	pacePollInterval = 10 * time.Millisecond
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
	if err := coreelf.LoadPacedProgram(x.bpfobjs, x.bpfSpec, uint32(entries)); err != nil {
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
	w := pacedWorker{
		limited: !x.cfg.Infinite,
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
			next := x.pacingStart + states[cpu].NextPs/psPerNS
			return time.Duration(int64(next - now)), states[cpu].Remaining, nil
		},
	}
	return w.loop(ctx)
}

// pacedWorker keeps the BPF gate running until its packets are sent.
type pacedWorker struct {
	limited   bool
	run       func() error // blocks until interrupted or out of iterations
	interrupt func()       // ends run; harmless when it is not running
	// progress returns the time until the next departure (negative when
	// overdue) and the packets left. It is never called concurrently.
	progress func() (time.Duration, uint64, error)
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
	returned := make(chan struct{})
	watched := make(chan error, 1)
	go func() {
		err := w.watch(ctx, returned)
		// A signal sent before the thread enters the call is lost, so repeat.
		for {
			select {
			case <-returned:
				watched <- err
				return
			default:
				w.interrupt()
				time.Sleep(time.Millisecond)
			}
		}
	}()
	err := w.run()
	close(returned)
	return errors.Join(err, <-watched)
}

// watch returns when the call should end or has ended.
func (w *pacedWorker) watch(ctx context.Context, returned <-chan struct{}) error {
	tick := time.NewTicker(pacePollInterval)
	defer tick.Stop()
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
		}
	}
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
}

func (x *Xdperf) readPacingSummary() (*pacingSummary, error) {
	states := make([]coreelf.BpfPaceState, ebpf.MustPossibleCPU())
	if err := x.bpfobjs.PaceStateMap.Lookup(uint32(0), &states); err != nil {
		return nil, fmt.Errorf("read pacing state: %w", err)
	}
	s := &pacingSummary{}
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

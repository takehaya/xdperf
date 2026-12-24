package xdperf

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"golang.org/x/sys/unix"
)

type packetBatchPlan struct {
	packets   uint64
	repeat    uint32
	batchSize uint32
	infinite  bool
}

// calculatePacketBatchPlan distributes the remainder by worker slot, not CPU ID.
// Packet budgets stay uint64; only individual BPF Run calls use uint32 repeats.
func calculatePacketBatchPlan(cfg Config, slot int) packetBatchPlan {
	workers := uint64(cfg.Parallelism)
	packets := cfg.Count / workers
	if uint64(slot) < cfg.Count%workers {
		packets++
	}
	plan := packetBatchPlan{
		packets: packets,
		// Keep repeat nonzero even for an empty budget so totalBatches can divide by it.
		repeat:    uint32(max(1, min(packets, math.MaxUint32))),
		batchSize: cfg.BatchSize,
		infinite:  cfg.Infinite,
	}
	if cfg.Infinite {
		plan.repeat = 1 << 20
		return plan
	}
	return plan
}

func (p packetBatchPlan) totalBatches() uint64 {
	if p.infinite {
		return 0
	}
	batches := p.packets / uint64(p.repeat)
	if p.packets%uint64(p.repeat) != 0 {
		batches++
	}
	return batches
}

type packetSender struct {
	run       func(repeat, batchSize uint32) (interrupted bool, err error)
	interrupt func()
	cpuSent   func() (uint64, error)
}

func (s *packetSender) loop(ctx context.Context, plan packetBatchPlan) error {
	returned := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-ctx.Done():
			interruptUntil(returned, s.interrupt)
		case <-returned:
		}
	}()
	defer func() {
		close(returned)
		<-watched
	}()

	remaining := plan.packets
	for ctx.Err() == nil && (plan.infinite || remaining > 0) {
		if plan.infinite {
			if _, err := s.run(plan.repeat, plan.batchSize); err != nil {
				return fmt.Errorf("bpf_prog_run failed: %w", err)
			}
			continue
		}
		done, err := s.call(uint32(min(uint64(plan.repeat), remaining)), plan.batchSize)
		if err != nil {
			return err
		}
		remaining -= done
	}
	return nil
}

// The kernel does not report how far an interrupted call got.
func (s *packetSender) call(repeat, batchSize uint32) (uint64, error) {
	before, err := s.cpuSent()
	if err != nil {
		return 0, err
	}
	interrupted, err := s.run(repeat, batchSize)
	if err != nil {
		return 0, fmt.Errorf("bpf_prog_run failed: %w", err)
	}
	if !interrupted {
		return uint64(repeat), nil
	}
	after, err := s.cpuSent()
	if err != nil {
		return 0, err
	}
	if after < before || after-before > uint64(repeat) {
		return 0, fmt.Errorf("packet counter went from %d to %d during a call for %d packets", before, after, repeat)
	}
	return after - before, nil
}

// A signal sent before the thread enters its call is lost.
func interruptUntil(returned <-chan struct{}, interrupt func()) {
	for {
		select {
		case <-returned:
			return
		default:
		}
		interrupt()
		select {
		case <-returned:
		case <-time.After(time.Millisecond):
		}
	}
}

func (x *Xdperf) runMaxSpeed(ctx context.Context, cpu int, prog *ebpf.Program, data []byte, md coreelf.XdpMd, plan packetBatchPlan) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	recs := make([]coreelf.BpfDatarec, ebpf.MustPossibleCPU())
	pid, tid := unix.Getpid(), unix.Gettid()
	s := packetSender{
		run: func(repeat, batchSize uint32) (bool, error) {
			return coreelf.RunLiveUntilSignal(prog, data, md, repeat, batchSize)
		},
		// The Go runtime always handles SIGURG and ignores spurious ones.
		interrupt: func() { _ = unix.Tgkill(pid, tid, unix.SIGURG) },
		cpuSent: func() (uint64, error) {
			if err := x.bpfobjs.TxStatsMap.Lookup(uint32(0), &recs); err != nil {
				return 0, fmt.Errorf("read packet counter: %w", err)
			}
			return recs[cpu].Packets, nil
		},
	}
	return s.loop(ctx, plan)
}

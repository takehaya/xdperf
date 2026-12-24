package xdperf

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestPacketBatchPlan(t *testing.T) {
	tests := []struct {
		name       string
		count, pps uint64
		workers    int
		packets    []uint64
		repeats    []uint32
		batches    []uint64
	}{
		{name: "worker remainder", count: 25601, workers: 3, packets: []uint64{8534, 8534, 8533}, repeats: []uint32{8534, 8534, 8533}, batches: []uint64{1, 1, 1}},
		{name: "rate does not change the split", count: 7, pps: 2, workers: 4, packets: []uint64{2, 2, 2, 1}, repeats: []uint32{2, 2, 2, 1}, batches: []uint64{1, 1, 1, 1}},
		{name: "zero count", workers: 1, packets: []uint64{0}, repeats: []uint32{1}, batches: []uint64{0}},
		{name: "unlimited uint32 boundary", count: math.MaxUint32 + 7, workers: 1, packets: []uint64{math.MaxUint32 + 7}, repeats: []uint32{math.MaxUint32}, batches: []uint64{2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Count: tt.count, PPS: tt.pps, Parallelism: tt.workers, BatchSize: 64}
			var total uint64
			for slot := range tt.workers {
				plan := calculatePacketBatchPlan(cfg, slot)
				if plan.packets != tt.packets[slot] || plan.repeat != tt.repeats[slot] {
					t.Fatalf("slot %d: packets/repeat = %d/%d, want %d/%d", slot, plan.packets, plan.repeat, tt.packets[slot], tt.repeats[slot])
				}
				if plan.totalBatches() != tt.batches[slot] {
					t.Fatalf("slot %d: batches = %d, want %d", slot, plan.totalBatches(), tt.batches[slot])
				}
				wantBatchSize := cfg.BatchSize
				if plan.batchSize != wantBatchSize {
					t.Fatalf("batch size = %d, want %d", plan.batchSize, wantBatchSize)
				}

				// Exercise the production send loop without BPF.
				// Check every call, including the shortened final batch.
				var sent, calls uint64
				err := sendUninterrupted(context.Background(), func(repeat, batchSize uint32) (bool, error) {
					want := uint32(min(uint64(plan.repeat), plan.packets-sent))
					if repeat == 0 || repeat != want || batchSize != wantBatchSize {
						t.Fatalf("run(%d, %d), want repeat %d, batch size %d", repeat, batchSize, want, wantBatchSize)
					}
					sent += uint64(repeat)
					calls++
					return false, nil
				}, plan)
				if err != nil || sent != plan.packets || calls != plan.totalBatches() {
					t.Fatalf("sent %d in %d calls, err %v; want %d in %d calls", sent, calls, err, plan.packets, plan.totalBatches())
				}
				total += sent
			}
			if total != cfg.Count {
				t.Fatalf("total sent = %d, want %d", total, cfg.Count)
			}
		})
	}
}

func TestPacketBatchPlanUint64Budget(t *testing.T) {
	plan := calculatePacketBatchPlan(Config{Count: math.MaxUint64, PPS: 10, Parallelism: 1}, 0)
	if plan.packets != math.MaxUint64 || plan.repeat != math.MaxUint32 || plan.totalBatches() != 1<<32+1 {
		t.Fatalf("budget was truncated: %+v", plan)
	}
}

func TestPacketBatchesInfinite(t *testing.T) {
	plan := calculatePacketBatchPlan(Config{Count: 7, PPS: 20000, Parallelism: 3, BatchSize: 64, Infinite: true}, 0)
	if plan.repeat != 1<<20 || plan.totalBatches() != 0 || plan.batchSize != 64 {
		t.Fatalf("infinite plan = %+v", plan)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	err := sendUninterrupted(ctx, func(repeat, batchSize uint32) (bool, error) {
		if repeat != 1<<20 || batchSize != 64 {
			t.Fatalf("infinite run(%d, %d)", repeat, batchSize)
		}
		calls++
		if calls == 3 {
			cancel()
		}
		return false, nil
	}, plan)
	if err != nil || calls != 3 {
		t.Fatalf("calls = %d, err = %v", calls, err)
	}
}

func TestPacketBatchesCancellation(t *testing.T) {
	for _, beforeRun := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		if beforeRun {
			cancel()
		}
		calls := 0
		plan := packetBatchPlan{packets: 5, repeat: 2, batchSize: 1}
		err := sendUninterrupted(ctx, func(uint32, uint32) (bool, error) {
			calls++
			cancel()
			return false, nil
		}, plan)
		cancel()
		wantCalls := 1
		if beforeRun {
			wantCalls = 0
		}
		if err != nil || calls != wantCalls {
			t.Fatalf("beforeRun = %v: calls = %d, err = %v", beforeRun, calls, err)
		}
	}
}

func TestPacketBatchesError(t *testing.T) {
	wantErr := errors.New("run failed")
	for _, infinite := range []bool{false, true} {
		calls := 0
		err := sendUninterrupted(context.Background(), func(uint32, uint32) (bool, error) {
			calls++
			return false, wantErr
		}, packetBatchPlan{packets: 5, repeat: 2, infinite: infinite})
		if !errors.Is(err, wantErr) || calls != 1 {
			t.Fatalf("infinite = %v: calls = %d, err = %v", infinite, calls, err)
		}
	}
}

func sendUninterrupted(ctx context.Context, run func(repeat, batchSize uint32) (bool, error), plan packetBatchPlan) error {
	s := packetSender{
		run:       run,
		interrupt: func() {},
		cpuSent:   func() (uint64, error) { return 0, nil },
	}
	return s.loop(ctx, plan)
}

type fakeRun struct {
	entryDelay time.Duration
	signals    chan struct{}
	txStatsMap atomic.Uint64
	repeats    []uint32
}

func (f *fakeRun) sender() *packetSender {
	f.signals = make(chan struct{})
	return &packetSender{
		run: func(repeat, _ uint32) (bool, error) {
			f.repeats = append(f.repeats, repeat)
			time.Sleep(f.entryDelay)
			start := time.Now()
			select {
			case <-time.After(time.Duration(repeat) * time.Microsecond):
				f.txStatsMap.Add(uint64(repeat))
				return false, nil
			case <-f.signals:
				f.txStatsMap.Add(uint64(time.Since(start) / time.Microsecond))
				return true, nil
			}
		},
		interrupt: f.interrupt,
		cpuSent:   func() (uint64, error) { return f.txStatsMap.Load(), nil },
	}
}

func (f *fakeRun) interrupt() {
	select {
	case f.signals <- struct{}{}:
	default:
	}
}

func TestPacketSenderStopsDuringCall(t *testing.T) {
	for name, plan := range map[string]packetBatchPlan{
		"finite":   {packets: 1 << 40, repeat: math.MaxUint32},
		"infinite": {repeat: 1 << 20, infinite: true},
	} {
		const entryDelay = 500 * time.Millisecond
		for _, cancelAfter := range []time.Duration{entryDelay - 10*time.Millisecond, entryDelay + 200*time.Millisecond} {
			t.Run(name+"/"+cancelAfter.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := fakeRun{entryDelay: entryDelay}
					ctx, cancel := context.WithTimeout(t.Context(), cancelAfter)
					defer cancel()
					start := time.Now()
					if err := f.sender().loop(ctx, plan); err != nil {
						t.Fatal(err)
					}
					if late := time.Since(start) - max(cancelAfter, entryDelay); late > 2*time.Millisecond {
						t.Errorf("stopped %v after the first moment a signal could end the call", late)
					}
					if len(f.repeats) != 1 {
						t.Errorf("%d calls, want 1", len(f.repeats))
					}
				})
			})
		}
	}
}

func TestPacketSenderResumesAfterStraySignal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const packets = 1_000_000
		const previousRunCount = 12345
		f := fakeRun{}
		f.txStatsMap.Store(previousRunCount)
		s := f.sender()
		done := make(chan error)
		go func() { done <- s.loop(t.Context(), packetBatchPlan{packets: packets, repeat: 600_000}) }()
		time.Sleep(100*time.Millisecond + 500*time.Nanosecond)
		f.interrupt()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := f.txStatsMap.Load() - previousRunCount; got != packets {
			t.Errorf("sent %d packets, want %d", got, packets)
		}
		if want := []uint32{600_000, 600_000, 300_000}; !slices.Equal(f.repeats, want) {
			t.Errorf("calls = %v, want %v", f.repeats, want)
		}
	})
}

func TestPacketSenderInfiniteContinuesAfterStraySignal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const cancelAfter = 1500 * time.Millisecond
		f := fakeRun{}
		s := f.sender()
		ctx, cancel := context.WithTimeout(t.Context(), cancelAfter)
		defer cancel()
		start := time.Now()
		done := make(chan error)
		go func() { done <- s.loop(ctx, packetBatchPlan{repeat: 1 << 20, infinite: true}) }()
		time.Sleep(100 * time.Millisecond)
		f.interrupt()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed < cancelAfter {
			t.Errorf("returned after %v, before the cancel at %v", elapsed, cancelAfter)
		}
		if len(f.repeats) < 2 {
			t.Errorf("%d calls, want the run to go on after the stray signal", len(f.repeats))
		}
	})
}

func TestPacketSenderCounterErrors(t *testing.T) {
	wantErr := errors.New("lookup failed")
	for name, tt := range map[string]struct {
		readsBeforeFailure []uint64
		want               string
	}{
		"before the call":     {nil, wantErr.Error()},
		"after the call":      {[]uint64{7}, wantErr.Error()},
		"went backwards":      {[]uint64{7, 6}, "packet counter"},
		"more than requested": {[]uint64{7, 13}, "packet counter"},
	} {
		t.Run(name, func(t *testing.T) {
			s := packetSender{
				run:       func(uint32, uint32) (bool, error) { return true, nil },
				interrupt: func() {},
				cpuSent: func() (uint64, error) {
					if len(tt.readsBeforeFailure) == 0 {
						return 0, wantErr
					}
					n := tt.readsBeforeFailure[0]
					tt.readsBeforeFailure = tt.readsBeforeFailure[1:]
					return n, nil
				},
			}
			err := s.loop(t.Context(), packetBatchPlan{packets: 5, repeat: 5})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

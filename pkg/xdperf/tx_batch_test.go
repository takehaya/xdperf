package xdperf

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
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
				// A sentinel catches a missing Repeat assignment in the send loop.
				opts := ebpf.RunOptions{Repeat: 99}
				err := runPacketBatches(context.Background(), func(got *ebpf.RunOptions) (uint32, error) {
					want := uint32(min(uint64(plan.repeat), plan.packets-sent))
					if got.Repeat == 0 || got.Repeat != want || got.BatchSize != wantBatchSize {
						t.Fatalf("run options = %+v, want repeat %d, batch size %d", got, want, wantBatchSize)
					}
					sent += uint64(got.Repeat)
					calls++
					return 0, nil
				}, opts, plan)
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
	err := runPacketBatches(ctx, func(opts *ebpf.RunOptions) (uint32, error) {
		if opts.Repeat != 1<<20 || opts.BatchSize != 64 {
			t.Fatalf("infinite options = %+v", opts)
		}
		calls++
		if calls == 3 {
			cancel()
		}
		return 0, nil
	}, ebpf.RunOptions{}, plan)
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
		err := runPacketBatches(ctx, func(*ebpf.RunOptions) (uint32, error) {
			calls++
			cancel()
			return 0, nil
		}, ebpf.RunOptions{}, plan)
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
	for _, runErr := range []error{nil, wantErr} {
		calls := 0
		err := runPacketBatches(context.Background(), func(*ebpf.RunOptions) (uint32, error) {
			calls++
			return 1, runErr
		}, ebpf.RunOptions{}, packetBatchPlan{packets: 5, repeat: 2})
		if err == nil || calls != 1 {
			t.Fatalf("calls = %d, err = %v", calls, err)
		}
		if runErr != nil && !errors.Is(err, wantErr) {
			t.Fatalf("error not wrapped: %v", err)
		}
		if runErr == nil && !strings.Contains(err.Error(), "non-zero: 1") {
			t.Fatalf("unexpected return value error: %v", err)
		}
	}
}

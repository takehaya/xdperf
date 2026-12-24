package xdperf

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"golang.org/x/sys/unix"
)

const poolSize = 128

func maxSpeedClient(t *testing.T, cpus []int, count uint64, infinite bool) (*Xdperf, func() uint64) {
	t.Helper()
	x, received := pacedClient(t, Config{Count: poolSize, Infinite: infinite}, nil)
	x.cpus = cpus
	x.cfg.Parallelism = len(cpus)
	if err := x.initPacketGeneration(x.pluginResponse); err != nil {
		t.Fatal(err)
	}
	x.cfg.Count = count
	return x, received
}

func TestMaxSpeedStops(t *testing.T) {
	const packetsPerWorker = 1 << 24
	cpus := []int{0, 1}
	for name, tt := range map[string]struct {
		count    uint64
		infinite bool
	}{
		"finite":   {uint64(len(cpus)) * packetsPerWorker, false},
		"infinite": {poolSize, true},
	} {
		t.Run(name, func(t *testing.T) {
			x, received := maxSpeedClient(t, cpus, tt.count, tt.infinite)
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- x.runTXPacket(ctx) }()
			<-ctx.Done()
			cancelled := time.Now()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if late := time.Since(cancelled); late > time.Second {
				t.Errorf("stopped %v after the cancellation, want at most 1s", late)
			}
			if received() == 0 {
				t.Error("nothing was sent before the cancellation")
			}
		})
	}
}

func TestMaxSpeedStraySignals(t *testing.T) {
	const packets = 5_000_001
	// Entering a call can wait for two RCU grace periods (10 to 30 ms), so
	// closer signals leave little time to send.
	const signalInterval = 50 * time.Millisecond
	for name, cpus := range map[string][]int{
		"one worker":  {0},
		"two workers": {0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			x, _ := maxSpeedClient(t, cpus, packets, false)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- x.runTXPacket(ctx) }()
			rounds := 0
			running := true
			for end := time.Now().Add(2 * time.Second); running && time.Now().Before(end); {
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
					running = false
				case <-time.After(signalInterval):
					signalThreads(t)
					rounds++
				}
			}
			if running {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if rounds < 5 {
				t.Errorf("only %d rounds of signals reached the run", rounds)
			}
			sent, _, _, _, err := sumStats(x.bpfobjs.TxStatsMap, make([]coreelf.BpfDatarec, ebpf.MustPossibleCPU()))
			if err != nil {
				t.Fatal(err)
			}
			if sent != packets {
				t.Errorf("sent %d packets, want %d", sent, packets)
			}
		})
	}
}

func signalThreads(t *testing.T) {
	t.Helper()
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		tid, err := strconv.Atoi(task.Name())
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Tgkill(unix.Getpid(), tid, unix.SIGURG) // the thread may have exited
	}
}

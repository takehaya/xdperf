package xdperf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// txPacketRig is one veth pair and one base collection, shared by every run
// of a test so that the objects are loaded once.
type txPacketRig struct {
	objs *coreelf.BpfObjects
	spec *ebpf.CollectionSpec
	dev  *net.Interface
}

func newTXPacketRig(t *testing.T) *txPacketRig {
	t.Helper()
	needCPUs(t, 0)
	dev, peer := vethPair(t, fmt.Sprintf("xdpr%d", os.Getpid()))
	objs, spec, err := coreelf.ReadBaseCollectionWithSizes(map[string]any{"swap_resp": uint32(0)}, map[string]uint32{"diff_map": poolSize})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	// A program on the receiving end gives it the NAPI that XDP transmit needs.
	l, err := link.AttachXDP(link.XDPOptions{Program: objs.XdpPassDummy, Interface: peer.Index})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return &txPacketRig{objs: objs, spec: spec, dev: dev}
}

// client returns a sender of simple UDP packets on cpus whose observed logs
// start after the packet setup. The diff pool holds poolSize entries;
// cfg.Count is the send budget.
func (r *txPacketRig) client(t *testing.T, cfg Config, cpus []int, schedule *guest.TxSchedule) (*Xdperf, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.InfoLevel)
	count := cfg.Count
	cfg.Sender = true
	cfg.Parallelism = len(cpus)
	cfg.BatchSize = 64
	cfg.Count = poolSize
	packet := make([]byte, 64)
	copy(packet, "\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00\x45\x00\x00\x32\x00\x00\x00\x00\x40\x11")
	x := &Xdperf{
		Logger: zap.New(core), bpfobjs: r.objs, bpfSpec: r.spec, cfg: cfg, Device: r.dev, RxDevice: r.dev, cpus: cpus,
		pluginResponse: &guest.GeneratorProcessResponse{
			TemplateType:      guest.GeneratorTemplateTypeRaw,
			RawPacketTemplate: []guest.BasePacket{{Data: packet, Length: uint16(len(packet))}},
			Schedule:          schedule,
		},
	}
	if err := r.objs.TxStatsMap.Put(uint32(0), make([]coreelf.BpfDatarec, ebpf.MustPossibleCPU())); err != nil {
		t.Fatal(err)
	}
	if err := x.initPacketGeneration(x.pluginResponse); err != nil {
		t.Fatal(err)
	}
	logs.TakeAll()
	x.cfg.Count = count
	return x, logs
}

func (r *txPacketRig) sent(t *testing.T) uint64 {
	t.Helper()
	n, _, _, _, err := sumStats(r.objs.TxStatsMap, make([]coreelf.BpfDatarec, ebpf.MustPossibleCPU()))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func observedMessages(logs *observer.ObservedLogs) []string {
	var msgs []string
	for _, e := range logs.All() {
		msgs = append(msgs, e.Message)
	}
	return msgs
}

// checkLogOrder reports each wanted message that is missing or out of order.
func checkLogOrder(t *testing.T, logs *observer.ObservedLogs, want ...string) {
	t.Helper()
	msgs := observedMessages(logs)
	at := 0
	for _, w := range want {
		i := slices.Index(msgs[at:], w)
		if i < 0 {
			t.Errorf("log %q missing or out of order in %q", w, msgs)
			return
		}
		at += i + 1
	}
}

func checkNoLog(t *testing.T, logs *observer.ObservedLogs, msgs ...string) {
	t.Helper()
	for _, m := range msgs {
		if logs.FilterMessage(m).Len() != 0 {
			t.Errorf("unexpected log %q", m)
		}
	}
}

// checkLogFields compares the fields of the one entry with message msg.
func checkLogFields(t *testing.T, logs *observer.ObservedLogs, msg string, want map[string]any) {
	t.Helper()
	entries := logs.FilterMessage(msg).All()
	if len(entries) != 1 {
		t.Errorf("%d logs %q, want 1", len(entries), msg)
		return
	}
	got := entries[0].ContextMap()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("log %q fields = %v, want %v", msg, got, want)
	}
}

// interruptWhenSending sends SIGINT to the process once packets flow. The
// test's own registration keeps a signal that arrives early from ending the
// process.
func interruptWhenSending(t *testing.T, r *txPacketRig) time.Time {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); r.sent(t) == 0; {
		if time.Now().After(end) {
			t.Fatal("nothing was sent within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if err := unix.Kill(unix.Getpid(), unix.SIGINT); err != nil {
		t.Fatal(err)
	}
	return time.Now()
}

func runInterrupted(t *testing.T, r *txPacketRig, x *Xdperf) {
	t.Helper()
	held := make(chan os.Signal, 1)
	signal.Notify(held, os.Interrupt)
	defer signal.Stop(held)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	done := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		done <- x.runTXPacket(ctx)
	}()
	signalled := interruptWhenSending(t, r)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if late := time.Since(signalled); late > time.Second {
		t.Errorf("stopped %v after SIGINT, want at most 1s", late)
	}
	if ctx.Err() != nil {
		t.Error("the run ended by its 10s timeout, not by SIGINT")
	}
}

func readSummaryJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRunTXPacketPhases(t *testing.T) {
	r := newTXPacketRig(t)

	t.Run("max speed", func(t *testing.T) {
		needCPUs(t, 0, 1)
		summary := filepath.Join(t.TempDir(), "summary.json")
		x, logs := r.client(t, Config{Count: 1000, ShowNICStats: true, SummaryJSON: summary}, []int{0, 1}, nil)
		if err := x.runTXPacket(t.Context()); err != nil {
			t.Fatal(err)
		}
		// 1000 packets over two workers: 500 each, sent in one call of 500.
		checkLogFields(t, logs, "TX packet processing started (max speed)", map[string]any{
			"parallelism": int64(2), "packet_pool_size": uint64(1000), "target_pps": uint64(0), "infinite_mode": false,
			"repeat_per_batch_slot0": uint32(500), "batch_size": uint32(64), "total_batches_slot0": uint64(1),
		})
		checkLogOrder(t, logs, "TX packet processing started (max speed)", "All packets sent. Shutting down client...",
			"final statistics", "NIC statistics (may include other traffic on the same interface)")
		checkNoLog(t, logs, "TX schedule accuracy at release")
		s := readSummaryJSON(t, summary)
		if s["tx_packets"] != float64(1000) || s["nic"] == nil || s["pacing"] != nil {
			t.Errorf("summary = %v, want 1000 packets, NIC counters and no pacing", s)
		}
	})

	t.Run("worker error", func(t *testing.T) {
		x, logs := r.client(t, Config{Count: 1000}, []int{0}, nil)
		x.cpus = []int{ebpf.MustPossibleCPU()} // one past the last possible CPU
		err := x.runTXPacket(t.Context())
		if want := "worker failed: failed to set CPU affinity: invalid argument"; err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
		checkLogOrder(t, logs, "error in run", "Shutting down due to worker error...", "final statistics")
		checkNoLog(t, logs, "All packets sent. Shutting down client...")
		if e := logs.FilterMessage("Shutting down due to worker error...").All(); len(e) != 1 || e[0].Level != zap.ErrorLevel {
			t.Errorf("worker error logs = %v", e)
		}
	})

	t.Run("signal", func(t *testing.T) {
		// 2^34 packets take far longer than the test.
		x, logs := r.client(t, Config{Count: 1 << 34}, []int{0}, nil)
		runInterrupted(t, r, x)
		// One worker sends 2^34 packets in calls of at most 2^32-1: five calls.
		checkLogFields(t, logs, "TX packet processing started (max speed)", map[string]any{
			"parallelism": int64(1), "packet_pool_size": uint64(1 << 34), "target_pps": uint64(0), "infinite_mode": false,
			"repeat_per_batch_slot0": uint32(1<<32 - 1), "batch_size": uint32(64), "total_batches_slot0": uint64(5),
		})
		checkLogOrder(t, logs, "TX packet processing started (max speed)", "Received signal. Shutting down client...", "final statistics")
		checkNoLog(t, logs, "All packets sent. Shutting down client...", "Received signal. Stopping infinite mode...")
	})

	t.Run("signal infinite", func(t *testing.T) {
		x, logs := r.client(t, Config{Count: poolSize, Infinite: true}, []int{0}, nil)
		runInterrupted(t, r, x)
		checkLogFields(t, logs, "TX packet processing started (infinite)", map[string]any{
			"parallelism": int64(1), "packet_pool_size": uint64(poolSize), "target_pps": uint64(0), "infinite_mode": true,
			"repeat_per_batch_slot0": uint32(1 << 20), "batch_size": uint32(64), "total_batches_slot0": uint64(0),
		})
		checkLogOrder(t, logs, "TX packet processing started (infinite)", "Received signal. Stopping infinite mode...", "final statistics")
		checkNoLog(t, logs, "All packets sent. Shutting down client...", "Received signal. Shutting down client...")
	})

	t.Run("initial NIC stats", func(t *testing.T) {
		x, logs := r.client(t, Config{Count: 1000, ShowNICStats: true, SummaryJSON: filepath.Join(t.TempDir(), "summary.json")}, []int{0}, nil)
		// The device keeps its index for the attach, but has no sysfs counters.
		// A receive-only config skips the live-frame probe of the name.
		x.cfg.Sender = false
		renamed := *r.dev
		renamed.Name = "xdpnx-stats"
		x.Device, x.RxDevice = &renamed, &renamed
		err := x.runTXPacket(t.Context())
		if err == nil || !strings.HasPrefix(err.Error(), "initial NIC stats: failed to read NIC stats /sys/class/net/xdpnx-stats/statistics/tx_packets: ") || !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("error = %v, want the initial NIC stats error", err)
		}
		if logs.Len() != 0 {
			t.Errorf("logs before any packet: %q", observedMessages(logs))
		}
		if _, err := os.Stat(x.cfg.SummaryJSON); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("summary JSON written after the error (%v)", err)
		}
	})

	// With --recv the TX link also counts RX. A summary JSON detaches it
	// before the final statistics, so that the RX counters it reads are final.
	t.Run("RX detached before the summary", func(t *testing.T) {
		for _, tt := range []struct {
			summary      bool
			wantAttached bool
		}{{summary: true, wantAttached: false}, {summary: false, wantAttached: true}} {
			cfg := Config{Count: 1000, Receiver: true}
			if tt.summary {
				cfg.SummaryJSON = filepath.Join(t.TempDir(), "summary.json")
			}
			x, _ := r.client(t, cfg, []int{0}, nil)
			var attached []bool
			x.Logger = x.Logger.WithOptions(zap.Hooks(func(e zapcore.Entry) error {
				if e.Message == "final statistics" {
					l, err := netlink.LinkByIndex(r.dev.Index)
					attached = append(attached, err == nil && l.Attrs().Xdp != nil && l.Attrs().Xdp.Attached)
				}
				return nil
			}))
			if err := x.runTXPacket(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(attached) != 1 || attached[0] != tt.wantAttached {
				t.Errorf("summary %v: XDP attached on %s at the final statistics = %v, want [%v]", tt.summary, r.dev.Name, attached, tt.wantAttached)
			}
		}
	})

	// The paced program can be loaded once per collection, so this runs last.
	t.Run("schedule, infinite", func(t *testing.T) {
		summary := filepath.Join(t.TempDir(), "summary.json")
		x, logs := r.client(t, Config{Count: poolSize, Infinite: true, SummaryJSON: summary}, []int{0}, guest.ConstantSchedule(uint64(time.Millisecond)))
		if err := x.preparePacing(x.pluginResponse); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		if err := x.runTXPacket(ctx); err != nil {
			t.Fatal(err)
		}
		// A schedule names the mode even with --infinite, and has no batches.
		checkLogFields(t, logs, "TX packet processing started (scheduled)", map[string]any{
			"parallelism": int64(1), "packet_pool_size": uint64(poolSize), "target_pps": uint64(0), "infinite_mode": true,
		})
		checkLogOrder(t, logs, "TX packet processing started (scheduled)", "All packets sent. Shutting down client...",
			"final statistics", "TX schedule accuracy at release")
		acc := logs.FilterMessage("TX schedule accuracy at release").All()
		if len(acc) != 1 || acc[0].ContextMap()["packets"].(uint64) == 0 {
			t.Fatalf("schedule accuracy logs = %v", acc)
		}
		s := readSummaryJSON(t, summary)
		p, _ := s["pacing"].(map[string]any)
		if p == nil || p["packets"] != float64(acc[0].ContextMap()["packets"].(uint64)) {
			t.Errorf("summary pacing = %v, want the logged %v packets", s["pacing"], acc[0].ContextMap()["packets"])
		}
	})
}

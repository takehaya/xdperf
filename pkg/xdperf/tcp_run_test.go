package xdperf

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// The normal unlimited worker repeats thousands of times per syscall. Keep
// the live veth path but bound even a broken stop condition to 400 frames.
func boundedTCPWorker(ctx context.Context, cpu int, prog *ebpf.Program, opts *ebpf.RunOptions, interval, sleep time.Duration) error {
	if interval != 0 || sleep != 0 || opts.Repeat < tcpTxRepeatBurst {
		return fmt.Errorf("unexpected TX pacing: interval=%v sleep=%v repeat=%d", interval, sleep, opts.Repeat)
	}
	runtime.LockOSThread()
	var set unix.CPUSet
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		return err
	}
	run := *opts
	run.Repeat = 1
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for range 400 {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		if ret, err := prog.Run(&run); err != nil || ret != 0 {
			return fmt.Errorf("live TCP TX returned %d: %v", ret, err)
		}
	}
	return fmt.Errorf("runTCP did not stop within 400 TX iterations")
}

func TestRunTCPModes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for live TCP on veth")
	}
	cpu := pinMixedTestCPU(t)
	dev, peer := vethPair(t, fmt.Sprintf("xdpt%d", os.Getpid()))
	// One reporting specialization serves all cases. Client and responder
	// use disjoint maps and can share the same collection.
	objs, spec, err := coreelf.ReadBaseCollectionWithSizes(map[string]any{"swap_resp": uint32(0)}, map[string]uint32{
		"diff_map": 4, "tcp_flow_map": 8, "tcp_slot_map": 2, "tcp_srv_flow_map": 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	if err := coreelf.LoadMixedProgramsWithFeatures(objs, spec, coreelf.MixedProgramFeatures{FlowReport: true}); err != nil {
		t.Fatal(err)
	}
	if err := coreelf.LoadTCPServerProgram(objs, spec); err != nil {
		t.Fatal(err)
	}
	server := &Xdperf{Device: peer, cfg: tcpServerTestConfig(), bpfobjs: objs, Logger: zap.NewNop()}
	listen, err := server.resolveTCPListen()
	if err != nil {
		t.Fatal(err)
	}
	inferQinQ, _ := server.tcpQinQInference()
	l, err := link.AttachXDP(link.XDPOptions{Program: objs.XdpRxTcpServer, Interface: peer.Index, Flags: link.XDPDriverMode})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	group := func(attempts uint32, size string) guest.PacketVariant {
		v := repeatingTCPVariant(attempts, size)
		v.Base = tcpTestBase(false, 0)
		copy(v.Base.Data[:6], peer.HardwareAddr)
		copy(v.Base.Data[6:12], dev.HardwareAddr)
		v.TCPFlow.Destination = ""
		v.TCPFlow.RTOMillis = 50
		v.TCPFlow.PortReuseDelayMillis = 1000
		return v
	}
	client := func(t *testing.T, infinite bool, count uint64, port uint16, variants ...guest.PacketVariant) (*Xdperf, *observer.ObservedLogs) {
		t.Helper()
		resetMixedTestMaps(t, objs)
		if err := server.initTCPServerMaps(listen, inferQinQ); err != nil {
			t.Fatal(err)
		}
		cfg := mixedConfig()
		cfg.Device, cfg.XDPMode, cfg.BatchSize = dev.Name, "native", 1
		cfg.Infinite, cfg.Count = infinite, count
		if infinite {
			cfg.PPS = 1
		}
		dir := t.TempDir()
		cfg.TCPFlowReport, cfg.SummaryJSON = filepath.Join(dir, "flows.csv"), filepath.Join(dir, "summary.json")
		core, logs := observer.New(zap.InfoLevel)
		x := &Xdperf{Device: dev, RxDevice: dev, cpus: []int{cpu}, cfg: cfg, Logger: zap.New(core), bpfobjs: objs, bpfSpec: spec}
		resp := mixedResponse()
		resp.VariablePacketTemplate.TCPPortBase = port
		resp.VariablePacketTemplate.Variants = variants
		if err := x.prepareMixed(resp); err != nil {
			t.Fatal(err)
		}
		if err := x.cfg.validateRunBounds(x.mixed); err != nil {
			t.Fatal(err)
		}
		return x, logs
	}

	t.Run("infinite ignores pps and finishes after reuse", func(t *testing.T) {
		x, logs := client(t, true, 0, 65535, group(2, "128"))
		if err := runBoundedTCP(t, x); err != nil {
			t.Fatal(err)
		}
		s := x.summary.TCP
		if s.Reason != "all flows closed" || s.Done != 2 || s.PortReuses != 1 || s.BytesAcked != 256 {
			t.Fatalf("TCP summary: %+v", s)
		}
		checkLogOrder(t, logs, "TCP stream started", "draining: closing all flows", "tcp connection rates", "tcp flow report written")
		checkStreamedRows(t, x)
	})

	t.Run("mixed infinite sends beyond its packet pool", func(t *testing.T) {
		packet := mixedResponse().VariablePacketTemplate.Variants[0]
		x, _ := client(t, true, 1, 65535, packet, group(1, "32768"))
		if err := runBoundedTCP(t, x); err != nil {
			t.Fatal(err)
		}
		if s := x.summary; s.TCP.Reason != "all flows closed" || s.TCP.Done != 1 || s.Mixed.PacketTX <= x.cfg.Count || s.Mixed.PacketErrors != 0 {
			t.Fatalf("TCP %+v, mixed %+v", s.TCP, s.Mixed)
		}
	})

	t.Run("count shared by two repeating groups", func(t *testing.T) {
		x, logs := client(t, false, 32, 65534, group(0, "1048576"), group(0, "1048576"))
		if err := runBoundedTCP(t, x); err != nil {
			t.Fatal(err)
		}
		if s := x.summary; s.TCP.Reason != "count reached" || s.Mixed.TCPTX != 32 || s.TCP.Started != 2 {
			t.Fatalf("TCP %+v, mixed %+v", s.TCP, s.Mixed)
		}
		checkLogOrder(t, logs, "count reached", "tcp flow report written", "count reached before 2 flows completed")
	})

	t.Run("drops fail after CSV and summary", func(t *testing.T) {
		x, _ := client(t, true, 0, 65535, group(2, "128"))
		// A deterministic loss counter avoids racing a reader against a full ring.
		stats := make([]coreelf.BpfTcpStats, ebpf.MustPossibleCPU())
		stats[cpu].RingbufDrops = 3
		if err := objs.TcpStatsMap.Put(uint32(0), stats); err != nil {
			t.Fatal(err)
		}
		if err := runBoundedTCP(t, x); err == nil || err.Error() != "tcp flow report dropped 3 records (ringbuf full)" {
			t.Fatalf("runTCP: %v", err)
		}
		checkStreamedRows(t, x)
		summary := readSummaryJSON(t, x.cfg.SummaryJSON)
		tcp, ok := summary["tcp"].(map[string]any)
		if !ok || tcp["ringbuf_drops"] != float64(3) || tcp["done"] != float64(2) {
			t.Fatalf("summary after drops: %v", summary)
		}
	})

	t.Run("worker setup failure preserves prior report", func(t *testing.T) {
		x, logs := client(t, true, 0, 65535, group(2, "128"))
		const previous = "previous run\n"
		if err := os.WriteFile(x.cfg.TCPFlowReport, []byte(previous), 0600); err != nil {
			t.Fatal(err)
		}
		// Force Clone to fail without closing the shared program.
		local := *objs
		closed, err := objs.XdpTxMixed.Clone()
		if err != nil {
			t.Fatal(err)
		}
		if err := closed.Close(); err != nil {
			t.Fatal(err)
		}
		local.XdpTxMixed = closed
		x.bpfobjs = &local
		if err := runBoundedTCP(t, x); err == nil || !strings.Contains(err.Error(), "failed to clone XDP program") {
			t.Fatalf("runTCP: %v", err)
		}
		checkNoLog(t, logs, "TCP stream started", "tcp flow report written")
		if got, err := os.ReadFile(x.cfg.TCPFlowReport); err != nil || string(got) != previous {
			t.Fatalf("report after setup failure = %q, %v, want %q", got, err, previous)
		}
	})
}

func runBoundedTCP(t *testing.T, x *Xdperf) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	err := x.runTCP(ctx, boundedTCPWorker)
	if ctx.Err() != nil {
		t.Fatalf("runTCP exceeded its deadline: %v", err)
	}
	fds, readErr := os.ReadDir("/proc/self/fd")
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, fd := range fds {
		if name, _ := os.Readlink("/proc/self/fd/" + fd.Name()); name == x.cfg.TCPFlowReport {
			t.Fatal("flow report still open after runTCP returned")
		}
	}
	return err
}

func checkStreamedRows(t *testing.T, x *Xdperf) {
	t.Helper()
	raw, err := os.ReadFile(x.cfg.TCPFlowReport)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) != 3 || len(rows[0]) != 9 {
		t.Fatalf("flow report: %s (%v)", raw, err)
	}
	// The evicted connection must arrive before the final sweep of the same port.
	for i, row := range rows[1:] {
		if row[0] != fmt.Sprint(i) || row[1] != "65535" || row[2] != "done" || row[8] != "128" {
			t.Fatalf("row %d: %v", i, row)
		}
	}
}

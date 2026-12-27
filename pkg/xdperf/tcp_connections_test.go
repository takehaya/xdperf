package xdperf

import (
	"bytes"
	"math"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func TestTCPConnectionMaps(t *testing.T) {
	if ebpf.MustPossibleCPU() < 3 {
		t.Skip("three worker owners require at least three possible CPUs")
	}
	for _, connections := range []uint32{7, 2} {
		t.Run(strconv.Itoa(int(connections)), func(t *testing.T) {
			resp := mixedResponse()
			resp.VariablePacketTemplate.Variants = resp.VariablePacketTemplate.Variants[1:]
			v := &resp.VariablePacketTemplate.Variants[0]
			v.Base = tcpTestBase(false, 0)
			v.TCPFlow.Connections = &connections
			for i := range v.TCPFlow.Flows {
				v.TCPFlow.Flows[i].Bytes = strconv.Itoa(101 + 100*i)
			}
			v.Params = []guest.VariableParams{{ByteStart: 29, ByteSize: 1, ByteRange: guest.TemplateRange{Start: 10, End: 13}, PatternType: guest.ValuePatternTypeSequential}}
			cfg := mixedConfig()
			cfg.Count = 0
			spec, err := coreelf.LoadBpf()
			if err != nil {
				t.Fatal(err)
			}
			x := &Xdperf{cfg: cfg, Device: &net.Interface{MTU: 1500}, bpfSpec: spec, cpus: []int{0, 1, 2}, Logger: zap.NewNop()}
			if err := x.prepareMixed(resp); err != nil {
				t.Fatal(err)
			}
			x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
			target, err := parseTCPBase(v.Base)
			if err != nil {
				t.Fatal(err)
			}
			if err := x.initTCPMaps(target, v.Base.Data); err != nil {
				t.Fatal(err)
			}
			if err := x.initMixedMaps(); err != nil {
				t.Fatal(err)
			}
			for j := uint32(0); j < connections; j++ {
				var f coreelf.BpfTcpFlow
				if err := x.bpfobjs.TcpFlowMap.Lookup(j, &f); err != nil {
					t.Fatal(err)
				}
				if f.SrcPort != 40000+uint16(j) || f.BytesTarget != uint64(101+100*(j%4)) || f.TemplateId != 0 || f.SrcIpId != 1+j%4 {
					t.Fatalf("connection %d: %+v", j, f)
				}
				var sip coreelf.BpfTcpSrcIp
				if err := x.bpfobjs.TcpSrcIpMap.Lookup(f.SrcIpId, &sip); err != nil {
					t.Fatal(err)
				}
				wantAddr := ipTo4Words(net.IPv4(192, 0, 2, 10+byte(j%4)).To4())[0]
				if sip.Addr[0] != wantAddr {
					t.Fatalf("connection %d: wrong source IP %#x, want %#x", j, sip.Addr[0], wantAddr)
				}
			}
			for i := uint32(0); i < 4; i++ {
				var current uint32
				if err := x.bpfobjs.TcpSlotMap.Lookup(i, &current); err != nil {
					t.Fatal(err)
				}
				want := i
				if i >= connections {
					want = math.MaxUint32
				}
				if current != want {
					t.Fatalf("slot %d points at %d, want %d", i, current, want)
				}
			}
			states := make([]coreelf.BpfTcpCpuState, ebpf.MustPossibleCPU())
			if err := x.bpfobjs.TcpCpuStateMap.Lookup(uint32(0), &states); err != nil {
				t.Fatal(err)
			}
			for owner, cpu := range x.cpus {
				wantCount := uint32(1)
				if owner == 0 {
					wantCount = 2
				}
				if s := states[cpu]; s.First != uint32(owner) || s.Stride != 3 || s.Count != wantCount {
					t.Fatalf("owner %d: %+v", owner, s)
				}
				var closed uint32
				if err := x.bpfobjs.MixedClosedMap.Lookup(uint32(owner), &closed); err != nil {
					t.Fatal(err)
				}
				wantClosed := uint32(0)
				if connections == 2 && (owner == 0 || owner == 2) {
					wantClosed = 1
				}
				if closed != wantClosed {
					t.Fatalf("owner %d: closed slots=%d want=%d", owner, closed, wantClosed)
				}
			}
		})
	}
}

func TestTCPMultiGroupConnectionsAndCPSBPF(t *testing.T) {
	cpu := pinMixedTestCPU(t)
	// Group 0: non-repeating, 1 flow (slot 0 -> flow 0, port 65530).
	// Group 1: repeating, 2 slots, connections=6, 3 ports (slots 1..2 -> flows 1..3, ports 65531..65533), reuse=true.
	// Group 2: repeating, 1 slot, connections=2, 2 ports (slot 3 -> flows 4..5, ports 65534..65535), cps=10.
	resp := mixedResponse()
	resp.VariablePacketTemplate.TCPPortBase = 65530
	base := tcpTestBase(false, 0)
	mkTCP := func(flows int, conns *uint32, cps uint32) guest.PacketVariant {
		fl := make([]guest.TCPFlow, flows)
		for i := range fl {
			fl[i] = guest.TCPFlow{Bytes: "1024"}
		}
		return guest.PacketVariant{
			Kind:   "tcp_flow",
			Weight: 1,
			Base:   base,
			TCPFlow: &guest.TCPFlowVariant{
				Flows:                fl,
				Connections:          conns,
				CPS:                  cps,
				PortReuseDelayMillis: 1000,
			},
		}
	}
	g0 := mkTCP(1, nil, 0)
	g0.TCPFlow.PortReuseDelayMillis = 0
	g1 := mkTCP(2, ptrConnections(6), 0)
	g2 := mkTCP(1, ptrConnections(2), 10)
	resp.VariablePacketTemplate.Variants = []guest.PacketVariant{g0, g1, g2}

	cfg := mixedConfig()
	cfg.Count = 0
	cfg.TCPFlowReport = "flows.csv"
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{cpu}, Logger: zap.NewNop()}
	if err := x.prepareMixed(resp); err != nil {
		t.Fatal(err)
	}
	x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
	target, err := parseTCPBase(base)
	if err != nil {
		t.Fatal(err)
	}
	target.mss = 1024
	if err := x.initTCPMaps(target, base.Data); err != nil {
		t.Fatal(err)
	}
	if err := x.initMixedMaps(); err != nil {
		t.Fatal(err)
	}
	// Shorten reuse delay for immediate BPF wrap test.
	if err := x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) {
		if c.ReuseDelayNs != 0 {
			c.ReuseDelayNs = 1
		}
	}); err != nil {
		t.Fatal(err)
	}

	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
		t.Fatal(err)
	}
	now := uint64(clock.Nano())
	// Gate group 2 far in the future so only group 0 and group 1 can open without a permit.
	if err := x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) { c.StartNs = now }); err != nil {
		t.Fatal(err)
	}
	var tmpl2 coreelf.BpfTcpTemplate
	if err := x.bpfobjs.TcpTemplateMap.Lookup(uint32(2), &tmpl2); err != nil {
		t.Fatal(err)
	}
	tmpl2.Cfg.StartNs = now + uint64(time.Hour)
	if err := x.bpfobjs.TcpTemplateMap.Put(uint32(2), tmpl2); err != nil {
		t.Fatal(err)
	}

	selectGroup := func(group uint32) {
		t.Helper()
		states := make([]coreelf.BpfMixedState, ebpf.MustPossibleCPU())
		for i := range states {
			states[i].SelectedGroup = group
		}
		if err := x.bpfobjs.MixedStateMap.Put(uint32(0), states); err != nil {
			t.Fatal(err)
		}
	}
	tx := func() uint32 {
		t.Helper()
		a, _, err := x.bpfobjs.XdpTxTcpMixed.Test(bytes.Repeat([]byte{0xa5}, 2049))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	// Group 2 is CPS-gated into the future: must NOT open yet.
	selectGroup(2)
	if a := tx(); a != 1 {
		t.Fatalf("CPS-gated group 2 sent action=%d before permit", a)
	}
	// Group 0 (non-repeating) sends SYN, closes, and retires its slot cleanly.
	selectGroup(0)
	if a := tx(); a != 3 {
		t.Fatalf("group 0 SYN action=%d", a)
	}
	f0 := lookupExtensionFlow(t, x, 0)
	if f0.State != tcpFlowSynSent || f0.SrcPort != 65530 {
		t.Fatalf("group 0 flow: %+v", f0)
	}
	f0.State, f0.ClosedNs = tcpFlowDone, 1
	if err := x.bpfobjs.TcpFlowMap.Put(uint32(0), f0); err != nil {
		t.Fatal(err)
	}
	if a := tx(); a != 1 {
		t.Fatalf("group 0 retire action=%d", a)
	}
	var slot0 uint32
	if err := x.bpfobjs.TcpSlotMap.Lookup(uint32(0), &slot0); err != nil || slot0 != math.MaxUint32 {
		t.Fatalf("group 0 slot0=%d err=%v, want MaxUint32", slot0, err)
	}

	// Group 1 (repeating, 2 slots, 3 ports, 6 connections) completes all 6 attempts
	// wrapping within flows 1..3 (never touching group 0 or group 2).
	rd, err := ringbuf.NewReader(x.bpfobjs.TcpFlowRb)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	selectGroup(1)
	g1Started := 0
	for iter := 0; iter < 32; iter++ {
		if a := tx(); a == 3 {
			g1Started++
			for idx := uint32(1); idx <= 3; idx++ {
				f := lookupExtensionFlow(t, x, idx)
				if f.State == tcpFlowSynSent {
					f.State, f.ClosedNs = tcpFlowDone, 1
					// Distinct counters expose field swaps in the raw ring record.
					f.TxPkts, f.TxData, f.TxRtx = 11, 12, 13
					f.RxPkts, f.RxReplies, f.BytesAcked = 14, 15, 1<<40+16
					if err := x.bpfobjs.TcpFlowMap.Put(idx, f); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	checkTCPFlowRecords(t, rd)
	if g1Started != 6 {
		t.Fatalf("group 1 started %d connections, want 6", g1Started)
	}
	for _, slot := range []uint32{1, 2} {
		var cur uint32
		if err := x.bpfobjs.TcpSlotMap.Lookup(slot, &cur); err != nil || cur != math.MaxUint32 {
			t.Fatalf("group 1 slot %d=%d err=%v, want MaxUint32", slot, cur, err)
		}
	}

	// Open group 2's CPS gate and let both of its connections run on flows 4..5.
	tmpl2.Cfg.StartNs = now - uint64(500*time.Millisecond)
	if err := x.bpfobjs.TcpTemplateMap.Put(uint32(2), tmpl2); err != nil {
		t.Fatal(err)
	}
	g2States := make([]coreelf.BpfTcpCpuState, ebpf.MustPossibleCPU())
	if err := x.bpfobjs.TcpGroupCpuMap.Lookup(uint32(2), &g2States); err != nil {
		t.Fatal(err)
	}
	for i := range g2States {
		g2States[i].StartLimit = 2
	}
	if err := x.bpfobjs.TcpGroupCpuMap.Put(uint32(2), g2States); err != nil {
		t.Fatal(err)
	}
	selectGroup(2)
	for attempt := 0; attempt < 2; attempt++ {
		// Advance time past the next CPS interval between attempts.
		if attempt > 0 {
			tmpl2.Cfg.StartNs -= uint64(200 * time.Millisecond)
			if err := x.bpfobjs.TcpTemplateMap.Put(uint32(2), tmpl2); err != nil {
				t.Fatal(err)
			}
		}
		if a := tx(); a != 3 {
			t.Fatalf("group 2 attempt %d action=%d", attempt, a)
		}
		idx := uint32(4 + attempt)
		f := lookupExtensionFlow(t, x, idx)
		if f.State != tcpFlowSynSent || f.SrcPort != 65530+uint16(idx) {
			t.Fatalf("group 2 attempt %d flow[%d]=%+v", attempt, idx, f)
		}
		f.State, f.ClosedNs = tcpFlowDone, 1
		if err := x.bpfobjs.TcpFlowMap.Put(idx, f); err != nil {
			t.Fatal(err)
		}
		// Consume the service_pending reservation before the next attempt;
		// without a fresh permit, the CPS-gated group must not open flow 5.
		if a := tx(); a != 1 {
			t.Fatalf("service_pending iteration opened unexpected frame: action=%d", a)
		}
		if attempt == 0 && lookupExtensionFlow(t, x, 5).State != tcpFlowClosed {
			t.Fatal("flow 5 opened without CPS permit")
		}
	}
	// Retire slot 3.
	tx()
	var slot3 uint32
	if err := x.bpfobjs.TcpSlotMap.Lookup(uint32(3), &slot3); err != nil || slot3 != math.MaxUint32 {
		t.Fatalf("group 2 slot 3=%d err=%v, want MaxUint32", slot3, err)
	}
	var closed uint32
	if err := x.bpfobjs.MixedClosedMap.Lookup(uint32(0), &closed); err != nil || closed != 4 {
		t.Fatalf("closed slots=%d err=%v, want 4", closed, err)
	}
	stats, err := x.readTCPStats(make([]coreelf.BpfTcpStats, ebpf.MustPossibleCPU()))
	if err != nil {
		t.Fatal(err)
	}
	// Group 0: 1 started (0 reuses), Group 1: 6 started on 3 ports (3 reuses), Group 2: 2 started on 2 ports (0 reuses).
	if stats.Started != 9 || stats.PortReuses != 3 || stats.TxPkts != 9 {
		t.Fatalf("stats: %+v", stats)
	}
}

func TestTCPMultiGroupMultiCPUMapsAndStartClock(t *testing.T) {
	if ebpf.MustPossibleCPU() < 3 {
		t.Skip("three worker owners require at least three possible CPUs")
	}
	// 3 workers, 3 TCP groups with slotFirst values {0, 1, 5} (not multiples of 3):
	// Group 0: non-repeating, 1 flow (slot 0 -> flow 0, bytes 111)
	// Group 1: repeating, 4 slots, connections=2 (< slots), cps=20 (slots 1..4 -> flows 1..2, bytes 201..204)
	// Group 2: repeating, 5 slots, connections=11 (> slots), cps=30 (slots 5..9 -> flows 3..13, bytes 301..305)
	resp := mixedResponse()
	resp.VariablePacketTemplate.TCPPortBase = 41000
	base := tcpTestBase(false, 0)
	mkGroup := func(bytes []string, conns *uint32, cps uint32) guest.PacketVariant {
		fl := make([]guest.TCPFlow, len(bytes))
		for i, b := range bytes {
			fl[i] = guest.TCPFlow{Bytes: b}
		}
		return guest.PacketVariant{
			Kind:   "tcp_flow",
			Weight: 1,
			Base:   base,
			TCPFlow: &guest.TCPFlowVariant{
				Flows:       fl,
				Connections: conns,
				CPS:         cps,
			},
		}
	}
	resp.VariablePacketTemplate.Variants = []guest.PacketVariant{
		mkGroup([]string{"111"}, nil, 0),
		mkGroup([]string{"201", "202", "203", "204"}, ptrConnections(2), 20),
		mkGroup([]string{"301", "302", "303", "304", "305"}, ptrConnections(11), 30),
	}
	cfg := mixedConfig()
	cfg.Count = 0
	cfg.Duration = 2 * time.Second
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{0, 1, 2}, Logger: zap.NewNop()}
	if err := x.prepareMixed(resp); err != nil {
		t.Fatal(err)
	}
	x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
	target, err := parseTCPBase(base)
	if err != nil {
		t.Fatal(err)
	}
	target.mss = 1024
	if err := x.initTCPMaps(target, base.Data); err != nil {
		t.Fatal(err)
	}
	if err := x.initMixedMaps(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.initTCPStartClock(); err != nil {
		t.Fatal(err)
	}

	// Verify per-flow BytesTarget, TemplateId, SrcPort, and group-local ConnectionId.
	wantBytes := []uint64{111, 201, 202, 301, 302, 303, 304, 305, 301, 302, 303, 304, 305, 301}
	wantTmpl := []uint32{0, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}
	wantConnID := []uint64{0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	for i := uint32(0); i < uint32(len(wantBytes)); i++ {
		f := lookupExtensionFlow(t, x, i)
		if f.SrcPort != 41000+uint16(i) || f.TemplateId != wantTmpl[i] || f.BytesTarget != wantBytes[i] || f.ConnectionId != wantConnID[i] {
			t.Fatalf("flow[%d]: got %+v, want port=%d tmpl=%d bytes=%d connID=%d", i, f, 41000+i, wantTmpl[i], wantBytes[i], wantConnID[i])
		}
	}

	// Verify TcpSlotMap: slots 3,4 (unused slots of group 1) are retired to MaxUint32.
	wantSlots := []uint32{0, 1, 2, math.MaxUint32, math.MaxUint32, 3, 4, 5, 6, 7}
	for s, want := range wantSlots {
		var cur uint32
		if err := x.bpfobjs.TcpSlotMap.Lookup(uint32(s), &cur); err != nil || cur != want {
			t.Fatalf("slot[%d]: got %d err=%v, want %d", s, cur, err, want)
		}
	}
	// Retired slots 3 (owner 0) and 4 (owner 1) must be recorded in MixedClosedMap.
	wantClosed := []uint32{1, 1, 0}
	for owner, want := range wantClosed {
		var closed uint32
		if err := x.bpfobjs.MixedClosedMap.Lookup(uint32(owner), &closed); err != nil || closed != want {
			t.Fatalf("owner %d closed=%d err=%v, want %d", owner, closed, err, want)
		}
	}

	// Verify TcpGroupCpuMap First, Count, and StartLimit sum == group attempts.
	type wantGroupCPU struct {
		first      [3]uint32
		count      [3]uint32
		startLimit [3]uint64
	}
	// Group 0: slotFirst=0, slots=1, cps=0 -> owner 0 gets relFirst=0 count=1; owner 1 relFirst=1 count=0; owner 2 relFirst=2 count=0
	// Group 1: slotFirst=1, slots=4, attempts=2 (tail=2):
	//   owner 0: relFirst=(0+3-1)%3=2, count=1, startLimit=0 (tail 2 <= relFirst 2)
	//   owner 1: relFirst=(1+3-1)%3=0, count=2, startLimit=1 (tail 2 > 0 -> ceil(2/3)=1)
	//   owner 2: relFirst=(2+3-1)%3=1, count=1, startLimit=1 (tail 2 > 1 -> ceil(1/3)=1)
	// Group 2: slotFirst=5, slots=5, attempts=11 (full=2, tail=1):
	//   owner 0: relFirst=(0+3-2)%3=1, count=2, startLimit=2*2+0=4
	//   owner 1: relFirst=(1+3-2)%3=2, count=1, startLimit=2*1+0=2
	//   owner 2: relFirst=(2+3-2)%3=0, count=2, startLimit=2*2+1=5
	wants := []wantGroupCPU{
		{first: [3]uint32{0, 1, 2}, count: [3]uint32{1, 0, 0}, startLimit: [3]uint64{0, 0, 0}},
		{first: [3]uint32{2, 0, 1}, count: [3]uint32{1, 2, 1}, startLimit: [3]uint64{0, 1, 1}},
		{first: [3]uint32{1, 2, 0}, count: [3]uint32{2, 1, 2}, startLimit: [3]uint64{4, 2, 5}},
	}
	for gid, w := range wants {
		gstates := make([]coreelf.BpfTcpCpuState, ebpf.MustPossibleCPU())
		if err := x.bpfobjs.TcpGroupCpuMap.Lookup(uint32(gid), &gstates); err != nil {
			t.Fatal(err)
		}
		var sumLimit uint64
		for k, cpu := range x.cpus {
			got := gstates[cpu]
			if got.First != w.first[k] || got.Stride != 3 || got.Count != w.count[k] || got.StartLimit != w.startLimit[k] {
				t.Fatalf("group %d cpu %d: got %+v, want first=%d count=%d limit=%d", gid, k, got, w.first[k], w.count[k], w.startLimit[k])
			}
			sumLimit += got.StartLimit
		}
		if g := x.mixed.groups[gid]; g.cps != 0 && sumLimit != g.attempts {
			t.Fatalf("group %d sum(StartLimit)=%d != attempts=%d", gid, sumLimit, g.attempts)
		}
	}
}

func TestTCPCountUnfinished(t *testing.T) {
	// Group 0: non-repeating (2 flows: 0=DONE, 1=ESTABLISHED) -> 1 unfinished.
	// Group 1: finite repeating (2 slots, attempts=5 => slot0 target=3, slot1 target=2):
	//   slot 2 (local 0) -> cur=2 (ConnectionId=2, DONE => doneOnSlot=2 => 1 remaining)
	//   slot 3 (local 1) -> cur=3 (ConnectionId=1, SYN_SENT => doneOnSlot=0 => 2 remaining)
	//   total group 1 unfinished = 3.
	// Group 2: unlimited repeating (2 slots, attempts=0):
	//   slot 4 -> cur=4 (Started=1, ESTABLISHED => 1 unfinished)
	//   slot 5 -> cur=5 (Started=1, DONE => 0 unfinished)
	//   total group 2 unfinished = 1.
	groups := []mixedGroup{
		{repeat: false, slotFirst: 0, slots: 2, flowFirst: 0, flowCount: 2},
		{repeat: true, attempts: 5, slotFirst: 2, slots: 2, flowFirst: 2, flowCount: 2},
		{repeat: true, attempts: 0, slotFirst: 4, slots: 2, flowFirst: 4, flowCount: 2},
	}
	slotCur := []uint32{0, 1, 2, 3, 4, 5}
	flows := map[uint32]coreelf.BpfTcpFlow{
		0: {State: tcpFlowDone, Started: 1},
		1: {State: tcpFlowEstablished, Started: 1},
		2: {State: tcpFlowDone, Started: 1, ConnectionId: 2},
		3: {State: tcpFlowSynSent, Started: 1, ConnectionId: 1},
		4: {State: tcpFlowEstablished, Started: 1},
		5: {State: tcpFlowDone, Started: 1},
	}
	got, err := tcpCountUnfinished(groups, slotCur, func(idx uint32) (coreelf.BpfTcpFlow, error) {
		return flows[idx], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != 5 {
		t.Fatalf("unfinished = %d, want 5", got)
	}
}

func TestTCP2DGridReuseAndRXBPF(t *testing.T) {
	cpu := pinMixedTestCPU(t)
	// 3 ports (65533..65535) x 16 source IPs (192.0.2.10..25) = 48 2D tuples.
	// Run past the last IP and port so both slots must wrap and reuse tuples.
	const ips, ports = 16, 3
	const tuples, attempts = ips * ports, ips*ports + 8
	resp := mixedResponse()
	resp.VariablePacketTemplate.TCPPortBase = 65533
	base := tcpTestBase(false, 0)
	v := guest.PacketVariant{
		Kind:   "tcp_flow",
		Weight: 1,
		Base:   base,
		Params: []guest.VariableParams{{
			ByteStart:   29,
			ByteSize:    1,
			ByteRange:   guest.TemplateRange{Start: 10, End: 10 + ips - 1},
			PatternType: guest.ValuePatternTypeSequential,
		}},
		TCPFlow: &guest.TCPFlowVariant{
			Flows:                []guest.TCPFlow{{Bytes: "1024"}, {Bytes: "2048"}},
			Connections:          ptrConnections(attempts),
			PortReuseDelayMillis: 1000,
		},
	}
	resp.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
	cfg := mixedConfig()
	cfg.Count = 0
	cfg.Sender = true

	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{cpu}, Logger: zap.NewNop()}
	if err := x.prepareMixed(resp); err != nil {
		t.Fatal(err)
	}
	if !x.mixed.features.Grid2DRX || x.mixed.connections != tuples || x.mixed.groups[0].gridIPs != ips || x.mixed.groups[0].gridPorts != ports {
		t.Fatalf("unexpected 2D plan: %+v group=%+v", x.mixed, x.mixed.groups[0])
	}
	flowSz, slotSz, srcSz, rxSz := tcpMapEntries(x)
	if flowSz < uint32(x.mixed.connections) || slotSz < uint32(x.mixed.flows) || srcSz < ips+1 || rxSz < ips {
		t.Fatalf("map sizes too small: flow=%d slot=%d src=%d rx=%d", flowSz, slotSz, srcSz, rxSz)
	}
	x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
	target, err := parseTCPBase(base)
	if err != nil {
		t.Fatal(err)
	}
	target.mss = 1024
	if err := x.initTCPMaps(target, base.Data); err != nil {
		t.Fatal(err)
	}
	if err := x.initMixedMaps(); err != nil {
		t.Fatal(err)
	}
	if err := x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) { c.ReuseDelayNs = 1 }); err != nil {
		t.Fatal(err)
	}

	tx := func() (uint32, []byte) {
		t.Helper()
		a, out, err := x.bpfobjs.XdpTxTcpMixed.Test(bytes.Repeat([]byte{0xa5}, 2049))
		if err != nil {
			t.Fatal(err)
		}
		return a, out
	}

	// Drive both slots through all attempts; track distinct (srcIP_last_byte, srcPort) pairs.
	seenTuples := make(map[[2]uint16]int)
	for slot := uint32(0); slot < 2; slot++ {
		selectMixedTestFlow(t, x.bpfobjs, slot)
		for id := uint64(slot); id < attempts; id += 2 {
			a, out := tx()
			if a != 3 {
				t.Fatalf("slot %d attempt %d: action=%d", slot, id, a)
			}
			var idx uint32
			if err := x.bpfobjs.TcpSlotMap.Lookup(slot, &idx); err != nil {
				t.Fatal(err)
			}
			pos := uint32(id % tuples)
			wantIPOrd := pos % ips
			wantPOff := pos / ips
			wantIdx := wantIPOrd*ports + wantPOff
			wantPort := uint16(65533 + wantPOff)
			wantOctet := byte(10 + wantIPOrd)
			if idx != wantIdx {
				t.Fatalf("slot %d attempt %d: idx=%d want=%d", slot, id, idx, wantIdx)
			}
			if out[29] != wantOctet {
				t.Fatalf("slot %d attempt %d: wire src IP last octet=%d want=%d", slot, id, out[29], wantOctet)
			}
			seenTuples[[2]uint16{uint16(out[29]), wantPort}]++

			// Exercise 2D RX on this exact (dstIP=srcIP, dport=srcPort) SYN-ACK!
			f := lookupExtensionFlow(t, x, idx)
			if f.State != tcpFlowSynSent || f.SrcPort != wantPort || f.ConnectionId != id {
				t.Fatalf("slot %d attempt %d flow[%d]: %+v", slot, id, idx, f)
			}
			replyV := v
			replyV.Base.Data = append([]byte(nil), base.Data...)
			replyV.Base.Data[29] = wantOctet
			synAck := extensionReply(replyV, wantPort, 5000, f.Iss+1, 0x12, nil)
			if rxAct, _, err := x.bpfobjs.XdpRxTcpMixed.Test(synAck); err != nil || rxAct != 3 {
				t.Fatalf("2D RX SYN-ACK for ip=.%d port=%d: action=%d err=%v", wantOctet, wantPort, rxAct, err)
			}
			f = lookupExtensionFlow(t, x, idx)
			if f.State != tcpFlowEstablished {
				t.Fatalf("2D RX did not establish flow[%d]: state=%d", idx, f.State)
			}
			// Mark terminal for next generation.
			f.State, f.ClosedNs = tcpFlowDone, 1
			if err := x.bpfobjs.TcpFlowMap.Put(idx, f); err != nil {
				t.Fatal(err)
			}
		}
		// Final call retires the slot.
		if a, _ := tx(); a != 1 {
			t.Fatalf("slot %d retire action=%d", slot, a)
		}
		var cur uint32
		if err := x.bpfobjs.TcpSlotMap.Lookup(slot, &cur); err != nil || cur != math.MaxUint32 {
			t.Fatalf("slot %d cur=%d err=%v, want MaxUint32", slot, cur, err)
		}
	}
	if len(seenTuples) != tuples {
		t.Fatalf("visited %d distinct (srcIP, srcPort) tuples, want %d", len(seenTuples), tuples)
	}
	stats, err := x.readTCPStats(make([]coreelf.BpfTcpStats, ebpf.MustPossibleCPU()))
	if err != nil || stats.Started != attempts || stats.Established != attempts || stats.PortReuses != 8 {
		t.Fatalf("2D stats: %+v err=%v", stats, err)
	}

	// Verify unmatched 2D RX diagnostics: outside port -> PORT_OUTSIDE, unknown dst IP on active port -> TUPLE_MISMATCH.
	outside := extensionReply(v, 65532, 1, 1, 0x10, nil)
	if rxAct, _, err := x.bpfobjs.XdpRxTcpMixed.Test(outside); err != nil || rxAct != 2 {
		t.Fatalf("outside port action=%d err=%v", rxAct, err)
	}
	badIP := v
	badIP.Base.Data = append([]byte(nil), base.Data...)
	badIP.Base.Data[29] = 99 // outside the grid
	mismatch := extensionReply(badIP, 65533, 1, 1, 0x10, nil)
	if rxAct, _, err := x.bpfobjs.XdpRxTcpMixed.Test(mismatch); err != nil || rxAct != 2 {
		t.Fatalf("unknown IP action=%d err=%v", rxAct, err)
	}
	rxStats, err := x.readMixedRXStats()
	if err != nil {
		t.Fatal(err)
	}
	if rxStats[1] != 1 || rxStats[2] != 1 {
		t.Fatalf("2D unmatched stats: port_outside=%d tuple_mismatch=%d, want 1/1 (all=%v)", rxStats[1], rxStats[2], rxStats)
	}
}

func TestTCP2DMultiGroupFlowBudget(t *testing.T) {
	mk2DVariant := func(startIP, count uint64) guest.PacketVariant {
		base := tcpTestBase(false, 0)
		return guest.PacketVariant{
			Kind:   "tcp_flow",
			Weight: 1,
			Base:   base,
			Params: []guest.VariableParams{{
				ByteStart:   26,
				ByteSize:    4,
				ByteRange:   guest.TemplateRange{Start: startIP, End: startIP + count - 1},
				PatternType: guest.ValuePatternTypeSequential,
			}},
			TCPFlow: &guest.TCPFlowVariant{
				Flows:       []guest.TCPFlow{{Bytes: "1024"}},
				Connections: ptrConnections(0),
			},
		}
	}

	t.Run("2D 256-IP plus 1D repeating reserves 1D ports", func(t *testing.T) {
		resp := mixedResponse()
		resp.VariablePacketTemplate.TCPPortBase = 10000
		v1d := resp.VariablePacketTemplate.Variants[1]
		tf1d := *v1d.TCPFlow
		tf1d.Flows = tf1d.Flows[:1]
		tf1d.Connections = ptrConnections(0)
		v1d.TCPFlow = &tf1d
		resp.VariablePacketTemplate.Variants = []guest.PacketVariant{mk2DVariant(0xc0000201, 256), v1d}
		cfg := mixedConfig()
		cfg.Count = 0
		cfg.Duration = time.Second
		cfg.Sender = true
		x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
		if err := x.prepareMixed(resp); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if x.mixed.connections > maxTCPFlows {
			t.Fatalf("total flows %d exceeds cap %d", x.mixed.connections, maxTCPFlows)
		}
		g0, g1 := x.mixed.groups[0], x.mixed.groups[1]
		// One flow for each of 55536 ports leaves room for another 255
		// addresses on floor((2097152-55536)/255) = 8006 grid ports.
		if g0.gridIPs != 256 || g0.gridPorts != 8006 || g1.gridIPs != 1 || g1.flowCount != 47530 || g1.portFirst != 18006 || g1.flowFirst != 2049536 {
			t.Fatalf("ports %d + %d, second group starts at port %d, flow %d", g0.gridPorts, g1.flowCount, g1.portFirst, g1.flowFirst)
		}
		flowSz, slotSz, srcSz, rxSz := tcpMapEntries(x)
		if flowSz < uint32(x.mixed.connections) || slotSz < uint32(x.mixed.flows) || srcSz < 257 || rxSz < 256 {
			t.Fatalf("map sizes under-allocated: flow=%d slot=%d src=%d rx=%d", flowSz, slotSz, srcSz, rxSz)
		}
	})

	t.Run("two 2D 256-IP groups water-fill evenly", func(t *testing.T) {
		resp := mixedResponse()
		resp.VariablePacketTemplate.TCPPortBase = 10000
		resp.VariablePacketTemplate.Variants = []guest.PacketVariant{
			mk2DVariant(0xc0000201, 256),
			mk2DVariant(0xc0000301, 256),
		}
		cfg := mixedConfig()
		cfg.Count = 0
		cfg.Duration = time.Second
		cfg.Sender = true
		x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
		if err := x.prepareMixed(resp); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		g0, g1 := x.mixed.groups[0], x.mixed.groups[1]
		flowSz, _, _, rxSz := tcpMapEntries(x)
		if g0.gridPorts != 4096 || g1.gridPorts != 4096 || x.mixed.connections != maxTCPFlows || flowSz != maxTCPFlows || rxSz < 512 {
			t.Fatalf("unfair 2D water-fill: g0.ports=%d g1.ports=%d total=%d flowSz=%d rxSz=%d", g0.gridPorts, g1.gridPorts, x.mixed.connections, flowSz, rxSz)
		}
	})

	t.Run("over 256 sequential source IPs rejected", func(t *testing.T) {
		resp := mixedResponse()
		resp.VariablePacketTemplate.TCPPortBase = 10000
		resp.VariablePacketTemplate.Variants = []guest.PacketVariant{mk2DVariant(0xc0000201, 300)}
		cfg := mixedConfig()
		cfg.Count = 0
		cfg.Duration = time.Second
		x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
		if err := x.prepareMixed(resp); err == nil {
			t.Fatal("accepted >256 sequential source IPs in 2D mode")
		}
	})

	t.Run("finite 2D allows --tcp-flow-report without ringbuf and reused 2D enables FlowReport", func(t *testing.T) {
		resp := mixedResponse()
		resp.VariablePacketTemplate.TCPPortBase = 10000
		v := mk2DVariant(0xc0000201, 4)
		v.TCPFlow.Connections = ptrConnections(60000)
		resp.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
		cfg := mixedConfig()
		cfg.Count = 0
		cfg.TCPFlowReport = "flows.csv"
		x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
		if err := x.prepareMixed(resp); err != nil {
			t.Fatalf("finite 2D with --tcp-flow-report failed: %v", err)
		}
		if x.mixed.features.FlowReport {
			t.Fatal("finite non-reusing 2D should not enable ringbuf FlowReport")
		}
		v.TCPFlow.Connections = ptrConnections(0)
		resp.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
		cfg.Duration = time.Second
		x2 := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
		if err := x2.prepareMixed(resp); err != nil {
			t.Fatalf("reused 2D with --tcp-flow-report failed: %v", err)
		}
		if !x2.mixed.features.FlowReport {
			t.Fatal("reused 2D with --tcp-flow-report did not enable FlowReport")
		}
	})

	t.Run("2D finite slots above attempts are retired", func(t *testing.T) {
		// port_base=65530 -> 6 ports; 4 IPs, attempts=10 -> needPorts=3 -> flowCount=12 (reuse=false).
		// With 11 slots (> attempts=10, < flowCount=12), slot 10 MUST be retired to MaxUint32.
		resp := mixedResponse()
		resp.VariablePacketTemplate.TCPPortBase = 65530
		v := mk2DVariant(0xc000020a, 4)
		v.TCPFlow.Connections = ptrConnections(10)
		v.TCPFlow.Flows = make([]guest.TCPFlow, 11)
		for i := range v.TCPFlow.Flows {
			v.TCPFlow.Flows[i] = guest.TCPFlow{Bytes: "1024"}
		}
		resp.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
		cfg := mixedConfig()
		cfg.Count = 0
		spec, err := coreelf.LoadBpf()
		if err != nil {
			t.Fatal(err)
		}
		x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{0}, Logger: zap.NewNop()}
		if err := x.prepareMixed(resp); err != nil {
			t.Fatal(err)
		}
		if x.mixed.connections != 12 || x.mixed.flows != 11 {
			t.Fatalf("plan: %+v", x.mixed)
		}
		x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
		target, err := parseTCPBase(v.Base)
		if err != nil {
			t.Fatal(err)
		}
		target.mss = 1024
		if err := x.initTCPMaps(target, v.Base.Data); err != nil {
			t.Fatal(err)
		}
		for s := uint32(0); s < 10; s++ {
			var cur uint32
			want := (s%4)*3 + (s / 4)
			if err := x.bpfobjs.TcpSlotMap.Lookup(s, &cur); err != nil || cur != want {
				t.Fatalf("slot[%d]: got %d err=%v, want %d", s, cur, err, want)
			}
		}
		var cur10 uint32
		if err := x.bpfobjs.TcpSlotMap.Lookup(uint32(10), &cur10); err != nil || cur10 != math.MaxUint32 {
			t.Fatalf("slot[10]: got %d err=%v, want MaxUint32", cur10, err)
		}
		var closed uint32
		if err := x.bpfobjs.MixedClosedMap.Lookup(uint32(0), &closed); err != nil || closed != 1 {
			t.Fatalf("closed=%d err=%v, want 1", closed, err)
		}
	})
}

func TestTCP2DAnd1DMixedGroupsBPF(t *testing.T) {
	cpu := pinMixedTestCPU(t)
	// Group 0: 1D non-repeating (1 flow, port 65532, flow 0).
	// Group 1: 2D repeating (3 ports 65533..65535 x 2 source IPs = 6 flows 1..6, 1 slot, 8 attempts).
	resp := mixedResponse()
	resp.VariablePacketTemplate.TCPPortBase = 65532
	base0 := tcpTestBase(false, 0)
	base1 := tcpTestBase(false, 0)
	g0 := guest.PacketVariant{
		Kind:    "tcp_flow",
		Weight:  1,
		Base:    base0,
		TCPFlow: &guest.TCPFlowVariant{Flows: []guest.TCPFlow{{Bytes: "1024"}}},
	}
	g1 := guest.PacketVariant{
		Kind:   "tcp_flow",
		Weight: 1,
		Base:   base1,
		Params: []guest.VariableParams{{
			ByteStart:   29,
			ByteSize:    1,
			ByteRange:   guest.TemplateRange{Start: 20, End: 21},
			PatternType: guest.ValuePatternTypeSequential,
		}},
		TCPFlow: &guest.TCPFlowVariant{
			Flows:                []guest.TCPFlow{{Bytes: "2048"}},
			Connections:          ptrConnections(8),
			PortReuseDelayMillis: 1000,
		},
	}
	resp.VariablePacketTemplate.Variants = []guest.PacketVariant{g0, g1}
	cfg := mixedConfig()
	cfg.Count = 0
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{cpu}, Logger: zap.NewNop()}
	if err := x.prepareMixed(resp); err != nil {
		t.Fatal(err)
	}
	if !x.mixed.features.Grid2DRX || x.mixed.connections != 7 {
		t.Fatalf("unexpected mixed 1D+2D plan: %+v", x.mixed)
	}
	x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
	target, err := parseTCPBase(base0)
	if err != nil {
		t.Fatal(err)
	}
	target.mss = 1024
	if err := x.initTCPMaps(target, base0.Data); err != nil {
		t.Fatal(err)
	}
	if err := x.initMixedMaps(); err != nil {
		t.Fatal(err)
	}
	if err := x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) {
		if c.ReuseDelayNs != 0 {
			c.ReuseDelayNs = 1
		}
	}); err != nil {
		t.Fatal(err)
	}
	selectGroup := func(gid uint32) {
		t.Helper()
		states := make([]coreelf.BpfMixedState, ebpf.MustPossibleCPU())
		for i := range states {
			states[i].SelectedGroup = gid
		}
		if err := x.bpfobjs.MixedStateMap.Put(uint32(0), states); err != nil {
			t.Fatal(err)
		}
	}
	tx := func() (uint32, []byte) {
		t.Helper()
		a, out, err := x.bpfobjs.XdpTxTcpMixed.Test(bytes.Repeat([]byte{0xa5}, 2049))
		if err != nil {
			t.Fatal(err)
		}
		return a, out
	}

	// Group 0 (1D under mixed_has_2d_rx=1): SYN + RX SYN-ACK exercises tcp_rx_resolve_2d grid_ips<=1 path.
	selectGroup(0)
	if a, _ := tx(); a != 3 {
		t.Fatalf("group 0 SYN action=%d", a)
	}
	f0 := lookupExtensionFlow(t, x, 0)
	if rxAct, _, err := x.bpfobjs.XdpRxTcpMixed.Test(extensionReply(g0, 65532, 5000, f0.Iss+1, 0x12, nil)); err != nil || rxAct != 3 {
		t.Fatalf("group 0 1D-via-2D RX SYN-ACK action=%d err=%v", rxAct, err)
	}
	if lookupExtensionFlow(t, x, 0).State != tcpFlowEstablished {
		t.Fatal("group 0 did not establish via tcp_rx_resolve_2d 1D path")
	}

	// Group 1 (2D under groups==2): runs all 8 attempts via tmpl->cfg 2D wrap + RX.
	selectGroup(1)
	for id := uint64(0); id < 8; id++ {
		a, out := tx()
		if a != 3 {
			t.Fatalf("group 1 attempt %d action=%d", id, a)
		}
		var idx uint32
		if err := x.bpfobjs.TcpSlotMap.Lookup(uint32(1), &idx); err != nil {
			t.Fatal(err)
		}
		pos := uint32(id % 6)
		wantIdx := 1 + (pos%2)*3 + (pos / 2)
		wantPort := uint16(65533 + pos/2)
		wantOctet := byte(20 + pos%2)
		if idx != wantIdx || out[29] != wantOctet {
			t.Fatalf("group 1 attempt %d: idx=%d(want %d) ip=.%d(want .%d)", id, idx, wantIdx, out[29], wantOctet)
		}
		f := lookupExtensionFlow(t, x, idx)
		replyV := g1
		replyV.Base.Data = append([]byte(nil), base1.Data...)
		replyV.Base.Data[29] = wantOctet
		if rxAct, _, err := x.bpfobjs.XdpRxTcpMixed.Test(extensionReply(replyV, wantPort, 6000, f.Iss+1, 0x12, nil)); err != nil || rxAct != 3 {
			t.Fatalf("group 1 attempt %d 2D RX action=%d err=%v", id, rxAct, err)
		}
		f = lookupExtensionFlow(t, x, idx)
		f.State, f.ClosedNs = tcpFlowDone, 1
		if err := x.bpfobjs.TcpFlowMap.Put(idx, f); err != nil {
			t.Fatal(err)
		}
	}
}

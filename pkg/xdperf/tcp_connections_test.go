package xdperf

import (
	"bytes"
	"math"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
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
	pinMixedTestCPU(t)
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
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{0}, Logger: zap.NewNop()}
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
	selectGroup(1)
	g1Started := 0
	for iter := 0; iter < 32; iter++ {
		if a := tx(); a == 3 {
			g1Started++
			for idx := uint32(1); idx <= 3; idx++ {
				f := lookupExtensionFlow(t, x, idx)
				if f.State == tcpFlowSynSent {
					f.State, f.ClosedNs = tcpFlowDone, 1
					if err := x.bpfobjs.TcpFlowMap.Put(idx, f); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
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
		// Consume the service_pending reservation before the next attempt.
		tx()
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

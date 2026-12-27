package xdperf

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
)

// newTCPServerFlowMap creates only tcp_srv_flow_map, with room for entries
// well below its size so that the LRU evicts nothing.
func newTCPServerFlowMap(t *testing.T, entries uint32) *ebpf.Map {
	t.Helper()
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	ms := spec.Maps["tcp_srv_flow_map"].Copy()
	ms.MaxEntries = entries
	m, err := ebpf.NewMap(ms)
	if err != nil {
		t.Fatalf("create tcp_srv_flow_map: %v", err)
	}
	return m
}

// Live and final sweeps across state, busy and age classes (older than stale,
// younger than stale, future, zero), on more entries than one batch lookup
// returns (4096).
func TestSweepTCPServerFlowsCases(t *testing.T) {
	m := newTCPServerFlowMap(t, 16384)
	defer m.Close()

	const stale = uint64(10 * time.Second)
	t.Run("sweep", func(t *testing.T) {
		x := &Xdperf{bpfobjs: &coreelf.BpfObjects{BpfMaps: coreelf.BpfMaps{TcpSrvFlowMap: m}}}

		t0, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		if t0 < uint64(2*time.Minute) {
			t.Skip("host booted less than 2 minutes ago: cannot fake an old timestamp")
		}
		old := t0 - uint64(time.Minute)
		type entry struct {
			flow       coreelf.BpfTcpSrvFlow
			live, last bool // still present after the live sweep, after the final sweep
		}
		entries := map[uint16]entry{
			1:  {coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, Iss: 1, LastNs: old}, false, false},
			2:  {coreelf.BpfTcpSrvFlow{State: tcpSrvSynRcvd, Iss: 2, LastNs: old}, false, false},
			3:  {coreelf.BpfTcpSrvFlow{State: tcpSrvEstablished, Iss: 3, LastNs: old}, true, true},
			4:  {coreelf.BpfTcpSrvFlow{State: 0, LastNs: old}, true, true},
			5:  {coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait + 1, LastNs: old}, true, true},
			6:  {coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvLastAck, LastNs: old}, true, false},
			7:  {coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvSynRcvd, LastNs: old}, true, false},
			8:  {coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvEstablished, LastNs: old}, true, true},
			9:  {coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, LastNs: t0 - stale}, false, false},              // older than stale
			10: {coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, LastNs: t0 - uint64(time.Second)}, true, false}, // not yet stale
			11: {coreelf.BpfTcpSrvFlow{State: tcpSrvSynRcvd, LastNs: t0 - uint64(time.Second)}, true, false},
			12: {coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, LastNs: t0 + uint64(time.Minute)}, true, false}, // in the future
			13: {coreelf.BpfTcpSrvFlow{State: tcpSrvSynRcvd, LastNs: t0 + uint64(time.Minute)}, true, false},
			14: {coreelf.BpfTcpSrvFlow{State: tcpSrvSynRcvd, LastNs: 0}, false, false},
			15: {coreelf.BpfTcpSrvFlow{State: tcpSrvFinWait, Iss: 15, LastNs: old}, false, false},
			16: {coreelf.BpfTcpSrvFlow{State: tcpSrvFinWait, Iss: 16, LastNs: t0 - uint64(time.Second)}, true, false},
			17: {coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvFinWait, Iss: 17, LastNs: old}, true, false},
			18: {coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait, Iss: 18, LastNs: old}, false, false},
			19: {coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait, Iss: 19, LastNs: t0 - uint64(time.Second)}, true, false},
			20: {coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvTimeWait, Iss: 20, LastNs: old}, true, false},
		}
		const bulk = 5000 // old LAST_ACK entries on ports 1000.. (more than one batch)
		for p := uint16(1000); p < 1000+bulk; p++ {
			entries[p] = entry{coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, Iss: uint32(p), LastNs: old}, false, false}
		}
		wantCounts := func(live bool) (closed, syn uint64) {
			for _, e := range entries {
				if !e.live || (!live && !e.last) {
					switch e.flow.State {
					case tcpSrvLastAck, tcpSrvFinWait:
						closed++
					case tcpSrvSynRcvd:
						syn++
					}
				}
			}
			return closed, syn
		}
		for port, e := range entries {
			k := coreelf.BpfTcpSrvKey{Port: port}
			if err := m.Put(&k, &e.flow); err != nil {
				t.Fatal(err)
			}
		}
		check := func(when string, live bool, sw *tcpServerSweep) {
			t.Helper()
			for port, e := range entries {
				want := e.last
				if live {
					want = e.live
				}
				k := coreelf.BpfTcpSrvKey{Port: port}
				var v coreelf.BpfTcpSrvFlow
				err := m.Lookup(&k, &v)
				if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Fatal(err)
				}
				if got := err == nil; got != want {
					t.Fatalf("%s: port %d present = %v, want %v", when, port, got, want)
				}
				if err == nil && v != e.flow {
					t.Fatalf("%s: port %d changed: %+v", when, port, v)
				}
			}
			closed, syn := wantCounts(live)
			if sw.closedImplicit.Load() != closed || sw.synTimeouts.Load() != syn {
				t.Fatalf("%s: closed_implicit %d syn_timeouts %d, want %d %d", when,
					sw.closedImplicit.Load(), sw.synTimeouts.Load(), closed, syn)
			}
		}

		sw := &tcpServerSweep{}
		if err := x.sweepTCPServerFlows(sw, stale); err != nil {
			t.Fatal(err)
		}
		check("live sweep", true, sw)
		if err := x.sweepTCPServerFlows(sw, stale); err != nil {
			t.Fatal(err)
		}
		check("second live sweep", true, sw)
		if err := x.sweepTCPServerFlows(sw, 0); err != nil {
			t.Fatal(err)
		}
		check("final sweep", false, sw)
	})

	// Reuses the test map to pin the re-lookup guards in retireTCPServerFlows
	// (concurrent delete, busy flag, state, ISN and timestamp changes).
	t.Run("retire recheck", func(t *testing.T) {
		const old = uint64(time.Minute)
		lastAck := coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, Iss: 100, LastNs: old}
		synRcvd := coreelf.BpfTcpSrvFlow{State: tcpSrvSynRcvd, Iss: 200, LastNs: old}
		finWait := coreelf.BpfTcpSrvFlow{State: tcpSrvFinWait, Iss: 300, LastNs: old}
		timeWait := coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait, Iss: 400, LastNs: old}
		raceCases := []struct {
			name       string
			stale      uint64
			snap       coreelf.BpfTcpSrvFlow
			cur        *coreelf.BpfTcpSrvFlow
			wantDel    bool
			wantClosed uint64
			wantSyn    uint64
		}{
			{"unchanged live last_ack", stale, lastAck, &coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, Iss: 100, LastNs: old}, true, 1, 0},
			{"unchanged live syn_rcvd", stale, synRcvd, &coreelf.BpfTcpSrvFlow{State: tcpSrvSynRcvd, Iss: 200, LastNs: old}, true, 0, 1},
			{"unchanged live fin_wait", stale, finWait, &coreelf.BpfTcpSrvFlow{State: tcpSrvFinWait, Iss: 300, LastNs: old}, true, 1, 0},
			{"unchanged live time_wait", stale, timeWait, &coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait, Iss: 400, LastNs: old}, true, 0, 0},
			{"fin_wait moved to time_wait", stale, finWait, &coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait, Iss: 300, LastNs: old}, false, 0, 0},
			{"deleted before retire", stale, lastAck, nil, true, 0, 0},
			{"busy live skipped", stale, lastAck, &coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvLastAck, Iss: 100, LastNs: old}, false, 0, 0},
			{"busy final deleted", 0, lastAck, &coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvLastAck, Iss: 100, LastNs: old}, true, 1, 0},
			{"state changed", stale, lastAck, &coreelf.BpfTcpSrvFlow{State: tcpSrvEstablished, Iss: 100, LastNs: old}, false, 0, 0},
			{"iss changed", stale, lastAck, &coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, Iss: 101, LastNs: old}, false, 0, 0},
			{"lastns changed", stale, lastAck, &coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, Iss: 100, LastNs: old + 1}, false, 0, 0},
		}
		for i, rc := range raceCases {
			t.Run(rc.name, func(t *testing.T) {
				k := coreelf.BpfTcpSrvKey{Port: uint16(60000 + i)}
				if rc.cur != nil {
					if err := m.Put(&k, rc.cur); err != nil {
						t.Fatal(err)
					}
				}
				sw := &tcpServerSweep{}
				if err := retireTCPServerFlows(m, []tcpSrvFlowVictim{{key: k, val: rc.snap}}, sw, rc.stale); err != nil {
					t.Fatalf("retireTCPServerFlows: %v", err)
				}
				var out coreelf.BpfTcpSrvFlow
				err := m.Lookup(&k, &out)
				deleted := errors.Is(err, ebpf.ErrKeyNotExist)
				if deleted != rc.wantDel {
					t.Fatalf("deleted=%v want %v (err=%v)", deleted, rc.wantDel, err)
				}
				if sw.closedImplicit.Load() != rc.wantClosed || sw.synTimeouts.Load() != rc.wantSyn {
					t.Fatalf("closed_implicit=%d syn_timeouts=%d, want %d %d",
						sw.closedImplicit.Load(), sw.synTimeouts.Load(), rc.wantClosed, rc.wantSyn)
				}
			})
		}
	})
}

func TestIsStaleTCPServerFlow(t *testing.T) {
	const now, stale = uint64(1000), uint64(100)
	cases := []struct {
		name  string
		v     coreelf.BpfTcpSrvFlow
		stale uint64
		want  bool
	}{
		{"last_ack at exact stale boundary", coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, LastNs: now - stale}, stale, true},
		{"last_ack 1ns shy of stale", coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, LastNs: now - stale + 1}, stale, false},
		{"last_ack in future", coreelf.BpfTcpSrvFlow{State: tcpSrvLastAck, LastNs: now + 1}, stale, false},
		{"syn_rcvd at exact stale boundary", coreelf.BpfTcpSrvFlow{State: tcpSrvSynRcvd, LastNs: now - stale}, stale, true},
		{"fin_wait at exact stale boundary", coreelf.BpfTcpSrvFlow{State: tcpSrvFinWait, LastNs: now - stale}, stale, true},
		{"fin_wait 1ns shy of stale", coreelf.BpfTcpSrvFlow{State: tcpSrvFinWait, LastNs: now - stale + 1}, stale, false},
		{"time_wait at exact stale boundary", coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait, LastNs: now - stale}, stale, true},
		{"time_wait 1ns shy of stale", coreelf.BpfTcpSrvFlow{State: tcpSrvTimeWait, LastNs: now - stale + 1}, stale, false},
		{"busy fin_wait live skipped", coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvFinWait, LastNs: 0}, stale, false},
		{"busy time_wait final retired", coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvTimeWait, LastNs: now + 1}, 0, true},
		{"established stale", coreelf.BpfTcpSrvFlow{State: tcpSrvEstablished, LastNs: 0}, stale, false},
		{"busy live skipped", coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvLastAck, LastNs: 0}, stale, false},
		{"busy final retired", coreelf.BpfTcpSrvFlow{Busy: 1, State: tcpSrvLastAck, LastNs: now + 1}, 0, true},
		{"established final kept", coreelf.BpfTcpSrvFlow{State: tcpSrvEstablished, LastNs: 0}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStaleTCPServerFlow(tc.v, now, tc.stale); got != tc.want {
				t.Fatalf("isStaleTCPServerFlow(%+v, %d, %d) = %v, want %v", tc.v, now, tc.stale, got, tc.want)
			}
		})
	}
}

// A batch lookup error other than the end of the map or "not supported" ends
// the sweep with that error, before anything is deleted or counted.
func TestSweepTCPServerFlowsBatchError(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	x := &Xdperf{bpfobjs: &coreelf.BpfObjects{BpfMaps: coreelf.BpfMaps{TcpSrvFlowMap: m}}}
	sw := &tcpServerSweep{}
	err = x.sweepTCPServerFlows(sw, 0)
	if err == nil || !strings.Contains(err.Error(), "batch lookup") {
		t.Fatalf("sweep of a map with the wrong key size: %v, want the batch lookup error", err)
	}
	if sw.closedImplicit.Load() != 0 || sw.synTimeouts.Load() != 0 {
		t.Fatal("failed sweep counted entries")
	}
}

func TestSweepTCPServerTunnelEndpoints(t *testing.T) {
	m := newTCPServerFlowMap(t, 64)
	defer m.Close()
	key := coreelf.BpfTcpSrvKey{EncapKind: 3, OuterIpVer: 6, Port: 10000, LocalPort: 5201}
	for peer, state := range []uint8{tcpSrvLastAck, tcpSrvEstablished} {
		key.OuterSrc[3] = uint32(peer + 1)
		if err := m.Put(&key, &coreelf.BpfTcpSrvFlow{State: state}); err != nil {
			t.Fatal(err)
		}
	}
	x := &Xdperf{bpfobjs: &coreelf.BpfObjects{BpfMaps: coreelf.BpfMaps{TcpSrvFlowMap: m}}}
	sw := &tcpServerSweep{}
	if err := x.sweepTCPServerFlows(sw, 0); err != nil {
		t.Fatal(err)
	}
	var flow coreelf.BpfTcpSrvFlow
	if err := m.Lookup(&key, &flow); err != nil || flow.State != tcpSrvEstablished || sw.closedImplicit.Load() != 1 {
		t.Fatalf("established peer: %+v, %v, retired %d", flow, err, sw.closedImplicit.Load())
	}
	key.OuterSrc[3] = 1
	if err := m.Lookup(&key, &flow); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("closing peer still present: %v", err)
	}
}

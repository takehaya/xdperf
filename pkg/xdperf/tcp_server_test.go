package xdperf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"go.uber.org/zap"
)

// Every uint64 counter must be summed: fill each field with 1 on every CPU
// and expect the CPU count everywhere.
func TestSumPerCPUCoversEveryCounter(t *testing.T) {
	check := func(t *testing.T, recs any, sum any, n int) {
		t.Helper()
		v := reflect.ValueOf(sum)
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if f.Kind() == reflect.Uint64 && f.Uint() != uint64(n) {
				t.Errorf("%s = %d, want %d", v.Type().Field(i).Name, f.Uint(), n)
			}
		}
	}
	fill := func(p any) {
		v := reflect.ValueOf(p).Elem()
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.Kind() == reflect.Uint64 && f.CanSet() {
				f.SetUint(1)
			}
		}
	}
	const n = 3
	cli := make([]coreelf.BpfTcpStats, n)
	srv := make([]coreelf.BpfTcpSrvStats, n)
	for i := 0; i < n; i++ {
		fill(&cli[i])
		fill(&srv[i])
	}
	check(t, cli, sumPerCPU(cli), n)
	check(t, srv, sumPerCPU(srv), n)
}

func TestTcpActiveFlowsNeverUnderflows(t *testing.T) {
	// SYNs that never got an answer: failed but never established.
	s := coreelf.BpfTcpStats{Established: 2, Done: 1, Failed: 10, FailedEst: 1}
	if got := tcpActiveFlows(s); got != 0 {
		t.Fatalf("active = %d, want 0", got)
	}
	s = coreelf.BpfTcpStats{Established: 5, Done: 1, Failed: 10, FailedEst: 1}
	if got := tcpActiveFlows(s); got != 3 {
		t.Fatalf("active = %d, want 3", got)
	}
}

func TestFormatTCPServerStats(t *testing.T) {
	prev := coreelf.BpfTcpSrvStats{BytesRcvd: 100, DataSegs: 20, AcksSent: 10, OutOfOrder: 2, RstRcvd: 1, ResponsesSent: 5, BytesSent: 1280}
	cur := coreelf.BpfTcpSrvStats{
		Accepted: 12, Closed: 4, ResetEst: 1, RecycledEst: 2,
		BytesRcvd: 125000100, DataSegs: 1021, AcksSent: 810, OutOfOrder: 5, RstRcvd: 3,
		ResponsesSent: 8, BytesSent: 2048, RespRetransmits: 1,
	}
	const base = "tcp-server: active 3 accepted 12 closed 6 | 1.000 Gbps rcvd, 1,001 segs/s, 800 acks/s, ooo 3/s, rst 2/s"
	if got := formatTCPServerStats(cur, prev, 2, false); got != base {
		t.Errorf("without responses: got %q, want %q", got, base)
	}
	const want = base + " | responses 8, response_bytes 2,048, resp_retransmits 1, resp_too_large 0, resp_wnd_suppressed 0"
	if got := formatTCPServerStats(cur, prev, 2, true); got != want {
		t.Errorf("with responses: got %q, want %q", got, want)
	}
	prev.BusyDrops, prev.PawsDrops = 4, 2
	cur.BusyDrops, cur.PawsDrops = 7, 6
	if got := formatTCPServerStats(cur, prev, 2, false); got != base+" | busy_drops 3/s, paws_drops 4/s" {
		t.Errorf("drop rates: %q", got)
	}
	prev.BusyDrops, prev.PawsDrops = cur.BusyDrops, cur.PawsDrops
	cur.VlanMismatch, cur.TunnelUnsupported = 2, 5
	if got := formatTCPServerStats(cur, prev, 2, false); got != base+" | vlan_mismatch 2, tunnel_unsupported 5" {
		t.Errorf("pass counters: %q", got)
	}
}

func TestTCPServerSweepAfterDefault(t *testing.T) {
	x := &Xdperf{cfg: Config{TCPRTO: 200 * time.Millisecond}}
	if got := x.tcpServerSweepAfter(); got != 13*time.Second {
		t.Fatalf("default = %v, want 65*rto = 13s", got)
	}
	x.cfg.TCPRTO = time.Millisecond
	if got := x.tcpServerSweepAfter(); got != 2*time.Second {
		t.Fatalf("small rto: %v, want the 2s floor", got)
	}
	x.cfg.TCPSweepAfter = 5 * time.Second
	if got := x.tcpServerSweepAfter(); got != 5*time.Second {
		t.Fatalf("explicit: %v", got)
	}
}

// The sweeper retires only idle LAST_ACK / SYN_RCVD entries, counts each one
// once, and with stale = 0 (shutdown) retires every such entry.
func TestSweepTCPServerFlows(t *testing.T) {
	objs, _, err := coreelf.ReadBaseCollectionWithSizes(map[string]any{"swap_resp": uint32(0)},
		map[string]uint32{"diff_map": 1, "tcp_srv_flow_map": 64})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	defer objs.Close()
	x := &Xdperf{bpfobjs: objs, Logger: zap.NewNop(), cfg: Config{TCPRTO: 200 * time.Millisecond}}

	now, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	if now < uint64(2*time.Minute) {
		t.Skip("host booted less than 2 minutes ago: cannot fake an old timestamp")
	}
	old := now - uint64(time.Minute)
	entries := map[uint16]coreelf.BpfTcpSrvFlow{
		1: {State: tcpSrvLastAck, Iss: 1, LastNs: old},          // swept, closed_implicit
		2: {State: tcpSrvLastAck, Iss: 2, LastNs: now},          // fresh: kept
		3: {State: tcpSrvSynRcvd, Iss: 3, LastNs: old},          // swept, syn_timeouts
		4: {State: tcpSrvEstablished, Iss: 4, LastNs: old},      // established: never swept
		5: {Busy: 1, State: tcpSrvLastAck, Iss: 5, LastNs: old}, // held by a CPU: skipped
		6: {State: tcpSrvFinWait, Iss: 6, LastNs: old},          // swept, closed_implicit
		7: {State: tcpSrvTimeWait, Iss: 7, LastNs: old},         // swept, NOT counted (already closed)
		8: {State: tcpSrvTimeWait, Iss: 8, LastNs: now},         // fresh: kept
	}
	for port, v := range entries {
		k := coreelf.BpfTcpSrvKey{Port: port}
		if err := objs.TcpSrvFlowMap.Put(&k, &v); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(port uint16) bool {
		k := coreelf.BpfTcpSrvKey{Port: port}
		var v coreelf.BpfTcpSrvFlow
		err := objs.TcpSrvFlowMap.Lookup(&k, &v)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}

	sw := &tcpServerSweep{}
	if err := x.sweepTCPServerFlows(sw, uint64(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if exists(1) || !exists(2) || exists(3) || !exists(4) || !exists(5) || exists(6) || exists(7) || !exists(8) {
		t.Fatalf("after sweep: 1=%v 2=%v 3=%v 4=%v 5=%v 6=%v 7=%v 8=%v",
			exists(1), exists(2), exists(3), exists(4), exists(5), exists(6), exists(7), exists(8))
	}
	if sw.closedImplicit.Load() != 2 || sw.synTimeouts.Load() != 1 {
		t.Fatalf("counts: closed_implicit %d syn_timeouts %d", sw.closedImplicit.Load(), sw.synTimeouts.Load())
	}
	// A second sweep finds nothing new (no double counting).
	if err := x.sweepTCPServerFlows(sw, uint64(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if sw.closedImplicit.Load() != 2 {
		t.Fatalf("double counted: %d", sw.closedImplicit.Load())
	}
	// Shutdown sweep (stale == 0, after XDP detach): retires fresh LAST_ACK (2),
	// stuck Busy=1 LAST_ACK (5), and fresh TIME_WAIT (8 without incrementing
	// closedImplicit); ESTABLISHED (4) stays.
	if err := x.sweepTCPServerFlows(sw, 0); err != nil {
		t.Fatal(err)
	}
	if exists(2) || !exists(4) || exists(5) || exists(8) || sw.closedImplicit.Load() != 4 {
		t.Fatalf("shutdown sweep: 2=%v 4=%v 5=%v 8=%v closed_implicit %d",
			exists(2), exists(4), exists(5), exists(8), sw.closedImplicit.Load())
	}
}

func TestInitTCPServerVLANConfig(t *testing.T) {
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	m, err := ebpf.NewMap(spec.Maps["tcp_srv_cfg_map"])
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	x := &Xdperf{
		Device:  &net.Interface{MTU: 1500},
		cfg:     Config{TCPVlanID: 100, TCPVlanPCP: 3, TCPTunnel: true},
		bpfobjs: &coreelf.BpfObjects{BpfMaps: coreelf.BpfMaps{TcpSrvCfgMap: m}},
	}
	for _, tc := range []struct {
		proto     string
		ad, infer uint8
	}{
		{"", 0, 0}, {"802.1q", 0, 1}, {"802.1ad", 1, 0}, {"802.1AD", 1, 1},
	} {
		x.cfg.TCPVlanProto = tc.proto
		if err := x.initTCPServerMaps(&tcpListen{ipVersion: 4, any: true}, tc.infer != 0); err != nil {
			t.Fatal(err)
		}
		var got coreelf.BpfTcpSrvCfg
		if err := m.Lookup(uint32(0), &got); err != nil {
			t.Fatal(err)
		}
		if got.VlanAd != tc.ad || got.InferQinq != tc.infer || got.VlanId != 100 || got.VlanPcp != 3 || got.Tunnel != 1 {
			t.Errorf("config %+v: ad=%d infer=%d VID=%d PCP=%d tunnel=%d", tc, got.VlanAd, got.InferQinq, got.VlanId, got.VlanPcp, got.Tunnel)
		}
	}
}

func TestInitTCPServerRespMap(t *testing.T) {
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	ms := spec.Maps["tcp_srv_resp_map"].Copy()
	m, err := ebpf.NewMap(ms)
	if err != nil {
		t.Fatalf("create tcp_srv_resp_map: %v", err)
	}
	defer m.Close()

	x := &Xdperf{bpfobjs: &coreelf.BpfObjects{BpfMaps: coreelf.BpfMaps{TcpSrvRespMap: m}}}

	// Independent RFC 1071 16-bit one's-complement checksum over header + payload.
	independentChecksum := func(hdr, payload []byte) uint16 {
		buf := make([]byte, 0, len(hdr)+len(payload))
		buf = append(buf, hdr...)
		buf = append(buf, payload...)
		var sum uint32
		for i := 0; i+1 < len(buf); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(buf[i : i+2]))
		}
		if len(buf)%2 == 1 {
			sum += uint32(buf[len(buf)-1]) << 8
		}
		for sum>>16 != 0 {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		return ^uint16(sum)
	}

	payload := make([]byte, tcpSrvMaxResp)
	for i := range payload {
		payload[i] = byte((i*37 + (i>>8)*13 + 0xa5) & 0xff)
	}
	if err := x.initTCPServerRespMap(&tcpListen{respBytes: uint16(tcpSrvMaxResp), respPayload: payload}); err != nil {
		t.Fatalf("initTCPServerRespMap: %v", err)
	}

	zero := uint32(0)
	var got coreelf.BpfTcpSrvResp
	if err := m.Lookup(&zero, &got); err != nil {
		t.Fatalf("lookup tcp_srv_resp_map: %v", err)
	}
	if !bytes.Equal(got.Data[:tcpSrvMaxResp], payload) {
		t.Fatal("stored payload data mismatch")
	}
	for i := tcpSrvMaxResp; i < len(got.Data); i++ {
		if got.Data[i] != 0 {
			t.Fatalf("trailing padding byte %d = %#x, want 0", i, got.Data[i])
		}
	}

	// Synthetic even-length pseudo + TCP header (32B) with non-trivial carries.
	hdr := []byte{
		192, 0, 2, 1, 192, 0, 2, 2, 0, 6, 0x05, 0xa0,
		0x14, 0x51, 0x9c, 0x40, 0xde, 0xad, 0xbe, 0xef,
		0x12, 0x34, 0x56, 0x78, 0x80, 0x18, 0xff, 0xff,
		0x00, 0x00, 0x00, 0x00,
	}
	var hdrSum uint32
	for i := 0; i < len(hdr); i += 2 {
		hdrSum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for n := 0; n <= tcpSrvMaxResp; n++ {
		total := hdrSum + got.CsumPrefix[n]
		for total>>16 != 0 {
			total = (total & 0xffff) + (total >> 16)
		}
		gotCsum := ^uint16(total)
		wantCsum := independentChecksum(hdr, payload[:n])
		if gotCsum != wantCsum {
			t.Fatalf("csum_prefix[%d] = %#x -> folded %#04x, want %#04x", n, got.CsumPrefix[n], gotCsum, wantCsum)
		}
	}

	// Default zero payload (no --tcp-respond-file) must overwrite previous map contents with zeroes.
	if err := x.initTCPServerRespMap(&tcpListen{respBytes: 128}); err != nil {
		t.Fatalf("initTCPServerRespMap zero payload: %v", err)
	}
	if err := m.Lookup(&zero, &got); err != nil {
		t.Fatalf("lookup zero payload: %v", err)
	}
	for i, b := range got.Data {
		if b != 0 {
			t.Fatalf("zero payload data[%d] = %#x, want 0", i, b)
		}
	}
	for i := 0; i <= 128; i++ {
		if got.CsumPrefix[i] != 0 {
			t.Fatalf("zero payload csum_prefix[%d] = %#x, want 0", i, got.CsumPrefix[i])
		}
	}
}

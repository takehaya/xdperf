package coreelf

// Data-plane tests for the TCP programs (src/xdp_tcp.h, src/xdp_tcp_server.h),
// run through BPF_PROG_TEST_RUN in non-live mode: the program's action is the
// return value and the rewritten frame comes back in DataOut. Checksums are
// verified independently of the BPF code (tcpChecksumOK / ipv4ChecksumOK).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"reflect"
	"runtime"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

const (
	xdpAborted = 0
	xdpDrop    = 1
	xdpPass    = 2

	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10

	// mirror enum tcp_flow_state / tcp_srv_state
	tfClosed      = 0
	tfSynSent     = 1
	tfEstablished = 2
	tfFinWait1    = 3
	tfFinWait2    = 4
	tfDone        = 5
	tfFailed      = 6
	tfSkipped     = 7

	tsSynRcvd     = 1
	tsEstablished = 2
	tsLastAck     = 3
	tsFinWait     = 4
	tsTimeWait    = 5

	testDstPort  = 5201
	testPortBase = 10000
	testVlanID   = 110
)

var (
	macA = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a} // XDP side
	macB = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0b} // peer
	ipA4 = net.IP{192, 168, 110, 1}
	ipB4 = net.IP{192, 168, 110, 2}
	ipA6 = net.ParseIP("fd00:110::1")
	ipB6 = net.ParseIP("fd00:110::2")

	sharedSrvOnce sync.Once
	sharedSrvObjs *BpfObjects
	sharedSrvErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedSrvObjs != nil {
		sharedSrvObjs.Close()
	}
	os.Exit(code)
}

// sharedTCPServerObjs loads xdp_rx_tcp_server and its maps once per test
// process and clears the responder maps before returning them.
func sharedTCPServerObjs(t *testing.T) *BpfObjects {
	t.Helper()
	sharedSrvOnce.Do(func() {
		objs, spec, err := ReadBaseCollectionWithSizes(defaultConsts(), map[string]uint32{"diff_map": 1, "tcp_srv_flow_map": 1024})
		if err != nil {
			sharedSrvErr = err
			return
		}
		if err := LoadTCPServerProgram(objs, spec); err != nil {
			objs.Close()
			sharedSrvErr = err
			return
		}
		sharedSrvObjs = objs
	})
	if sharedSrvErr != nil {
		var ve *ebpf.VerifierError
		if errors.As(sharedSrvErr, &ve) {
			t.Fatalf("load TCP responder: %+v", ve)
		}
		t.Fatalf("load TCP responder: %v", sharedSrvErr)
	}
	resetTCPServerMaps(t, sharedSrvObjs)
	return sharedSrvObjs
}

func resetTCPServerMaps(t *testing.T, objs *BpfObjects) {
	t.Helper()
	var keys []BpfTcpSrvKey
	var k BpfTcpSrvKey
	var v BpfTcpSrvFlow
	it := objs.TcpSrvFlowMap.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate tcp_srv_flow_map: %v", err)
	}
	for i := range keys {
		if err := objs.TcpSrvFlowMap.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("delete tcp_srv_flow_map: %v", err)
		}
	}
	zero := uint32(0)
	n, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	if err := objs.TcpSrvStatsMap.Put(&zero, make([]BpfTcpSrvStats, n)); err != nil {
		t.Fatal(err)
	}
	if err := objs.TcpSrvReplyMap.Put(&zero, make([]BpfTcpSrvReply, n)); err != nil {
		t.Fatal(err)
	}
	var zeroCfg BpfTcpSrvCfg
	if err := objs.TcpSrvCfgMap.Put(&zero, &zeroCfg); err != nil {
		t.Fatal(err)
	}
	var zeroResp BpfTcpSrvResp
	if err := objs.TcpSrvRespMap.Put(&zero, &zeroResp); err != nil {
		t.Fatal(err)
	}
}

func loadTCPObjs(t *testing.T) *BpfObjects {
	t.Helper()
	return loadTCPObjsWith(t, MixedProgramFeatures{})
}

func loadTCPObjsWith(t *testing.T, features MixedProgramFeatures) *BpfObjects {
	t.Helper()
	objs, spec, err := ReadBaseCollectionWithSizes(defaultConsts(), map[string]uint32{"diff_map": 1, "tcp_srv_flow_map": 1024})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("ReadBaseCollectionWithSizes failed: %+v", ve)
		}
		t.Fatalf("ReadBaseCollectionWithSizes failed: %v", err)
	}
	if err := LoadMixedProgramsWithFeatures(objs, spec, features); err != nil {
		objs.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { objs.Close() })
	return objs
}

// seg describes a TCP segment to build. The frame goes from "src" to "dst".
type seg struct {
	v6         bool
	vlan       uint16 // 0 = untagged
	srcMAC     net.HardwareAddr
	dstMAC     net.HardwareAddr
	src, dst   net.IP
	sport      uint16
	dport      uint16
	seq, ack   uint32
	flags      uint8
	win        uint16
	payloadLen int
	opts       []layers.TCPOption
	udp        bool
}

func buildSeg(t *testing.T, s seg) []byte {
	t.Helper()
	if s.srcMAC == nil {
		s.srcMAC, s.dstMAC = macB, macA
	}
	eth := &layers.Ethernet{SrcMAC: s.srcMAC, DstMAC: s.dstMAC}
	var ls []gopacket.SerializableLayer
	ls = append(ls, eth)
	l3type := layers.EthernetTypeIPv4
	if s.v6 {
		l3type = layers.EthernetTypeIPv6
	}
	if s.vlan != 0 {
		eth.EthernetType = layers.EthernetTypeDot1Q
		ls = append(ls, &layers.Dot1Q{VLANIdentifier: s.vlan, Type: l3type})
	} else {
		eth.EthernetType = l3type
	}
	proto := layers.IPProtocolTCP
	if s.udp {
		proto = layers.IPProtocolUDP
	}
	var nl gopacket.NetworkLayer
	if s.v6 {
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: proto, SrcIP: s.src, DstIP: s.dst}
		ls = append(ls, ip)
		nl = ip
	} else {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: proto, SrcIP: s.src.To4(), DstIP: s.dst.To4()}
		ls = append(ls, ip)
		nl = ip
	}
	if s.udp {
		u := &layers.UDP{SrcPort: layers.UDPPort(s.sport), DstPort: layers.UDPPort(s.dport)}
		_ = u.SetNetworkLayerForChecksum(nl)
		ls = append(ls, u)
	} else {
		tcp := &layers.TCP{
			SrcPort: layers.TCPPort(s.sport), DstPort: layers.TCPPort(s.dport),
			Seq: s.seq, Ack: s.ack, Window: s.win, Options: s.opts,
			FIN: s.flags&tcpFIN != 0, SYN: s.flags&tcpSYN != 0, RST: s.flags&tcpRST != 0,
			PSH: s.flags&tcpPSH != 0, ACK: s.flags&tcpACK != 0,
		}
		_ = tcp.SetNetworkLayerForChecksum(nl)
		ls = append(ls, tcp)
	}
	ls = append(ls, gopacket.Payload(make([]byte, s.payloadLen)))
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

// fromPeer builds a segment the peer (B, port 5201) sends to flow idx on the XDP side.
func fromPeer(v6 bool, idx uint16, seq, ack uint32, flags uint8) seg {
	s := seg{v6: v6, src: ipB4, dst: ipA4, sport: testDstPort, dport: testPortBase + idx, seq: seq, ack: ack, flags: flags, win: 65535}
	if v6 {
		s.src, s.dst = ipB6, ipA6
	}
	return s
}

// monoNow is bpf_ktime_get_ns() as seen from user space.
func monoNow(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

func runProg(t *testing.T, prog *ebpf.Program, in []byte) (uint32, []byte) {
	t.Helper()
	opts := &ebpf.RunOptions{
		Data:    in,
		DataOut: make([]byte, len(in)+4096),
		Context: XdpMd{DataEnd: uint32(len(in))},
	}
	ret, err := prog.Run(opts)
	if err != nil {
		t.Fatalf("prog.Run: %v", err)
	}
	return ret, opts.DataOut
}

type decoded struct {
	eth  *layers.Ethernet
	vlan *layers.Dot1Q
	ip4  *layers.IPv4
	ip6  *layers.IPv6
	tcp  *layers.TCP
}

func decode(t *testing.T, frame []byte) decoded {
	t.Helper()
	p := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	if el := p.ErrorLayer(); el != nil {
		t.Fatalf("decode: %v", el.Error())
	}
	var d decoded
	d.eth, _ = p.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	d.vlan, _ = p.Layer(layers.LayerTypeDot1Q).(*layers.Dot1Q)
	d.ip4, _ = p.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	d.ip6, _ = p.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	d.tcp, _ = p.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if d.tcp == nil {
		t.Fatal("no TCP layer in output")
	}
	if d.ip4 != nil && !ipv4ChecksumOK(d.ip4.Contents) {
		t.Fatal("bad IPv4 header checksum")
	}
	if !tcpChecksumOK(d) {
		t.Fatal("bad TCP checksum")
	}
	return d
}

func sum16(b []byte) uint32 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return uint16(s)
}

func ipv4ChecksumOK(hdr []byte) bool { return fold(sum16(hdr)) == 0xffff }

func tcpChecksumOK(d decoded) bool {
	segment := append(append([]byte(nil), d.tcp.Contents...), d.tcp.Payload...)
	var s uint32
	if d.ip4 != nil {
		s = sum16(d.ip4.SrcIP.To4()) + sum16(d.ip4.DstIP.To4())
	} else {
		s = sum16(d.ip6.SrcIP) + sum16(d.ip6.DstIP)
	}
	s += uint32(layers.IPProtocolTCP) + uint32(len(segment)) + sum16(segment)
	return fold(s) == 0xffff
}

func tcpFlags(tcp *layers.TCP) uint8 {
	var f uint8
	if tcp.FIN {
		f |= tcpFIN
	}
	if tcp.SYN {
		f |= tcpSYN
	}
	if tcp.RST {
		f |= tcpRST
	}
	if tcp.PSH {
		f |= tcpPSH
	}
	if tcp.ACK {
		f |= tcpACK
	}
	return f
}

func ipWords(ip net.IP) [4]uint32 {
	var w [4]uint32
	if ip4 := ip.To4(); ip4 != nil {
		w[0] = binary.NativeEndian.Uint32(ip4)
		return w
	}
	for i := 0; i < 4; i++ {
		w[i] = binary.NativeEndian.Uint32(ip[i*4:])
	}
	return w
}

// ---------------------------------------------------------------------------
// client (xdp_tx_tcp_mixed / xdp_rx_tcp_mixed)
// ---------------------------------------------------------------------------

type clientOpts struct {
	v6       bool
	vlan     uint16
	flows    uint32
	mss      uint16
	window   uint32
	rtoNs    uint64
	drain    bool
	abort    bool
	maxData  uint8
	bytesPer uint64
	sharedID bool // one IPv4 ID counter per CPU instead of per flow
	// request/response rounds (needs loadTCPObjsWith Exchange)
	closeByServer, untilFin bool
	respTimeoutMs           uint32
}

// clientTemplate is the L2+L3 header the TX program copies into every frame
// and the full template frame (hdr + mss zero bytes) used as TX input.
func clientTemplate(t *testing.T, o clientOpts) (cfg BpfTcpCfg, frame []byte) {
	t.Helper()
	s := seg{v6: o.v6, vlan: o.vlan, srcMAC: macA, dstMAC: macB, src: ipA4, dst: ipB4,
		sport: testPortBase, dport: testDstPort, flags: tcpACK, win: 65535, payloadLen: int(o.mss)}
	if o.v6 {
		s.src, s.dst = ipA6, ipB6
	}
	frame = buildSeg(t, s)
	if o.vlan != 0 {
		binary.BigEndian.PutUint16(frame[14:], o.vlan|3<<13)
	}
	l3 := uint16(14)
	if o.vlan != 0 {
		l3 = 18
	}
	l4 := l3 + 20
	ipv := uint8(4)
	src, dst := ipA4, ipB4
	if o.v6 {
		l4 = l3 + 40
		ipv = 6
		src, dst = ipA6, ipB6
	}
	var ps uint32
	if o.v6 {
		ps = sum16(src) + sum16(dst)
	} else {
		ps = sum16(src.To4()) + sum16(dst.To4())
	}
	cfg = BpfTcpCfg{
		FlowCount: o.flows, WindowSegs: o.window, Mss: o.mss, PortBase: testPortBase, DstPort: testDstPort,
		HdrLen: l4 + 20, L3Off: l3, L4Off: l4, VlanId: o.vlan, VlanPcp: 3, IpVersion: ipv,
		MaxSynRetries: 6, MaxFinRetries: 6, MaxDataRetries: o.maxData,
		PseudoSum: ps, SrcIp: ipWords(src), DstIp: ipWords(dst), BytesPerFlow: o.bytesPer, RtoNs: o.rtoNs,
	}
	if o.drain {
		cfg.Drain = 1
	}
	if o.closeByServer {
		cfg.CloseByServer = 1
	}
	if o.untilFin {
		cfg.UntilFin = 1
	}
	cfg.RespTimeoutMs = o.respTimeoutMs
	if o.abort {
		cfg.Abort = 1
	}
	copy(cfg.HdrTmpl[:], frame[:l4])
	return cfg, frame
}

func setupClient(t *testing.T, objs *BpfObjects, o clientOpts, flows ...BpfTcpFlow) []byte {
	t.Helper()
	if o.flows == 0 {
		o.flows = uint32(len(flows))
	}
	if o.mss == 0 {
		o.mss = 1000
	}
	if o.window == 0 {
		o.window = 32
	}
	if o.rtoNs == 0 {
		// ~2.3 years, longer than any uptime (LastSendNs = 0 means "sent at
		// boot"); still fits in 64 bits after the largest backoff shift (<< 6)
		o.rtoNs = 1 << 56 // no RTO unless a test asks for one
	}
	if o.maxData == 0 {
		o.maxData = 8
	}
	cfg, frame := clientTemplate(t, o)
	cfg.Connections = uint64(o.flows)
	if o.sharedID {
		cfg.IpIdShared = 1
	}
	zero := uint32(0)
	if err := objs.TcpCfgMap.Put(&zero, &cfg); err != nil {
		t.Fatal(err)
	}
	tmpl := BpfTcpTemplate{Cfg: cfg, SynLen: 8}
	copy(tmpl.Prefix[:], frame[:cfg.L4Off])
	copy(tmpl.TcpHeader[:], frame[cfg.L4Off:cfg.HdrLen])
	copy(tmpl.SynOptions[:], []byte{2, 4, byte(cfg.Mss >> 8), byte(cfg.Mss), 1, 3, 3, 7})
	tmpl.SynSum = sum16(tmpl.SynOptions[:])
	if err := objs.TcpTemplateMap.Put(zero, tmpl); err != nil {
		t.Fatal(err)
	}
	for i := range flows {
		k := uint32(i)
		flows[i].SrcPort = testPortBase + uint16(i)
		flows[i].ConnectionId = uint64(i)
		if err := objs.TcpFlowMap.Put(&k, &flows[i]); err != nil {
			t.Fatal(err)
		}
	}
	var load BpfTcpLoad
	for _, f := range flows {
		if f.State >= tfSynSent && f.State <= tfFinWait2 {
			load.InUse++
		}
	}
	load.Peak = load.InUse
	if err := objs.TcpLoadMap.Put(uint32(0), load); err != nil {
		t.Fatal(err)
	}
	// Every CPU drives flows 0..n-1, so the test does not depend on which
	// CPU BPF_PROG_RUN executes on.
	n, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	states := make([]BpfTcpCpuState, n)
	for i := range states {
		states[i] = BpfTcpCpuState{First: 0, Stride: 1, Count: uint32(len(flows))}
	}
	if err := objs.TcpCpuStateMap.Put(&zero, states); err != nil {
		t.Fatal(err)
	}
	selected := make([]BpfMixedState, n)
	for i := range selected {
		selected[i].SelectedGroup = 0xffffffff // use the worker's full scan
	}
	if err := objs.MixedStateMap.Put(zero, selected); err != nil {
		t.Fatal(err)
	}
	return frame
}

func getFlow(t *testing.T, objs *BpfObjects, idx uint32) BpfTcpFlow {
	t.Helper()
	var f BpfTcpFlow
	if err := objs.TcpFlowMap.Lookup(&idx, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func clientStats(t *testing.T, objs *BpfObjects) BpfTcpStats {
	t.Helper()
	n, _ := ebpf.PossibleCPU()
	recs := make([]BpfTcpStats, n)
	zero := uint32(0)
	if err := objs.TcpStatsMap.Lookup(&zero, &recs); err != nil {
		t.Fatal(err)
	}
	var s BpfTcpStats
	for _, r := range recs {
		s.Started += r.Started
		s.RstSent += r.RstSent
		s.FailedEst += r.FailedEst
		s.Failed += r.Failed
		s.RtxSegs += r.RtxSegs
		s.RtxGiveups += r.RtxGiveups
		s.Aborted += r.Aborted
		s.AckProbes += r.AckProbes
		s.WindowProbes += r.WindowProbes
		s.ChallengeAcks += r.ChallengeAcks
		s.Established += r.Established
		s.BytesAcked += r.BytesAcked
	}
	return s
}

func synSent(iss uint32) BpfTcpFlow {
	return BpfTcpFlow{State: tfSynSent, Iss: iss, SndUna: iss, SndNxt: iss + 1, SndMax: iss + 1}
}

func established(iss uint32) BpfTcpFlow {
	return BpfTcpFlow{State: tfEstablished, Iss: iss, SndUna: iss + 1, SndNxt: iss + 1, SndMax: iss + 1,
		RcvNxt: 5001, SndWnd: 1 << 30, Mss: 1000}
}

func TestTcpRxSynAckEstablishes(t *testing.T) {
	for _, tc := range []struct {
		name string
		v6   bool
		vlan uint16
	}{{"v4", false, 0}, {"v6", true, 0}, {"v4 vlan stripped", false, testVlanID}, {"v6 vlan stripped", true, testVlanID}} {
		t.Run(tc.name, func(t *testing.T) {
			objs := loadTCPObjs(t)
			setupClient(t, objs, clientOpts{v6: tc.v6, vlan: tc.vlan}, synSent(1000))
			s := fromPeer(tc.v6, 0, 5000, 1001, tcpSYN|tcpACK)
			s.win = 1000
			s.opts = []layers.TCPOption{
				{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x02, 0x00}}, // 512
				{OptionType: layers.TCPOptionKindNop, OptionLength: 1},
				{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}},
			}
			// rx-vlan-offload: the frame arrives untagged even when a VLAN is configured
			ret, out := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, s))
			if ret != xdpTx {
				t.Fatalf("ret = %d, want XDP_TX", ret)
			}
			d := decode(t, out)
			if tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != 1001 || d.tcp.Ack != 5001 {
				t.Fatalf("reply flags=%#x seq=%d ack=%d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
			}
			if d.tcp.SrcPort != testPortBase || d.tcp.DstPort != testDstPort {
				t.Fatalf("ports not swapped: %d -> %d", d.tcp.SrcPort, d.tcp.DstPort)
			}
			if !bytes.Equal(d.eth.SrcMAC, macA) || !bytes.Equal(d.eth.DstMAC, macB) {
				t.Fatalf("MACs not swapped: %s -> %s", d.eth.SrcMAC, d.eth.DstMAC)
			}
			if tc.vlan != 0 {
				if d.vlan == nil || d.vlan.VLANIdentifier != tc.vlan || d.vlan.Priority != 3 {
					t.Fatalf("VLAN tag not pushed back: %+v", d.vlan)
				}
			} else if d.vlan != nil {
				t.Fatal("unexpected VLAN tag")
			}
			f := getFlow(t, objs, 0)
			// RFC 7323: the SYN-ACK window is not scaled
			if f.State != tfEstablished || f.Mss != 512 || f.Wscale != 7 || f.SndWnd != 1000 || f.RcvNxt != 5001 {
				t.Fatalf("flow = %+v", f)
			}
		})
	}
}

func TestTcpRxDropsBadLength(t *testing.T) {
	objs := loadTCPObjs(t)
	setupClient(t, objs, clientOpts{}, synSent(1000))
	// SYN-ACK whose IP header claims 1000 bytes that are not in the frame.
	frame := buildSeg(t, fromPeer(false, 0, 5000, 1001, tcpSYN|tcpACK))
	binary.BigEndian.PutUint16(frame[14+2:], 20+20+1000)
	if ret, _ := runProg(t, objs.XdpRxTcpMixed, frame); ret != xdpDrop {
		t.Fatalf("ret = %d, want XDP_DROP", ret)
	}
	if f := getFlow(t, objs, 0); f.State != tfSynSent {
		t.Fatalf("flow changed by a truncated segment: %+v", f)
	}
}

func TestTcpRxSynSentStaleAckIsReset(t *testing.T) {
	objs := loadTCPObjs(t)
	setupClient(t, objs, clientOpts{}, synSent(1000))
	// The peer still holds a connection from an earlier run: challenge ACK.
	in := buildSeg(t, fromPeer(false, 0, 7777, 424242, tcpACK))
	ret, out := runProg(t, objs.XdpRxTcpMixed, in)
	if ret != xdpTx {
		t.Fatalf("ret = %d, want XDP_TX (RST)", ret)
	}
	d := decode(t, out)
	if tcpFlags(d.tcp) != tcpRST || d.tcp.Seq != 424242 {
		t.Fatalf("want <SEQ=SEG.ACK><CTL=RST>, got flags=%#x seq=%d", tcpFlags(d.tcp), d.tcp.Seq)
	}
	if f := getFlow(t, objs, 0); f.State != tfSynSent || f.SynRst != 1 {
		t.Fatalf("flow = state %d syn_rst %d, want SYN_SENT with immediate resend", f.State, f.SynRst)
	}
	// The immediate resend is used once only.
	f := getFlow(t, objs, 0)
	f.SynRst = 2
	k := uint32(0)
	if err := objs.TcpFlowMap.Put(&k, &f); err != nil {
		t.Fatal(err)
	}
	runProg(t, objs.XdpRxTcpMixed, in)
	if f := getFlow(t, objs, 0); f.SynRst != 2 {
		t.Fatalf("syn_rst = %d, want 2 (no second immediate resend)", f.SynRst)
	}
}

func TestTcpRxSynSentRstAcceptance(t *testing.T) {
	objs := loadTCPObjs(t)
	setupClient(t, objs, clientOpts{}, synSent(1000))
	// A RST that does not ack our SYN (leftover of an earlier run) is ignored.
	if ret, _ := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 0, 999, tcpRST|tcpACK))); ret != xdpDrop {
		t.Fatalf("ret = %d, want XDP_DROP", ret)
	}
	if f := getFlow(t, objs, 0); f.State != tfSynSent {
		t.Fatalf("state = %d, want SYN_SENT", f.State)
	}
	runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 0, 1001, tcpRST|tcpACK)))
	if f := getFlow(t, objs, 0); f.State != tfFailed {
		t.Fatalf("state = %d, want FAILED", f.State)
	}
}

func TestTcpRxAcceptsAckAboveRewoundSndNxt(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.SndUna = 1
	f.SndNxt = 1 + 1000    // go-back-N rewound after an RTO
	f.SndMax = 1 + 10*1000 // highest seq sent
	f.RtxPending = 1
	f.DupAcks = 3
	setupClient(t, objs, clientOpts{}, f)

	s := fromPeer(false, 0, 5001, 1+5*1000, tcpACK)
	if ret, _ := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, s)); ret != xdpDrop {
		t.Fatalf("pure ACK must not be answered, ret = %d", ret)
	}
	got := getFlow(t, objs, 0)
	if got.SndUna != 5001 || got.SndNxt != 5001 || got.BytesAcked != 5000 || got.RtxPending != 0 || got.DupAcks != 0 {
		t.Fatalf("flow = una %d nxt %d acked %d rtx_pending %d dup %d", got.SndUna, got.SndNxt, got.BytesAcked, got.RtxPending, got.DupAcks)
	}
	// Beyond snd_max: ignored.
	runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 5001, 1+11*1000, tcpACK)))
	if got := getFlow(t, objs, 0); got.SndUna != 5001 {
		t.Fatalf("ACK beyond snd_max accepted: una %d", got.SndUna)
	}
}

func TestTcpRxDupAckIgnoresWindowUpdates(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.SndNxt, f.SndMax = 1+4000, 1+4000
	f.SndWnd = 65535
	setupClient(t, objs, clientOpts{}, f)
	for i := 0; i < 3; i++ {
		s := fromPeer(false, 0, 5001, 1, tcpACK)
		s.win = uint16(60000 + i) // window update: not a duplicate ACK
		runProg(t, objs.XdpRxTcpMixed, buildSeg(t, s))
	}
	if got := getFlow(t, objs, 0); got.DupAcks != 0 || got.RtxPending != 0 {
		t.Fatalf("window updates counted as dup ACKs: %d", got.DupAcks)
	}
	for i := 0; i < 3; i++ {
		s := fromPeer(false, 0, 5001, 1, tcpACK)
		s.win = 60002
		runProg(t, objs.XdpRxTcpMixed, buildSeg(t, s))
	}
	if got := getFlow(t, objs, 0); got.RtxPending != 1 {
		t.Fatalf("3 dup ACKs did not trigger fast retransmit (dup=%d)", got.DupAcks)
	}
}

func TestTcpRxFinMustBeInSequence(t *testing.T) {
	objs := loadTCPObjs(t)
	setupClient(t, objs, clientOpts{}, established(0))
	ret, out := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 6000, 1, tcpFIN|tcpACK)))
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	if d := decode(t, out); d.tcp.Ack != 5001 {
		t.Fatalf("out-of-sequence FIN acked: ack %d", d.tcp.Ack)
	}
	if got := getFlow(t, objs, 0); got.PeerFin != 0 || got.RcvNxt != 5001 {
		t.Fatalf("out-of-sequence FIN accepted: %+v", got)
	}
}

func TestTcpRxRstSeqCheck(t *testing.T) {
	objs := loadTCPObjs(t)
	setupClient(t, objs, clientOpts{}, established(1000))
	// RST off rcv_nxt: challenge ACK, flow stays established.
	ret, out := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 9999, 0, tcpRST)))
	if ret != xdpTx {
		t.Fatalf("RST off rcv_nxt: ret %d", ret)
	}
	if d := decode(t, out); tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != 1001 || d.tcp.Ack != 5001 {
		t.Fatalf("challenge ACK: flags %#x seq %d ack %d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
	}
	if f := getFlow(t, objs, 0); f.State != tfEstablished {
		t.Fatalf("state %d after an RST off rcv_nxt", f.State)
	}
	if st := clientStats(t, objs); st.ChallengeAcks != 1 {
		t.Fatalf("challenge_acks = %d", st.ChallengeAcks)
	}
	// RST at rcv_nxt: flow failed.
	runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 5001, 0, tcpRST)))
	if f := getFlow(t, objs, 0); f.State != tfFailed {
		t.Fatalf("state %d after an RST at rcv_nxt, want failed", f.State)
	}
}

func TestTcpRxOldAckDoesNotShrinkWindow(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(1000)
	f.SndNxt, f.SndMax = 3001, 3001
	f.SndWnd = 0
	setupClient(t, objs, clientOpts{}, f)
	ack := fromPeer(false, 0, 5001, 2001, tcpACK)
	ack.win = 40000
	runProg(t, objs.XdpRxTcpMixed, buildSeg(t, ack))
	// A reordered older ACK with a closed window arrives afterwards.
	old := fromPeer(false, 0, 5001, 1001, tcpACK)
	old.win = 0
	runProg(t, objs.XdpRxTcpMixed, buildSeg(t, old))
	beyond := fromPeer(false, 0, 5001, 9001, tcpACK)
	beyond.win = 0
	runProg(t, objs.XdpRxTcpMixed, buildSeg(t, beyond))
	if got := getFlow(t, objs, 0); got.SndUna != 2001 || got.SndWnd != 40000 {
		t.Fatalf("snd_una %d snd_wnd %d, want 2001 / 40000", got.SndUna, got.SndWnd)
	}
}

// pinCPU keeps the calling goroutine on one CPU so that consecutive test runs
// share the per-CPU TX cursor and ID counter.
func pinCPU(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	var old, set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &old); err != nil {
		t.Fatalf("sched_getaffinity: %v", err)
	}
	for cpu := 0; cpu < len(old)*64; cpu++ {
		if old.IsSet(cpu) {
			set.Set(cpu)
			break
		}
	}
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Fatalf("sched_setaffinity: %v", err)
	}
	t.Cleanup(func() { _ = unix.SchedSetaffinity(0, &old) })
}

func TestTcpTxIPID(t *testing.T) {
	pinCPU(t)
	for _, shared := range []bool{false, true} {
		objs := loadTCPObjs(t)
		a, b := established(1000), established(2000)
		a.IpId, b.IpId = 100, 500
		frame := setupClient(t, objs, clientOpts{sharedID: shared}, a, b)
		// The TX cursor alternates the two flows: a, b, a, b.
		var ids, ports [4]uint16
		for i := range ids {
			ret, out := txOnce(t, objs, frame)
			if ret != xdpTx {
				t.Fatalf("shared=%v frame %d: ret %d", shared, i, ret)
			}
			d := decode(t, out)
			ids[i], ports[i] = d.ip4.Id, uint16(d.tcp.SrcPort)
		}
		if ports[0] != ports[2] || ports[1] != ports[3] || ports[0] == ports[1] {
			t.Fatalf("shared=%v: flows not alternating: ports %v", shared, ports)
		}
		if !shared {
			// Per connection, like Linux: each flow's IDs are consecutive.
			if ids[2] != ids[0]+1 || ids[3] != ids[1]+1 || (ids[0] != 100 && ids[0] != 500) {
				t.Fatalf("per-flow IDs: %v", ids)
			}
		} else if ids[1] != ids[0]+1 || ids[2] != ids[1]+1 || ids[3] != ids[2]+1 {
			// One counter per CPU across all flows.
			t.Fatalf("shared IDs: %v", ids)
		}
	}
}

func TestTcpTxSmallAndClosedWindow(t *testing.T) {
	// Window below one segment, nothing in flight: send what fits.
	objs := loadTCPObjs(t)
	f := established(1000)
	f.SndWnd = 300
	frame := setupClient(t, objs, clientOpts{}, f)
	ret, out := txOnce(t, objs, frame)
	if d := decode(t, out); ret != xdpTx || len(d.tcp.Payload) != 300 || d.tcp.Seq != 1001 {
		t.Fatalf("small window: ret %d len %d", ret, len(d.tcp.Payload))
	}
	// Closed window, nothing in flight: a window probe with an old seq once
	// the RTO has passed (LastSendNs = 0 with a 1us RTO).
	objs = loadTCPObjs(t)
	f = established(1000)
	f.SndWnd = 0
	frame = setupClient(t, objs, clientOpts{rtoNs: 1000}, f)
	ret, out = txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("closed window: ret %d", ret)
	}
	if d := decode(t, out); tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != 1000 || len(d.tcp.Payload) != 0 {
		t.Fatalf("window probe: flags %#x seq %d len %d", tcpFlags(d.tcp), d.tcp.Seq, len(d.tcp.Payload))
	}
	if st := clientStats(t, objs); st.WindowProbes != 1 {
		t.Fatalf("window_probes = %d", st.WindowProbes)
	}
	if got := getFlow(t, objs, 0); got.SndNxt != 1001 || got.State != tfEstablished {
		t.Fatalf("probe moved the flow: %+v", got)
	}
}

func TestTcpRxFailedFlowIsReset(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.State = tfFailed
	setupClient(t, objs, clientOpts{}, f)
	ret, out := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 5001, 777, tcpACK)))
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	if d := decode(t, out); tcpFlags(d.tcp) != tcpRST || d.tcp.Seq != 777 {
		t.Fatalf("got flags %#x seq %d", tcpFlags(d.tcp), d.tcp.Seq)
	}
}

func TestTcpRxPassesForeignTraffic(t *testing.T) {
	ip6ext := func(t *testing.T) []byte {
		b := buildSeg(t, fromPeer(true, 0, 1, 1, tcpACK))
		b[14+6] = 0 // next header: hop-by-hop instead of TCP
		return b
	}
	cases := []struct {
		name string
		v6   bool
		vlan uint16
		pkt  func(t *testing.T) []byte
	}{
		{"other source port", false, 0, func(t *testing.T) []byte {
			s := fromPeer(false, 0, 1, 1, tcpACK)
			s.sport = 22
			return buildSeg(t, s)
		}},
		{"port below range", false, 0, func(t *testing.T) []byte {
			s := fromPeer(false, 0, 1, 1, tcpACK)
			s.dport = testPortBase - 1
			return buildSeg(t, s)
		}},
		{"port above range", false, 0, func(t *testing.T) []byte { return buildSeg(t, fromPeer(false, 1, 1, 1, tcpACK)) }},
		{"other peer address", false, 0, func(t *testing.T) []byte {
			s := fromPeer(false, 0, 1, 1, tcpACK)
			s.src = net.IP{192, 168, 110, 99}
			return buildSeg(t, s)
		}},
		{"udp", false, 0, func(t *testing.T) []byte {
			s := fromPeer(false, 0, 0, 0, 0)
			s.udp = true
			return buildSeg(t, s)
		}},
		{"ipv4 while ipv6 configured", true, 0, func(t *testing.T) []byte { return buildSeg(t, fromPeer(false, 0, 1, 1, tcpACK)) }},
		{"ipv6 extension header", true, 0, ip6ext},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			objs := loadTCPObjs(t)
			setupClient(t, objs, clientOpts{v6: tc.v6, vlan: tc.vlan}, established(0))
			in := tc.pkt(t)
			ret, out := runProg(t, objs.XdpRxTcpMixed, in)
			if ret != xdpPass {
				t.Fatalf("ret = %d, want XDP_PASS", ret)
			}
			if !bytes.Equal(out[:len(in)], in) {
				t.Fatal("passed frame was modified")
			}
		})
	}
}

// Mixed RX matches the inner TCP tuple even if VLAN tags differ or were stripped.
func TestTcpRxMixedMatchesAcrossVLANStyles(t *testing.T) {
	for _, vlan := range []uint16{0, testVlanID} {
		objs := loadTCPObjs(t)
		setupClient(t, objs, clientOpts{vlan: vlan}, established(0))
		for _, received := range []uint16{0, testVlanID, testVlanID + 1} {
			s := fromPeer(false, 0, 5001, 1, tcpACK)
			s.vlan = received
			if ret, _ := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, s)); ret != xdpDrop {
				t.Fatalf("configured VLAN %d, received %d: ret=%d, want DROP (consumed ACK)", vlan, received, ret)
			}
		}
		if f := getFlow(t, objs, 0); f.RxPkts != 3 || f.State != tfEstablished {
			t.Fatalf("VLAN %d: tuple not matched: %+v", vlan, f)
		}
	}
}

// txOnce runs xdp_tx_tcp_mixed once (non-live) on the template frame.
func txOnce(t *testing.T, objs *BpfObjects, frame []byte) (uint32, []byte) {
	t.Helper()
	return runProg(t, objs.XdpTxTcpMixed, frame)
}

func TestTcpTxFinAfterMoreThan4GiB(t *testing.T) {
	objs := loadTCPObjs(t)
	const target = 5 << 30
	f := established(0xFFFFFF00)
	f.BytesTarget, f.BytesAcked = target, target
	end := f.Iss + 1 + uint32(target%(1<<32))
	f.SndUna, f.SndNxt, f.SndMax = end, end, end
	frame := setupClient(t, objs, clientOpts{}, f)
	ret, out := txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	d := decode(t, out)
	if tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != end || len(d.tcp.Payload) != 0 {
		t.Fatalf("want FIN at %d, got flags %#x seq %d len %d", end, tcpFlags(d.tcp), d.tcp.Seq, len(d.tcp.Payload))
	}
	if got := getFlow(t, objs, 0); got.State != tfFinWait1 || got.SndMax != end+1 {
		t.Fatalf("flow = state %d snd_max %d", got.State, got.SndMax)
	}
}

func TestTcpTxUsesPeerMSSAndPushesWhenWindowFull(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.Mss = 500 // peer advertised less than our 1000
	frame := setupClient(t, objs, clientOpts{window: 3}, f)
	for i := 0; i < 3; i++ {
		ret, out := txOnce(t, objs, frame)
		if ret != xdpTx {
			t.Fatalf("segment %d: ret = %d", i, ret)
		}
		d := decode(t, out)
		if len(d.tcp.Payload) != 500 {
			t.Fatalf("segment %d: payload %d, want peer MSS 500", i, len(d.tcp.Payload))
		}
		wantPSH := i == 2 // the third segment fills the 3-segment window
		if d.tcp.PSH != wantPSH {
			t.Fatalf("segment %d: PSH = %v, want %v", i, d.tcp.PSH, wantPSH)
		}
	}
	if ret, _ := txOnce(t, objs, frame); ret != xdpDrop {
		t.Fatalf("window full: ret = %d, want XDP_DROP", ret)
	}
}

func TestTcpTxResendsGoBackNRegionWhileDraining(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.SndUna, f.SndNxt, f.SndMax = 1, 1+1000, 1+5000
	frame := setupClient(t, objs, clientOpts{drain: true}, f)
	ret, out := txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("ret = %d, want the go-back-N region to be sent while draining", ret)
	}
	if d := decode(t, out); d.tcp.Seq != 1001 || len(d.tcp.Payload) != 1000 {
		t.Fatalf("seq %d len %d", d.tcp.Seq, len(d.tcp.Payload))
	}
	if s := clientStats(t, objs); s.RtxSegs != 1 {
		t.Fatalf("rtx_segs = %d, want 1", s.RtxSegs)
	}
}

func TestTcpTxAbortResets(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.SndUna, f.SndNxt, f.SndMax = 1, 1001, 3001
	frame := setupClient(t, objs, clientOpts{abort: true}, f)
	ret, out := txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	d := decode(t, out)
	if tcpFlags(d.tcp) != tcpRST|tcpACK || d.tcp.Seq != 3001 || d.tcp.Ack != 5001 {
		t.Fatalf("want RST|ACK seq=snd_max, got flags %#x seq %d ack %d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
	}
	if s := clientStats(t, objs); s.Aborted != 1 || s.FailedEst != 1 || s.RstSent != 1 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestTcpTxGivesUpAfterDataRetries(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.SndUna, f.SndNxt, f.SndMax = 1, 1001, 1001
	f.RtxRetries = 2
	frame := setupClient(t, objs, clientOpts{rtoNs: 1000, maxData: 2}, f) // LastSendNs = 0: RTO expired
	ret, out := txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	if d := decode(t, out); !d.tcp.RST {
		t.Fatalf("want RST after max data retries, got flags %#x", tcpFlags(d.tcp))
	}
	if s := clientStats(t, objs); s.RtxGiveups != 1 {
		t.Fatalf("rtx_giveups = %d", s.RtxGiveups)
	}
}

func TestTcpTxFinWait2Probe(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.State = tfFinWait2
	f.SndUna, f.SndNxt, f.SndMax = 101, 101, 101
	frame := setupClient(t, objs, clientOpts{rtoNs: 1000}, f)
	ret, out := txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	d := decode(t, out)
	if tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != 101 || d.tcp.Ack != 5001 {
		t.Fatalf("probe flags %#x seq %d ack %d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
	}
	if got := getFlow(t, objs, 0); got.FinRetries != 1 {
		t.Fatalf("fin_retries = %d", got.FinRetries)
	}
}

func TestTcpTxImmediateSynResendAfterStaleReset(t *testing.T) {
	objs := loadTCPObjs(t)
	f := synSent(1000)
	f.SynRst = 1
	f.LastSendNs = monoNow(t) // just sent: the normal backoff would not fire
	frame := setupClient(t, objs, clientOpts{}, f)
	ret, out := txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("ret = %d, want an immediate SYN", ret)
	}
	if d := decode(t, out); tcpFlags(d.tcp) != tcpSYN || d.tcp.Seq != 1000 {
		t.Fatalf("flags %#x seq %d", tcpFlags(d.tcp), d.tcp.Seq)
	}
	got := getFlow(t, objs, 0)
	if got.SynRst != 2 || got.SynRetries != 0 {
		t.Fatalf("syn_rst %d syn_retries %d, want 2 / 0 (resend once, no retry consumed)", got.SynRst, got.SynRetries)
	}
	// Used: no second immediate resend.
	got.LastSendNs = monoNow(t)
	k := uint32(0)
	if err := objs.TcpFlowMap.Put(&k, &got); err != nil {
		t.Fatal(err)
	}
	if ret, _ := txOnce(t, objs, frame); ret != xdpDrop {
		t.Fatalf("second immediate resend: ret %d", ret)
	}
}

func TestTcpRxFinWait1Close(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.State = tfFinWait1
	f.SndUna, f.SndNxt, f.SndMax = 1+3000, 1+3001, 1+3001 // FIN at seq 3001
	f.BytesAcked = 3000
	setupClient(t, objs, clientOpts{}, f)
	// ACK of the FIN together with the peer's FIN: DONE, FIN not counted as data.
	ret, out := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 5001, 1+3001, tcpFIN|tcpACK)))
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	if d := decode(t, out); tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 5002 || d.tcp.Seq != 1+3001 {
		t.Fatalf("final ACK flags %#x seq %d ack %d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
	}
	got := getFlow(t, objs, 0)
	if got.State != tfDone || got.BytesAcked != 3000 {
		t.Fatalf("state %d bytes_acked %d, want DONE / 3000", got.State, got.BytesAcked)
	}
}

func TestTcpRxEstablishedReAcksRetransmittedSynAck(t *testing.T) {
	objs := loadTCPObjs(t)
	setupClient(t, objs, clientOpts{}, established(1000))
	ret, out := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 5000, 1001, tcpSYN|tcpACK)))
	if ret != xdpTx {
		t.Fatalf("ret = %d, want the handshake ACK again", ret)
	}
	if d := decode(t, out); tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 5001 {
		t.Fatalf("flags %#x ack %d", tcpFlags(d.tcp), d.tcp.Ack)
	}
}

func TestTcpTxFinWait2TimesOut(t *testing.T) {
	objs := loadTCPObjs(t)
	f := established(0)
	f.State = tfFinWait2
	f.SndUna, f.SndNxt, f.SndMax = 101, 101, 101
	f.FinRetries = 6
	frame := setupClient(t, objs, clientOpts{rtoNs: 1000}, f)
	ret, out := txOnce(t, objs, frame)
	if ret != xdpTx {
		t.Fatalf("ret = %d", ret)
	}
	if d := decode(t, out); tcpFlags(d.tcp) != tcpRST|tcpACK || d.tcp.Seq != 101 {
		t.Fatalf("flags %#x seq %d", tcpFlags(d.tcp), d.tcp.Seq)
	}
	if got := getFlow(t, objs, 0); got.State != tfFailed {
		t.Fatalf("state %d, want FAILED", got.State)
	}
}

// ---------------------------------------------------------------------------
// responder (xdp_rx_tcp_server)
// ---------------------------------------------------------------------------

func setupServerPorts(t *testing.T, objs *BpfObjects, v6 bool, ackEvery uint8, anyAddr bool, ports ...uint16) {
	t.Helper()
	cfg := BpfTcpSrvCfg{IpVersion: 4, AckEvery: ackEvery, Mss: 1448, ListenIp: ipWords(ipB4)}
	if v6 {
		cfg.IpVersion = 6
		cfg.ListenIp = ipWords(ipB6)
	}
	if anyAddr {
		cfg.AnyAddr = 1
	}
	for _, p := range ports {
		cfg.ListenPorts[p>>5] |= 1 << (p & 31)
	}
	zero := uint32(0)
	if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
		t.Fatal(err)
	}
}

func setupServer(t *testing.T, objs *BpfObjects, v6 bool, ackEvery uint8, anyAddr bool) {
	t.Helper()
	setupServerPorts(t, objs, v6, ackEvery, anyAddr, testDstPort)
}

// toServer builds a segment from the client (A, port 10000) to the responder (B:5201).
func toServer(v6 bool, seq, ack uint32, flags uint8, payload int) seg {
	s := seg{v6: v6, srcMAC: macA, dstMAC: macB, src: ipA4, dst: ipB4, sport: testPortBase, dport: testDstPort,
		seq: seq, ack: ack, flags: flags, win: 65535, payloadLen: payload}
	if v6 {
		s.src, s.dst = ipA6, ipB6
	}
	return s
}

func srvKeyPort(v6 bool, localPort uint16) BpfTcpSrvKey {
	k := BpfTcpSrvKey{Addr: ipWords(ipA4), Local: ipWords(ipB4), Port: testPortBase, LocalPort: localPort}
	if v6 {
		k.Addr = ipWords(ipA6)
		k.Local = ipWords(ipB6)
	}
	return k
}

func srvKey(v6 bool) BpfTcpSrvKey {
	return srvKeyPort(v6, testDstPort)
}

func srvStats(t *testing.T, objs *BpfObjects) BpfTcpSrvStats {
	t.Helper()
	n, _ := ebpf.PossibleCPU()
	recs := make([]BpfTcpSrvStats, n)
	zero := uint32(0)
	if err := objs.TcpSrvStatsMap.Lookup(&zero, &recs); err != nil {
		t.Fatal(err)
	}
	var s BpfTcpSrvStats
	sv := reflect.ValueOf(&s).Elem()
	for _, r := range recs {
		rv := reflect.ValueOf(r)
		for i := 0; i < sv.NumField(); i++ {
			if f := sv.Field(i); f.CanSet() && f.Kind() == reflect.Uint64 {
				f.SetUint(f.Uint() + rv.Field(i).Uint())
			}
		}
	}
	return s
}

func srvFlow(t *testing.T, objs *BpfObjects, v6 bool) (BpfTcpSrvFlow, bool) {
	t.Helper()
	k := srvKey(v6)
	var f BpfTcpSrvFlow
	if err := objs.TcpSrvFlowMap.Lookup(&k, &f); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return f, false
		}
		t.Fatal(err)
	}
	return f, true
}

func srvRun(t *testing.T, objs *BpfObjects, s seg) (uint32, decoded) {
	t.Helper()
	ret, out := runProg(t, objs.XdpRxTcpServer, buildSeg(t, s))
	if ret != xdpTx {
		return ret, decoded{}
	}
	return ret, decode(t, out)
}

// handshake runs SYN / SYN-ACK / ACK and returns the responder's ISN.
func handshake(t *testing.T, objs *BpfObjects, v6 bool) uint32 {
	t.Helper()
	syn := toServer(v6, 100, 0, tcpSYN, 0)
	syn.opts = []layers.TCPOption{{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}}}
	ret, d := srvRun(t, objs, syn)
	if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 101 {
		t.Fatalf("SYN: ret %d", ret)
	}
	iss := d.tcp.Seq
	if ret, _ := srvRun(t, objs, toServer(v6, 101, iss+1, tcpACK, 0)); ret != xdpDrop {
		t.Fatalf("handshake ACK: ret %d, want XDP_DROP", ret)
	}
	return iss
}

func TestTcpServerSynAckOptions(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		objs := sharedTCPServerObjs(t)
		setupServer(t, objs, v6, 1, false)
		syn := toServer(v6, 100, 0, tcpSYN, 0)
		syn.opts = []layers.TCPOption{
			{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
			{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{9}},
		}
		ret, d := srvRun(t, objs, syn)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 101 {
			t.Fatalf("v6=%v: ret %d", v6, ret)
		}
		var mss uint16
		var ws = -1
		for _, o := range d.tcp.Options {
			switch o.OptionType {
			case layers.TCPOptionKindMSS:
				mss = binary.BigEndian.Uint16(o.OptionData)
			case layers.TCPOptionKindWindowScale:
				ws = int(o.OptionData[0])
			}
		}
		if mss != 1448 || ws != 7 {
			t.Fatalf("v6=%v: SYN-ACK options mss=%d ws=%d", v6, mss, ws)
		}
		if f, ok := srvFlow(t, objs, v6); !ok || f.State != tsSynRcvd || f.RcvNxt != 101 {
			t.Fatalf("v6=%v: flow %+v ok=%v", v6, f, ok)
		}
	}
	// No window scale offered: none returned.
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	_, d := srvRun(t, objs, toServer(false, 100, 0, tcpSYN, 0))
	for _, o := range d.tcp.Options {
		if o.OptionType == layers.TCPOptionKindWindowScale {
			t.Fatal("window scale returned although the client did not offer it")
		}
	}
}

func TestTcpServerRetransmittedSynRefreshesAge(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	_, d1 := srvRun(t, objs, toServer(false, 100, 0, tcpSYN, 0))
	f, _ := srvFlow(t, objs, false)
	f.LastNs = 1
	k := srvKey(false)
	if err := objs.TcpSrvFlowMap.Put(&k, &f); err != nil {
		t.Fatal(err)
	}
	_, d2 := srvRun(t, objs, toServer(false, 100, 0, tcpSYN, 0))
	if d2.tcp.Seq != d1.tcp.Seq {
		t.Fatal("retransmitted SYN got a different ISN")
	}
	if f, _ := srvFlow(t, objs, false); f.LastNs <= 1 {
		t.Fatal("retransmitted SYN did not refresh last_ns")
	}
}

func TestTcpServerDataAckEvery(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 2, false)
	iss := handshake(t, objs, false)
	// 1st in-order segment: held back (ack every 2)
	if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK, 1000)); ret != xdpDrop {
		t.Fatalf("1st segment: ret %d, want XDP_DROP", ret)
	}
	// 2nd: acked
	ret, d := srvRun(t, objs, toServer(false, 1101, iss+1, tcpACK, 1000))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 2101 || d.tcp.Seq != iss+1 {
		t.Fatalf("2nd segment: ret %d", ret)
	}
	// PSH: acked immediately
	if ret, d := srvRun(t, objs, toServer(false, 2101, iss+1, tcpACK|tcpPSH, 10)); ret != xdpTx || d.tcp.Ack != 2111 {
		t.Fatalf("PSH segment: ret %d", ret)
	}
	// Out of order (hole): duplicate ACK at rcv_nxt
	if ret, d := srvRun(t, objs, toServer(false, 9999, iss+1, tcpACK, 100)); ret != xdpTx || d.tcp.Ack != 2111 {
		t.Fatalf("out-of-order: ret %d", ret)
	}
	if f, _ := srvFlow(t, objs, false); f.BytesRcvd != 2010 {
		t.Fatalf("bytes_rcvd = %d", f.BytesRcvd)
	}
}

func TestTcpServerClose(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, true, 1, false)
	iss := handshake(t, objs, true)
	ret, d := srvRun(t, objs, toServer(true, 101, iss+1, tcpFIN|tcpACK, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 102 {
		t.Fatalf("FIN: ret %d", ret)
	}
	// FIN_WAIT_2 probe (ACK not covering our FIN): FIN+ACK is resent.
	ret, d = srvRun(t, objs, toServer(true, 102, iss+1, tcpACK, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+1 {
		t.Fatalf("probe: ret %d", ret)
	}
	// The peer retransmits its FIN (our FIN+ACK lost): FIN+ACK again.
	ret, d = srvRun(t, objs, toServer(true, 101, iss+1, tcpFIN|tcpACK, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 102 {
		t.Fatalf("FIN retransmit: ret %d", ret)
	}
	// Final ACK: entry removed.
	if ret, _ := srvRun(t, objs, toServer(true, 102, iss+2, tcpACK, 0)); ret != xdpDrop {
		t.Fatalf("final ACK: ret %d", ret)
	}
	if _, ok := srvFlow(t, objs, true); ok {
		t.Fatal("entry not removed after the final ACK")
	}
	if st := srvStats(t, objs); st.Closed != 1 {
		t.Fatalf("closed = %d, want 1", st.Closed)
	}
}

func TestTcpServerResets(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	// stray ACK: <SEQ=SEG.ACK><CTL=RST>
	ret, d := srvRun(t, objs, toServer(false, 500, 777, tcpACK, 10))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpRST || d.tcp.Seq != 777 {
		t.Fatalf("stray ACK: ret %d", ret)
	}
	// stray segment without ACK: <SEQ=0><ACK=SEG.SEQ+SEG.LEN+FIN><CTL=RST,ACK>
	ret, d = srvRun(t, objs, toServer(false, 500, 0, tcpFIN, 10))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpRST|tcpACK || d.tcp.Seq != 0 || d.tcp.Ack != 511 {
		t.Fatalf("stray no-ACK: ret %d flags %#x ack %d", ret, tcpFlags(d.tcp), d.tcp.Ack)
	}
	// RST is never answered
	if ret, _ := srvRun(t, objs, toServer(false, 500, 0, tcpRST, 0)); ret != xdpDrop {
		t.Fatalf("RST answered: ret %d", ret)
	}
	// SYN_RCVD with a wrong ACK: RST
	srvRun(t, objs, toServer(false, 100, 0, tcpSYN, 0))
	ret, d = srvRun(t, objs, toServer(false, 101, 12345, tcpACK, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpRST || d.tcp.Seq != 12345 {
		t.Fatalf("SYN_RCVD bad ACK: ret %d", ret)
	}
}

func TestTcpServerTrimsPartialOverlap(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	iss := handshake(t, objs, false)
	if ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK, 1000)); ret != xdpTx || d.tcp.Ack != 1101 {
		t.Fatalf("1st segment: ret %d", ret)
	}
	// Repacketized retransmission: 601..1601, of which 1101..1601 is new.
	if ret, d := srvRun(t, objs, toServer(false, 601, iss+1, tcpACK, 1000)); ret != xdpTx || d.tcp.Ack != 1601 {
		t.Fatalf("overlapping segment: ret %d ack %d, want 1601", ret, d.tcp.Ack)
	}
	if f, _ := srvFlow(t, objs, false); f.BytesRcvd != 1500 {
		t.Fatalf("bytes_rcvd = %d, want 1500", f.BytesRcvd)
	}
	// Fully duplicate data with a FIN at rcv_nxt: the FIN is accepted.
	ret, d := srvRun(t, objs, toServer(false, 1101, iss+1, tcpFIN|tcpACK, 500))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Ack != 1602 {
		t.Fatalf("duplicate data + FIN: ret %d flags %#x ack %d", ret, tcpFlags(d.tcp), d.tcp.Ack)
	}
	if f, _ := srvFlow(t, objs, false); f.BytesRcvd != 1500 {
		t.Fatalf("bytes_rcvd = %d after duplicate, want 1500", f.BytesRcvd)
	}
}

func TestTcpServerDropsBadLength(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		objs := sharedTCPServerObjs(t)
		setupServer(t, objs, v6, 1, false)
		iss := handshake(t, objs, v6)
		// Header-only frame whose IP header claims 1000 bytes of payload.
		frame := buildSeg(t, toServer(v6, 101, iss+1, tcpACK, 0))
		if v6 {
			binary.BigEndian.PutUint16(frame[14+4:], 20+1000)
		} else {
			binary.BigEndian.PutUint16(frame[14+2:], 20+20+1000)
		}
		if ret, _ := runProg(t, objs.XdpRxTcpServer, frame); ret != xdpDrop {
			t.Fatalf("v6=%v: truncated segment: ret %d, want XDP_DROP", v6, ret)
		}
		if f, _ := srvFlow(t, objs, v6); f.BytesRcvd != 0 || f.RcvNxt != 101 {
			t.Fatalf("v6=%v: truncated segment changed the flow: %+v", v6, f)
		}
		if st := srvStats(t, objs); st.BadLen != 1 {
			t.Fatalf("v6=%v: bad_len = %d", v6, st.BadLen)
		}
	}
}

func TestTcpServerKeysOnLocalAddress(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, true) // wildcard listen address
	iss := handshake(t, objs, false)
	// Same peer address and port, another local address: a separate flow.
	syn := toServer(false, 5000, 0, tcpSYN, 0)
	syn.dst = net.IP{192, 168, 110, 3}
	if ret, d := srvRun(t, objs, syn); ret != xdpTx || d.tcp.Ack != 5001 {
		t.Fatalf("second SYN: ret %d", ret)
	}
	if f, ok := srvFlow(t, objs, false); !ok || f.State != tsEstablished || f.Iss != iss {
		t.Fatalf("first flow disturbed: %+v ok=%v", f, ok)
	}
	if st := srvStats(t, objs); st.RecycledEst != 0 {
		t.Fatalf("recycled_est = %d, want 0", st.RecycledEst)
	}
}

func TestTcpServerSynOnEstablishedGetsChallengeAck(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	iss := handshake(t, objs, false)
	srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 1000))
	// A delayed duplicate SYN (or a restarted peer) must not replace a live flow.
	ret, d := srvRun(t, objs, toServer(false, 9000, 0, tcpSYN, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 1101 {
		t.Fatalf("SYN on established: ret %d flags %#x seq %d ack %d, want challenge ACK", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
	}
	if f, _ := srvFlow(t, objs, false); f.State != tsEstablished || f.Iss != iss || f.BytesRcvd != 1000 {
		t.Fatalf("flow replaced: %+v", f)
	}
	if st := srvStats(t, objs); st.ChallengeAcks != 1 || st.RecycledEst != 0 {
		t.Fatalf("challenge_acks %d recycled_est %d", st.ChallengeAcks, st.RecycledEst)
	}
	// A restarted peer answers the challenge ACK with an RST at rcv_nxt:
	// the flow goes, and its retried SYN opens a new one.
	if ret, _ := srvRun(t, objs, toServer(false, 1101, 0, tcpRST, 0)); ret != xdpDrop {
		t.Fatalf("RST at rcv_nxt: ret %d", ret)
	}
	if ret, d := srvRun(t, objs, toServer(false, 9000, 0, tcpSYN, 0)); ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 9001 {
		t.Fatalf("retried SYN: ret %d", ret)
	}
}

func TestTcpServerRecyclesLastAck(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	iss := handshake(t, objs, false)
	srvRun(t, objs, toServer(false, 101, iss+1, tcpFIN|tcpACK, 0)) // -> LAST_ACK, final ACK lost
	ret, d := srvRun(t, objs, toServer(false, 9000, 0, tcpSYN, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 9001 {
		t.Fatalf("SYN on LAST_ACK: ret %d flags %#x", ret, tcpFlags(d.tcp))
	}
	if st := srvStats(t, objs); st.RecycledEst != 1 {
		t.Fatalf("recycled_est = %d, want 1", st.RecycledEst)
	}
}

func TestTcpServerRstSeqCheck(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	iss := handshake(t, objs, false)
	// RST off rcv_nxt (stale or spoofed): challenge ACK, flow kept.
	ret, d := srvRun(t, objs, toServer(false, 5000, 0, tcpRST, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 101 {
		t.Fatalf("RST off rcv_nxt: ret %d", ret)
	}
	if _, ok := srvFlow(t, objs, false); !ok {
		t.Fatal("flow removed by an RST off rcv_nxt")
	}
	// RST at rcv_nxt: flow removed.
	if ret, _ := srvRun(t, objs, toServer(false, 101, 0, tcpRST, 0)); ret != xdpDrop {
		t.Fatalf("RST at rcv_nxt: ret %d", ret)
	}
	if _, ok := srvFlow(t, objs, false); ok {
		t.Fatal("flow kept after an RST at rcv_nxt")
	}
	if st := srvStats(t, objs); st.ResetEst != 1 {
		t.Fatalf("reset_est = %d, want 1", st.ResetEst)
	}
}

func TestTcpServerAckBeyondSndNxt(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	iss := handshake(t, objs, false)
	// Data and FIN acking a sequence number we never sent: plain ACK of the
	// current state, nothing accepted.
	for _, flags := range []uint8{tcpACK | tcpPSH, tcpFIN | tcpACK} {
		ret, d := srvRun(t, objs, toServer(false, 101, iss+2, flags, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 101 {
			t.Fatalf("flags %#x: ret %d flags %#x seq %d ack %d", flags, ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if f, _ := srvFlow(t, objs, false); f.State != tsEstablished || f.RcvNxt != 101 || f.BytesRcvd != 0 {
			t.Fatalf("flags %#x: state %d rcv_nxt %d bytes %d", flags, f.State, f.RcvNxt, f.BytesRcvd)
		}
	}
	if st := srvStats(t, objs); st.Unexpected != 2 || st.BytesRcvd != 0 {
		t.Fatalf("unexpected %d bytes %d", st.Unexpected, st.BytesRcvd)
	}
	// The same data with a valid ACK is accepted.
	if ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100)); ret != xdpTx || d.tcp.Ack != 201 {
		t.Fatalf("valid data: ret %d", ret)
	}
}

func TestTcpServerAcksKeepalive(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	iss := handshake(t, objs, false)
	// Linux keepalive: empty ACK with seq = rcv_nxt - 1.
	ret, d := srvRun(t, objs, toServer(false, 100, iss+1, tcpACK, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 101 || d.tcp.Seq != iss+1 {
		t.Fatalf("keepalive: ret %d", ret)
	}
	// An in-order pure ACK is still not answered.
	if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK, 0)); ret != xdpDrop {
		t.Fatalf("in-order ACK: ret %d, want XDP_DROP", ret)
	}
	// FIN ahead of missing data: duplicate ACK, FIN not accepted.
	ret, d = srvRun(t, objs, toServer(false, 600, iss+1, tcpFIN|tcpACK, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 101 {
		t.Fatalf("early FIN: ret %d flags %#x ack %d", ret, tcpFlags(d.tcp), d.tcp.Ack)
	}
	if f, _ := srvFlow(t, objs, false); f.State != tsEstablished {
		t.Fatalf("early FIN changed the state to %d", f.State)
	}
}

func TestTcpServerPassesFirstFragment(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	frame := buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))
	frame[14+6] |= 0x20 // MF, offset 0
	if ret, out := runProg(t, objs.XdpRxTcpServer, frame); ret != xdpPass || !bytes.Equal(out, frame) {
		t.Fatalf("first fragment: ret %d, want unchanged XDP_PASS", ret)
	}
	if _, ok := srvFlow(t, objs, false); ok {
		t.Fatal("first fragment created a flow")
	}
}

func TestTcpServerPassesForeignTraffic(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	for name, s := range map[string]seg{
		"other port": func() seg { s := toServer(false, 1, 0, tcpSYN, 0); s.dport = 22; return s }(),
		"other address": func() seg {
			s := toServer(false, 1, 0, tcpSYN, 0)
			s.dst = net.IP{192, 168, 110, 77}
			return s
		}(),
		"ipv6 while ipv4 configured": toServer(true, 1, 0, tcpSYN, 0),
	} {
		in := buildSeg(t, s)
		ret, out := runProg(t, objs.XdpRxTcpServer, in)
		if ret != xdpPass || !bytes.Equal(out[:len(in)], in) {
			t.Fatalf("%s: ret %d (want XDP_PASS, unmodified)", name, ret)
		}
	}
	// any_addr accepts another destination address of the family
	setupServer(t, objs, false, 1, true)
	s := toServer(false, 1, 0, tcpSYN, 0)
	s.dst = net.IP{192, 168, 110, 77}
	if ret, _ := srvRun(t, objs, s); ret != xdpTx {
		t.Fatalf("any_addr: ret %d", ret)
	}
}

func TestTcpServerTrylockDropsBusyFlow(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	iss := handshake(t, objs, false)

	// Hold the per-flow lock externally to simulate another RX queue owning the entry.
	f, ok := srvFlow(t, objs, false)
	if !ok || f.Busy != 0 {
		t.Fatalf("after handshake: ok=%v busy=%d, want ok=true busy=0", ok, f.Busy)
	}
	f.Busy = 1
	f.LastNs = 42
	k := srvKey(false)
	if err := objs.TcpSrvFlowMap.Put(&k, &f); err != nil {
		t.Fatal(err)
	}

	// Only an RST can be handed to the owner.
	for _, s := range []seg{
		toServer(false, 101, iss+1, tcpACK|tcpPSH, 500),
		toServer(false, 9000, 0, tcpSYN, 0),
		toServer(false, 101, iss+1, tcpFIN|tcpACK, 0),
	} {
		if ret, _ := srvRun(t, objs, s); ret != xdpDrop {
			t.Fatalf("busy flow flags %#x: ret %d, want XDP_DROP", s.flags, ret)
		}
	}
	if st := srvStats(t, objs); st.BusyDrops != 3 || st.BytesRcvd != 0 || st.ResetEst != 0 {
		t.Fatalf("busy stats: %+v, want busy_drops=3 bytes=0 reset_est=0", st)
	}
	got, ok := srvFlow(t, objs, false)
	if !ok || got.Busy != 1 || got.State != tsEstablished || got.BytesRcvd != 0 || got.LastNs != 42 {
		t.Fatalf("busy flow mutated: ok=%v %+v", ok, got)
	}

	// Release lock: normal data now succeeds and leaves busy=0.
	got.Busy = 0
	if err := objs.TcpSrvFlowMap.Put(&k, &got); err != nil {
		t.Fatal(err)
	}
	if ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 500)); ret != xdpTx || d.tcp.Ack != 601 {
		t.Fatalf("after unlock: ret %d ack %d", ret, d.tcp.Ack)
	}
	got, ok = srvFlow(t, objs, false)
	if !ok || got.Busy != 0 || got.BytesRcvd != 500 {
		t.Fatalf("after unlocked data: ok=%v %+v", ok, got)
	}
}

func TestTcpServerInPlaceRecycleResetsFieldsAndUnlocks(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 4, false)
	iss := handshake(t, objs, false) // handshake offers WindowScale, so WscaleOk == 1
	// Accumulate received bytes before entering LAST_ACK.
	if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK, 1000)); ret != xdpDrop {
		t.Fatalf("data: ret %d", ret)
	}
	if ret, d := srvRun(t, objs, toServer(false, 1101, iss+1, tcpFIN|tcpACK, 0)); ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK {
		t.Fatalf("FIN: ret %d", ret)
	}
	// Seed a non-zero UnackedSegs and old LastNs to verify in-place recycle clears every field.
	k := srvKey(false)
	stale, ok := srvFlow(t, objs, false)
	if !ok {
		t.Fatal("expected LAST_ACK entry")
	}
	stale.UnackedSegs = 3
	stale.LastNs = 1
	if err := objs.TcpSrvFlowMap.Put(&k, &stale); err != nil {
		t.Fatal(err)
	}
	// Recycle in place with a new SYN without WindowScale.
	ret, d := srvRun(t, objs, toServer(false, 9000, 0, tcpSYN, 0))
	if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 9001 {
		t.Fatalf("recycle SYN: ret %d flags %#x ack %d", ret, tcpFlags(d.tcp), d.tcp.Ack)
	}
	newISS := d.tcp.Seq
	f, ok := srvFlow(t, objs, false)
	if !ok || f.Busy != 0 || f.State != tsSynRcvd || f.WscaleOk != 0 || f.UnackedSegs != 0 ||
		f.Iss != newISS || f.SndNxt != newISS+1 || f.RcvNxt != 9001 || f.BytesRcvd != 0 || f.LastNs <= 1 {
		t.Fatalf("after in-place recycle: ok=%v %+v (want iss=%d)", ok, f, newISS)
	}
	if st := srvStats(t, objs); st.Recycled != 1 || st.RecycledEst != 1 || st.TableFull != 0 || st.BusyDrops != 0 {
		t.Fatalf("recycle stats: %+v", st)
	}
	// Non-ACK drop path and bad-ACK RST path must also leave busy=0.
	if ret, _ := srvRun(t, objs, toServer(false, 9001, 0, 0, 0)); ret != xdpDrop {
		t.Fatalf("non-ACK: ret %d", ret)
	}
	if f, ok := srvFlow(t, objs, false); !ok || f.Busy != 0 {
		t.Fatalf("non-ACK: ok=%v busy=%d", ok, f.Busy)
	}
	if ret, d := srvRun(t, objs, toServer(false, 9001, newISS+99, tcpACK, 0)); ret != xdpTx || tcpFlags(d.tcp) != tcpRST {
		t.Fatalf("bad ACK: ret %d", ret)
	}
	if f, ok := srvFlow(t, objs, false); !ok || f.Busy != 0 {
		t.Fatalf("bad ACK: ok=%v busy=%d", ok, f.Busy)
	}
	// RST off rcv_nxt in SYN_RCVD drops and leaves busy=0.
	if ret, _ := srvRun(t, objs, toServer(false, 555, 0, tcpRST, 0)); ret != xdpDrop {
		t.Fatalf("off-rcv_nxt RST in SYN_RCVD: ret %d", ret)
	}
	if f, ok := srvFlow(t, objs, false); !ok || f.Busy != 0 {
		t.Fatalf("off-rcv_nxt RST: ok=%v busy=%d", ok, f.Busy)
	}
	// Completing the handshake on the recycled entry moves it to ESTABLISHED.
	if ret, _ := srvRun(t, objs, toServer(false, 9001, newISS+1, tcpACK, 0)); ret != xdpDrop {
		t.Fatalf("recycled handshake ACK: ret %d", ret)
	}
	if f, ok := srvFlow(t, objs, false); !ok || f.Busy != 0 || f.State != tsEstablished {
		t.Fatalf("after recycled handshake: ok=%v %+v", ok, f)
	}
}

func tsOpt(tsval, tsecr uint32) layers.TCPOption {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b[0:4], tsval)
	binary.BigEndian.PutUint32(b[4:8], tsecr)
	return layers.TCPOption{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: b}
}

func findTSOpt(tcp *layers.TCP) (tsval, tsecr uint32, ok bool) {
	for _, o := range tcp.Options {
		if o.OptionType == layers.TCPOptionKindTimestamps && len(o.OptionData) == 8 {
			return binary.BigEndian.Uint32(o.OptionData[0:4]), binary.BigEndian.Uint32(o.OptionData[4:8]), true
		}
	}
	return 0, 0, false
}

func TestTcpServerMultiPortIsolation(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServerPorts(t, objs, false, 1, false, 1, 31, 32, 80, 443, 5201, 65535)

	// Unlisted ports (including bitmap word boundaries 30, 33, 65534) pass untouched.
	for _, p := range []uint16{30, 33, 81, 65534} {
		foreign := toServer(false, 100, 0, tcpSYN, 0)
		foreign.dport = p
		if ret, _ := runProg(t, objs.XdpRxTcpServer, buildSeg(t, foreign)); ret != xdpPass {
			t.Fatalf("unlisted port %d: ret %d, want XDP_PASS", p, ret)
		}
	}
	// Listed bitmap boundary ports (1, 31, 32, 65535) all answer SYN-ACK.
	for _, p := range []uint16{1, 31, 32, 65535} {
		syn := toServer(false, 100, 0, tcpSYN, 0)
		syn.dport = p
		if ret, d := srvRun(t, objs, syn); ret != xdpTx || uint16(d.tcp.SrcPort) != p {
			t.Fatalf("boundary port %d SYN: ret %d srcport %d", p, ret, d.tcp.SrcPort)
		}
	}

	// Open two concurrent connections from the same client (ip, sport) to ports 80 and 443.
	openOn := func(dport uint16, seq uint32) uint32 {
		syn := toServer(false, seq, 0, tcpSYN, 0)
		syn.dport = dport
		ret, d := srvRun(t, objs, syn)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || uint16(d.tcp.SrcPort) != dport || d.tcp.Ack != seq+1 {
			t.Fatalf("port %d SYN: ret %d srcport %d ack %d", dport, ret, d.tcp.SrcPort, d.tcp.Ack)
		}
		ack := toServer(false, seq+1, d.tcp.Seq+1, tcpACK, 0)
		ack.dport = dport
		if ret, _ := srvRun(t, objs, ack); ret != xdpDrop {
			t.Fatalf("port %d handshake ACK: ret %d", dport, ret)
		}
		return d.tcp.Seq
	}
	iss80 := openOn(80, 1000)
	iss443 := openOn(443, 5000)

	// Send different payloads to each port and verify independent flow state.
	d80 := toServer(false, 1001, iss80+1, tcpACK|tcpPSH, 200)
	d80.dport = 80
	if ret, r := srvRun(t, objs, d80); ret != xdpTx || r.tcp.Ack != 1201 {
		t.Fatalf("port 80 data: ret %d ack %d", ret, r.tcp.Ack)
	}
	d443 := toServer(false, 5001, iss443+1, tcpACK|tcpPSH, 700)
	d443.dport = 443
	if ret, r := srvRun(t, objs, d443); ret != xdpTx || r.tcp.Ack != 5701 {
		t.Fatalf("port 443 data: ret %d ack %d", ret, r.tcp.Ack)
	}

	var f80, f443 BpfTcpSrvFlow
	k80, k443 := srvKeyPort(false, 80), srvKeyPort(false, 443)
	if err := objs.TcpSrvFlowMap.Lookup(&k80, &f80); err != nil || f80.BytesRcvd != 200 {
		t.Fatalf("port 80 flow: err=%v %+v", err, f80)
	}
	if err := objs.TcpSrvFlowMap.Lookup(&k443, &f443); err != nil || f443.BytesRcvd != 700 {
		t.Fatalf("port 443 flow: err=%v %+v", err, f443)
	}
}

func TestTcpServerTimestampsAndPAWS(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		objs := sharedTCPServerObjs(t)
		setupServer(t, objs, v6, 1, false)

		// SYN with Linux wire layout (MSS, NOP, NOP, TS, NOP, WS) -> 40B SYN-ACK echoing TSecr.
		syn := toServer(v6, 100, 0, tcpSYN, 0)
		syn.opts = []layers.TCPOption{
			{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindNop},
			tsOpt(1000, 0),
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}},
		}
		ret, d := srvRun(t, objs, syn)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.DataOffset != 10 {
			t.Fatalf("v6=%v SYN-ACK: ret %d flags %#x doff %d", v6, ret, tcpFlags(d.tcp), d.tcp.DataOffset)
		}
		synTSVal, synTSEcr, hasTS := findTSOpt(d.tcp)
		if !hasTS || synTSEcr != 1000 {
			t.Fatalf("v6=%v SYN-ACK TS: has=%v tsval=%d tsecr=%d", v6, hasTS, synTSVal, synTSEcr)
		}
		iss := d.tcp.Seq

		// Handshake ACK with TSval=1010 -> ESTABLISHED.
		hAck := toServer(v6, 101, iss+1, tcpACK, 0)
		hAck.opts = []layers.TCPOption{tsOpt(1010, synTSVal)}
		if ret, _ := srvRun(t, objs, hAck); ret != xdpDrop {
			t.Fatalf("v6=%v handshake ACK: ret %d", v6, ret)
		}

		// In-order data with TSval=1020 -> 32B ACK echoing TSecr=1020.
		data := toServer(v6, 101, iss+1, tcpACK|tcpPSH, 400)
		data.opts = []layers.TCPOption{tsOpt(1020, synTSVal)}
		ret, d = srvRun(t, objs, data)
		if ret != xdpTx || d.tcp.DataOffset != 8 || d.tcp.Ack != 501 {
			t.Fatalf("v6=%v data ACK: ret %d doff %d ack %d", v6, ret, d.tcp.DataOffset, d.tcp.Ack)
		}
		if _, tsecr, ok := findTSOpt(d.tcp); !ok || tsecr != 1020 {
			t.Fatalf("v6=%v data ACK TSecr=%d ok=%v, want 1020", v6, tsecr, ok)
		}

		// Same-ms segment (TSval == ts_recent == 1020) must be accepted (PAWS is strictly < 0).
		sameTS := toServer(v6, 501, iss+1, tcpACK|tcpPSH, 100)
		sameTS.opts = []layers.TCPOption{
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindNop},
			tsOpt(1020, synTSVal),
		}
		ret, d = srvRun(t, objs, sameTS)
		if ret != xdpTx || d.tcp.Ack != 601 {
			t.Fatalf("v6=%v same-ms TS: ret %d ack %d", v6, ret, d.tcp.Ack)
		}

		// Out-of-order hole with newer TSval=1030 must NOT advance ts_recent (RFC 7323 4.3).
		ooo := toServer(v6, 900, iss+1, tcpACK, 100)
		ooo.opts = []layers.TCPOption{tsOpt(1030, synTSVal)}
		ret, d = srvRun(t, objs, ooo)
		if ret != xdpTx || d.tcp.Ack != 601 {
			t.Fatalf("v6=%v OOO: ret %d ack %d", v6, ret, d.tcp.Ack)
		}
		if _, tsecr, ok := findTSOpt(d.tcp); !ok || tsecr != 1020 {
			t.Fatalf("v6=%v OOO advanced TSecr=%d ok=%v, want 1020", v6, tsecr, ok)
		}

		// PAWS reject: stale TSval=1015 < 1020 -> ACK current state, paws_drops++, bytes unchanged.
		stale := toServer(v6, 601, iss+1, tcpACK|tcpPSH, 200)
		stale.opts = []layers.TCPOption{tsOpt(1015, synTSVal)}
		ret, d = srvRun(t, objs, stale)
		if ret != xdpTx || d.tcp.Ack != 601 {
			t.Fatalf("v6=%v PAWS: ret %d ack %d", v6, ret, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.PawsDrops != 1 || st.BytesRcvd != 500 {
			t.Fatalf("v6=%v PAWS stats: %+v", v6, st)
		}

		// Missing negotiated timestamps must be distinguishable from PAWS and bad ACKs.
		wantStats := srvStats(t, objs)
		wantStats.TsMissing++
		noTS := toServer(v6, 601, iss+1, tcpACK|tcpPSH, 200)
		if ret, _ := srvRun(t, objs, noTS); ret != xdpDrop {
			t.Fatalf("v6=%v missing TS: ret %d", v6, ret)
		}
		if st := srvStats(t, objs); st != wantStats {
			t.Fatalf("v6=%v missing TS stats: %+v", v6, st)
		}

		// Wrap-around TSval: set ts_recent near 2^32 and send TSval=5 -> accepted.
		k := srvKey(v6)
		f, _ := srvFlow(t, objs, v6)
		f.TsRecent = 0xfffffffe
		if err := objs.TcpSrvFlowMap.Put(&k, &f); err != nil {
			t.Fatal(err)
		}
		wrap := toServer(v6, 601, iss+1, tcpACK|tcpPSH, 100)
		wrap.opts = []layers.TCPOption{tsOpt(5, synTSVal)}
		ret, d = srvRun(t, objs, wrap)
		if ret != xdpTx || d.tcp.Ack != 701 {
			t.Fatalf("v6=%v TS wrap: ret %d ack %d", v6, ret, d.tcp.Ack)
		}
		if _, tsecr, ok := findTSOpt(d.tcp); !ok || tsecr != 5 {
			t.Fatalf("v6=%v TS wrap TSecr=%d ok=%v, want 5", v6, tsecr, ok)
		}

		// RST without TSopt is exempt from PAWS (RFC 7323 5.2) and removes the flow.
		if ret, _ := srvRun(t, objs, toServer(v6, 701, 0, tcpRST, 0)); ret != xdpDrop {
			t.Fatalf("v6=%v RST without TS: ret %d", v6, ret)
		}
		if _, ok := srvFlow(t, objs, v6); ok {
			t.Fatalf("v6=%v RST without TS did not remove flow", v6)
		}
	}
}

func TestTcpServerRecycleClearsTimestampsAndDropsBadOpts(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	// Establish with TS, close to LAST_ACK, then recycle without TS.
	syn := toServer(false, 100, 0, tcpSYN, 0)
	syn.opts = []layers.TCPOption{tsOpt(500, 0)}
	ret, d := srvRun(t, objs, syn)
	if ret != xdpTx || d.tcp.DataOffset != 10 {
		t.Fatalf("SYN with TS: ret %d doff %d", ret, d.tcp.DataOffset)
	}
	iss := d.tcp.Seq
	ack := toServer(false, 101, iss+1, tcpACK, 0)
	ack.opts = []layers.TCPOption{tsOpt(501, 0)}
	srvRun(t, objs, ack)
	fin := toServer(false, 101, iss+1, tcpFIN|tcpACK, 0)
	fin.opts = []layers.TCPOption{tsOpt(502, 0)}
	if ret, _ := srvRun(t, objs, fin); ret != xdpTx {
		t.Fatalf("FIN: ret %d", ret)
	}
	// Recycle in place without TS -> 28B SYN-ACK without TS, TsOk=0.
	ret, d = srvRun(t, objs, toServer(false, 9000, 0, tcpSYN, 0))
	if ret != xdpTx || d.tcp.DataOffset != 7 {
		t.Fatalf("recycled SYN without TS: ret %d doff %d, want 7", ret, d.tcp.DataOffset)
	}
	if _, _, ok := findTSOpt(d.tcp); ok {
		t.Fatal("recycled SYN-ACK unexpectedly included TSopt")
	}
	if f, ok := srvFlow(t, objs, false); !ok || f.TsOk != 0 || f.TsRecent != 0 {
		t.Fatalf("recycled flow kept TS state: ok=%v %+v", ok, f)
	}

	// Malformed option (Kind=8 with Len=6 instead of 10) -> dropped with bad_len++.
	bad := buildSeg(t, syn)
	// Patch TCP option Kind=8 length byte from 10 to 6.
	l4 := 14 + 20
	patched := false
	for i := l4 + 20; i+1 < len(bad); i++ {
		if bad[i] == 8 && bad[i+1] == 10 {
			bad[i+1] = 6
			patched = true
			break
		}
	}
	if !patched {
		t.Fatal("could not locate TS option in built frame")
	}
	if ret, _ := runProg(t, objs.XdpRxTcpServer, bad); ret != xdpDrop {
		t.Fatalf("malformed TS opt: ret %d, want XDP_DROP", ret)
	}
	if st := srvStats(t, objs); st.BadLen != 1 {
		t.Fatalf("bad_len = %d, want 1", st.BadLen)
	}
}

func setupServerTunnel(t *testing.T, objs *BpfObjects, v6 bool, mtu uint16) {
	t.Helper()
	cfg := BpfTcpSrvCfg{IpVersion: 4, AckEvery: 1, Mss: 1448, Mtu: mtu, Tunnel: 1, ListenIp: ipWords(ipB4)}
	if v6 {
		cfg.IpVersion = 6
		cfg.Mss = 1428
		cfg.ListenIp = ipWords(ipB6)
	}
	cfg.ListenPorts[testDstPort>>5] |= 1 << (testDstPort & 31)
	zero := uint32(0)
	if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
		t.Fatal(err)
	}
}

func wrapEth(dst, src net.HardwareAddr, ethType uint16, payload []byte) []byte {
	b := make([]byte, 14+len(payload))
	copy(b[0:6], dst)
	copy(b[6:12], src)
	binary.BigEndian.PutUint16(b[12:14], ethType)
	copy(b[14:], payload)
	return b
}

func ip4Csum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func wrapIPv4(src, dst net.IP, proto uint8, payload []byte) []byte {
	h := make([]byte, 20+len(payload))
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(len(h)))
	h[8] = 64
	h[9] = proto
	copy(h[12:16], src.To4())
	copy(h[16:20], dst.To4())
	binary.BigEndian.PutUint16(h[10:12], ip4Csum(h[:20]))
	copy(h[20:], payload)
	return h
}

func wrapIPv6(src, dst net.IP, next uint8, payload []byte) []byte {
	h := make([]byte, 40+len(payload))
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(payload)))
	h[6] = next
	h[7] = 64
	copy(h[8:24], src.To16())
	copy(h[24:40], dst.To16())
	copy(h[40:], payload)
	return h
}

func wrapUDP(sport, dport uint16, payload []byte) []byte {
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(u[8:], payload)
	return u
}

func verifyIPv6UDPCsum(t *testing.T, ip6Hdr []byte, udpSeg []byte) {
	t.Helper()
	got := binary.BigEndian.Uint16(udpSeg[6:8])
	if got == 0 {
		t.Fatal("outer IPv6 UDP checksum is 0")
	}
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip6Hdr[i : i+2]))
	}
	sum += 17 // IPPROTO_UDP
	sum += uint32(len(udpSeg))
	for i := 0; i < len(udpSeg); i += 2 {
		if i == 6 {
			continue
		}
		var w uint16
		if i+1 < len(udpSeg) {
			w = binary.BigEndian.Uint16(udpSeg[i : i+2])
		} else {
			w = uint16(udpSeg[i]) << 8
		}
		sum += uint32(w)
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	want := ^uint16(sum)
	if want == 0 {
		want = 0xffff
	}
	if got != want {
		t.Fatalf("outer IPv6 UDP checksum = %#04x, want %#04x", got, want)
	}
}

func vlanResponder(t *testing.T, cfg BpfTcpSrvCfg) *BpfObjects {
	t.Helper()
	objs := sharedTCPServerObjs(t)
	cfg.IpVersion, cfg.ListenIp, cfg.AckEvery = 4, ipWords(ipB4), 1
	cfg.Mss, cfg.Mtu = 1448, 1400
	cfg.VlanId, cfg.VlanPcp = 100, 3
	cfg.ListenPorts[testDstPort>>5] = 1 << (testDstPort & 31)
	if err := objs.TcpSrvCfgMap.Put(uint32(0), &cfg); err != nil {
		t.Fatal(err)
	}
	return objs
}

func TestTcpServerVLANReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		tag  []byte
		ad   uint8
		want []byte
	}{
		{"keep 802.1Q including received PCP", []byte{0x81, 0, 0, 100}, 0, []byte{0x81, 0, 0, 100}},
		{"keep 802.1ad with default push TPID", []byte{0x88, 0xa8, 0xa0, 100}, 0, []byte{0x88, 0xa8, 0xa0, 100}},
		{"restore stripped 802.1Q", nil, 0, []byte{0x81, 0, 0x60, 100}},
		{"restore stripped 802.1ad", nil, 1, []byte{0x88, 0xa8, 0x60, 100}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := vlanResponder(t, BpfTcpSrvCfg{VlanAd: tc.ad})
			syn := buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))
			in := bytes.Join([][]byte{syn[:12], tc.tag, syn[12:]}, nil)
			ret, out := runProg(t, objs.XdpRxTcpServer, in)
			if ret != xdpTx || !bytes.Equal(out[12:16], tc.want) || binary.BigEndian.Uint16(out[16:]) != 0x0800 {
				t.Fatalf("ret %d, reply %x, want tag %x", ret, out, tc.want)
			}
			d := decode(t, wrapEth(macA, macB, 0x0800, out[18:]))
			if tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 101 {
				t.Fatalf("bad SYN-ACK: %+v", d.tcp)
			}
		})
	}
}

func TestTcpServerStrippedQinQ(t *testing.T) {
	t.Run("802.1q", func(t *testing.T) { checkStrippedQinQ(t, 0, []byte{0x81, 0, 0x60, 100}) })
	t.Run("802.1ad", func(t *testing.T) { checkStrippedQinQ(t, 1, []byte{0x88, 0xa8, 0x60, 100}) })
}

func checkStrippedQinQ(t *testing.T, vlanAD uint8, outer []byte) {
	t.Helper()
	objs := vlanResponder(t, BpfTcpSrvCfg{Tunnel: 1, VlanAd: vlanAD, InferQinq: 1})
	inner := []byte{0x81, 0, 0xa0, 200}
	both := append(outer, inner...)
	send := func(seq, ack uint32, flags uint8, payload int, tags []byte, wantFlags uint8, wantAck uint32) decoded {
		t.Helper()
		in := buildSeg(t, toServer(false, seq, ack, flags, payload))
		in = bytes.Join([][]byte{in[:12], tags, in[12:]}, nil)
		ret, out := runProg(t, objs.XdpRxTcpServer, in)
		if wantFlags == 0 {
			if ret != xdpDrop {
				t.Fatalf("ACK: ret %d, want XDP_DROP", ret)
			}
			return decoded{}
		}
		if ret != xdpTx || !bytes.Equal(out[12:20], both) || binary.BigEndian.Uint16(out[20:]) != 0x0800 ||
			!bytes.Equal(out[:6], macA) || !bytes.Equal(out[6:12], macB) {
			t.Fatalf("ret %d, reply %x, want tags %x", ret, out, both)
		}
		d := decode(t, wrapEth(macA, macB, 0x0800, out[22:]))
		if tcpFlags(d.tcp) != wantFlags || d.tcp.Ack != wantAck {
			t.Fatalf("reply flags %#x ack %d, want %#x %d", tcpFlags(d.tcp), d.tcp.Ack, wantFlags, wantAck)
		}
		return d
	}
	synack := send(100, 0, tcpSYN, 0, inner, tcpSYN|tcpACK, 101)
	if mss := binary.BigEndian.Uint16(synack.tcp.Options[0].OptionData); mss != 1400-40-4 {
		t.Fatalf("QinQ MSS %d, want 1356", mss)
	}
	iss := synack.tcp.Seq
	// Offload can change between packets. Both representations must find the same flow.
	send(101, iss+1, tcpACK, 0, both, 0, 0)
	send(101, iss+1, tcpACK|tcpPSH, 51, inner, tcpACK, 152)
	send(152, iss+1, tcpACK|tcpFIN, 0, inner, tcpACK|tcpFIN, 153)
	send(153, iss+2, tcpACK, 0, inner, 0, 0)
	if st := srvStats(t, objs); st.Accepted != 1 || st.BytesRcvd != 51 || st.Closed != 1 || st.VlanMismatch != 0 {
		t.Fatalf("QinQ counters: %+v", st)
	}
}

func TestTcpServerVLANMismatch(t *testing.T) {
	s := toServer(false, 100, 0, tcpSYN, 0)
	s.vlan = 200
	single := buildSeg(t, s)
	stag := wrapEth(macB, macA, 0x88a8, single[14:])
	double := wrapEth(macB, macA, 0x88a8, append([]byte{0, 99}, single[12:]...))
	doubleC := wrapEth(macB, macA, 0x8100, double[14:])
	for _, tc := range []struct {
		name string
		cfg  BpfTcpSrvCfg
		in   []byte
	}{
		{"bare", BpfTcpSrvCfg{}, single},
		{"tunnel without stripping", BpfTcpSrvCfg{Tunnel: 1}, single},
		{"lone S-tag with C-tag offload", BpfTcpSrvCfg{Tunnel: 1, InferQinq: 1}, stag},
		{"lone S-tag with S-tag offload", BpfTcpSrvCfg{Tunnel: 1, VlanAd: 1, InferQinq: 1}, stag},
		{"both tags visible", BpfTcpSrvCfg{Tunnel: 1, InferQinq: 1}, double},
		{"two C-tags visible", BpfTcpSrvCfg{Tunnel: 1, InferQinq: 1}, doubleC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := vlanResponder(t, tc.cfg)
			ret, out := runProg(t, objs.XdpRxTcpServer, tc.in)
			st := srvStats(t, objs)
			if ret != xdpPass || !bytes.Equal(tc.in, out) || st.VlanMismatch != 1 || st.SynRcvd != 0 || st.SynackSent != 0 {
				t.Fatalf("ret %d, stats %+v", ret, st)
			}
		})
	}
}

func TestTcpServerGREKeys(t *testing.T) {
	type greCase struct {
		tags []byte
		gre  []byte
		kind uint8
		id   uint32
	}
	check := func(t *testing.T, objs *BpfObjects, cases []greCase) {
		t.Helper()
		for i, tc := range cases {
			syn := buildSeg(t, toServer(false, uint32(100+i), 0, tcpSYN, 0))
			ip := wrapIPv4(ipA4, ipB4, 47, bytes.Join([][]byte{tc.gre, syn[14:]}, nil))
			frame := wrapEth(macB, macA, 0x0800, ip)
			in := bytes.Join([][]byte{frame[:12], tc.tags, frame[12:]}, nil)
			ret, out := runProg(t, objs.XdpRxTcpServer, in)
			l3 := 14 + len(tc.tags)
			inner := l3 + 20 + len(tc.gre)
			if ret != xdpTx || !bytes.Equal(out[12:l3], in[12:l3]) || !bytes.Equal(out[l3+20:inner], tc.gre) ||
				!ipv4ChecksumOK(out[l3:l3+20]) || int(binary.BigEndian.Uint16(out[l3+2:])) != len(out)-l3 {
				t.Fatalf("case %d: ret %d, reply %x", i, ret, out)
			}
			d := decode(t, wrapEth(macA, macB, 0x0800, out[inner:]))
			if tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != uint32(101+i) {
				t.Fatalf("case %d: bad SYN-ACK %+v", i, d.tcp)
			}
		}
		// Check after all SYNs so a collision cannot pass by recycling a flow.
		for i, tc := range cases {
			k := srvKey(false)
			k.EncapKind, k.EncapId = tc.kind, tc.id
			k.OuterSrc, k.OuterDst, k.OuterIpVer = ipWords(ipA4), ipWords(ipB4), 4
			if len(tc.tags) == 8 {
				k.OuterVlans = 2
				k.VlanPair = 100<<12 | uint32(binary.BigEndian.Uint16(tc.tags[6:]))
			}
			var f BpfTcpSrvFlow
			if err := objs.TcpSrvFlowMap.Lookup(&k, &f); err != nil || f.RcvNxt != uint32(101+i) {
				t.Fatalf("GRE kind %#x id %#x: flow %+v, err %v", tc.kind, tc.id, f, err)
			}
		}
	}
	key7 := []byte{0x20, 0, 8, 0, 0, 0, 0, 7}
	t.Run("unkeyed and keyed including zero", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		setupServerTunnel(t, objs, false, 1500)
		check(t, objs, []greCase{
			{nil, []byte{0, 0, 8, 0}, 4, 0},
			{nil, []byte{0x20, 0, 8, 0, 0, 0, 0, 0}, 8, 0},
			{nil, key7, 8, 7},
			{nil, []byte{0x20, 0, 8, 0, 0x80, 0, 0, 7}, 8, 0x80000007},
		})
	})
	t.Run("same key under two VLAN pairs", func(t *testing.T) {
		objs := vlanResponder(t, BpfTcpSrvCfg{Tunnel: 1})
		// Check VIDs 100/200 and 100/300 respectively.
		check(t, objs, []greCase{
			{[]byte{0x88, 0xa8, 0, 100, 0x81, 0, 0, 200}, key7, 8, 7},
			{[]byte{0x88, 0xa8, 0, 100, 0x81, 0, 1, 44}, key7, 8, 7},
		})
	})
}

func TestTcpServerEncapLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		next byte
		gre  []byte
		v6   bool
	}{
		{"ip6gre", 47, []byte{0x20, 0, 8, 0, 0, 0, 0, 7}, false},
		{"ipip6", 4, nil, false},
		{"ip6ip6", 41, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := sharedTCPServerObjs(t)
			setupServerTunnel(t, objs, tc.v6, 1500)
			syn := buildSeg(t, toServer(tc.v6, 100, 0, tcpSYN, 0))
			shim := append([]byte{tc.next, 0, 4, 1, 4, 1, 1, 0}, tc.gre...)
			in := wrapEth(macB, macA, 0x86dd, wrapIPv6(ipA6, ipB6, 60, append(shim, syn[14:]...)))
			ret, out := runProg(t, objs.XdpRxTcpServer, in)
			off := 54 + len(shim)
			if ret != xdpTx || out[20] != 60 || !bytes.Equal(out[54:off], shim) ||
				!bytes.Equal(out[22:38], ipB6) || !bytes.Equal(out[38:54], ipA6) ||
				int(binary.BigEndian.Uint16(out[18:])) != len(out)-54 {
				t.Fatalf("ret %d, reply %x, want shim %x", ret, out, shim)
			}
			d := decode(t, wrapEth(macA, macB, binary.BigEndian.Uint16(syn[12:]), out[off:]))
			if tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 101 || srvStats(t, objs).TunnelUnsupported != 0 {
				t.Fatalf("bad encapsulated SYN-ACK %+v", d.tcp)
			}
		})
	}
}

func TestTcpServerUnsupportedEnvelopes(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServerTunnel(t, objs, false, 1500)
	syn := buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))[14:]
	check := func(name string, in []byte, want uint64) {
		t.Helper()
		before := srvStats(t, objs)
		ret, out := runProg(t, objs.XdpRxTcpServer, in)
		after := srvStats(t, objs)
		if ret != xdpPass || !bytes.Equal(out, in) || after.TunnelUnsupported-before.TunnelUnsupported != want || after.SynRcvd != 0 {
			t.Errorf("%s: ret %d, before %+v after %+v, want unchanged pass with delta %d", name, ret, before, after, want)
		}
	}
	v4 := func(proto byte, payload []byte, frag uint16, options bool) []byte {
		ihl := 20
		if options {
			payload = append([]byte{1, 1, 0, 0}, payload...)
			ihl += 4
		}
		ip := wrapIPv4(ipA4, ipB4, proto, payload)
		ip[0] = 0x40 | byte(ihl/4)
		binary.BigEndian.PutUint16(ip[6:], frag)
		clear(ip[10:12])
		binary.BigEndian.PutUint16(ip[10:], ip4Csum(ip[:ihl]))
		return wrapEth(macB, macA, 0x0800, ip)
	}
	for name, flag := range map[string]byte{"checksum": 0x80, "routing": 0x40, "sequence": 0x10, "key and checksum": 0xa0} {
		check(name, v4(47, append([]byte{flag, 0, 8, 0, 0, 0, 0, 0}, syn...), 0, false), 1)
	}
	check("short key", v4(47, []byte{0x20, 0, 8, 0, 1, 2}, 0, false), 0)
	check("IPv4 options", v4(4, syn, 0, true), 1)
	check("first fragment", v4(4, syn, 0x2000, false), 1)
	check("later fragment", v4(47, syn, 1, false), 1)
	check("VXLAN with options", v4(17, wrapUDP(1234, 4789, syn), 0, true), 1)
	check("ordinary UDP", v4(17, wrapUDP(1234, 53, syn), 0, true), 0)
	check("UDP non-first fragment", v4(17, wrapUDP(1234, 4789, syn), 1, false), 0)
	check("ordinary TCP", v4(6, syn[20:], 0, true), 0)
	for _, tc := range []struct {
		name  string
		next  byte
		ext   []byte
		delta uint64
	}{
		{"hop by hop", 0, []byte{4, 0, 0, 0, 0, 0, 0, 0}, 1},
		{"routing", 43, []byte{4, 0, 4, 0, 0, 0, 0, 0}, 1},
		{"fragment", 44, []byte{4, 0, 0, 1, 0, 0, 0, 0}, 1},
		{"AH", 51, []byte{4, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 1},
		{"other destination option", 60, []byte{4, 0, 5, 1, 4, 1, 1, 0}, 1},
		{"extra TLV", 60, []byte{4, 0, 4, 1, 4, 5, 1, 0}, 1},
		{"chained", 60, []byte{43, 0, 4, 1, 4, 1, 1, 0, 4, 0, 4, 0, 0, 0, 0, 0}, 1},
		{"ordinary TCP", 60, []byte{6, 0, 4, 1, 4, 1, 1, 0}, 0},
	} {
		check(tc.name, wrapEth(macB, macA, 0x86dd, wrapIPv6(ipA6, ipB6, tc.next, append(tc.ext, syn...))), tc.delta)
	}
}

func TestTcpServerStrippedVLANOuterChecksum(t *testing.T) {
	// Adding a tag moves the UDP and TCP offsets used for IPv6 LCO.
	objs := vlanResponder(t, BpfTcpSrvCfg{Tunnel: 1, VlanAd: 1, InferQinq: 1})
	syn := buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))
	vx := append([]byte{8, 0, 0, 0, 0, 0, 42, 0}, syn...)
	ip := wrapIPv6(ipA6, ipB6, 17, wrapUDP(49152, 4789, vx))
	in := wrapEth(macB, macA, 0x8100, append([]byte{0, 200, 0x86, 0xdd}, ip...))
	ret, out := runProg(t, objs.XdpRxTcpServer, in)
	if ret != xdpTx || !bytes.Equal(out[12:22], []byte{0x88, 0xa8, 0x60, 100, 0x81, 0, 0, 200, 0x86, 0xdd}) {
		t.Fatalf("ret %d, reply %x", ret, out)
	}
	verifyIPv6UDPCsum(t, out[22:62], out[62:])
	d := decode(t, out[78:])
	if tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 101 {
		t.Fatalf("bad SYN-ACK %+v", d.tcp)
	}
}

func TestTcpServerTunnelSynMTUDrop(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	// IPv4-in-IPv4 needs 60 header bytes and at least 64 bytes of MSS.
	syn := buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))
	frame := wrapEth(macB, macA, 0x0800, wrapIPv4(ipA4, ipB4, 4, syn[14:]))
	setupServerTunnel(t, objs, false, 123)
	if ret, _ := runProg(t, objs.XdpRxTcpServer, frame); ret != xdpDrop {
		t.Fatalf("MTU 123: got %d, want XDP_DROP", ret)
	}
	want := BpfTcpSrvStats{SynRcvd: 1, MtuDrops: 1}
	if got := srvStats(t, objs); got != want {
		t.Fatalf("MTU 123: got %+v, want %+v", got, want)
	}
	setupServerTunnel(t, objs, false, 124)
	if ret, _ := runProg(t, objs.XdpRxTcpServer, frame); ret != xdpTx {
		t.Fatalf("MTU 124: got %d, want XDP_TX", ret)
	}
	want.SynRcvd++
	want.SynackSent++
	if got := srvStats(t, objs); got != want {
		t.Fatalf("MTU 124: got %+v, want %+v", got, want)
	}
}

func TestTcpServerTunnels(t *testing.T) {
	outerSrcMAC := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
	outerDstMAC := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
	outerSrc4 := net.IP{10, 0, 0, 1}
	outerDst4 := net.IP{10, 0, 0, 2}
	outerSrc6 := net.ParseIP("2001:db8::1")
	outerDst6 := net.ParseIP("2001:db8::2")

	innerSyn4 := buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))
	innerSyn6 := buildSeg(t, toServer(true, 200, 0, tcpSYN, 0))

	assertOuterIPv4 := func(t *testing.T, out []byte, wantSrc, wantDst net.IP, udpOff int) {
		t.Helper()
		if tot := int(binary.BigEndian.Uint16(out[16:18])); tot != len(out)-14 {
			t.Fatalf("outer IPv4 tot_len = %d, want %d", tot, len(out)-14)
		}
		if !bytes.Equal(out[26:30], wantSrc.To4()) || !bytes.Equal(out[30:34], wantDst.To4()) {
			t.Fatalf("outer IPv4 addrs not swapped: src=%v dst=%v", net.IP(out[26:30]), net.IP(out[30:34]))
		}
		if ip4Csum(out[14:34]) != 0 {
			t.Fatal("outer IPv4 header checksum invalid")
		}
		if udpOff > 0 {
			if ulen := int(binary.BigEndian.Uint16(out[udpOff+4 : udpOff+6])); ulen != len(out)-udpOff {
				t.Fatalf("outer UDP len = %d, want %d", ulen, len(out)-udpOff)
			}
		}
	}
	assertOuterIPv6 := func(t *testing.T, out []byte, wantSrc, wantDst net.IP, udpOff int) {
		t.Helper()
		if plen := int(binary.BigEndian.Uint16(out[18:20])); plen != len(out)-54 {
			t.Fatalf("outer IPv6 payload_len = %d, want %d", plen, len(out)-54)
		}
		if !bytes.Equal(out[22:38], wantSrc.To16()) || !bytes.Equal(out[38:54], wantDst.To16()) {
			t.Fatalf("outer IPv6 addrs not swapped")
		}
		if udpOff > 0 {
			if ulen := int(binary.BigEndian.Uint16(out[udpOff+4 : udpOff+6])); ulen != len(out)-udpOff {
				t.Fatalf("outer UDP len = %d, want %d", ulen, len(out)-udpOff)
			}
			verifyIPv6UDPCsum(t, out[14:54], out[udpOff:])
		}
	}

	t.Run("vxlan ipv4 + dynamic MSS + tenant isolation", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		setupServerTunnel(t, objs, false, 1500)
		makeVXLAN := func(vni uint32, inner []byte) []byte {
			vx := []byte{0x08, 0, 0, 0, byte(vni >> 16), byte(vni >> 8), byte(vni), 0}
			return wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
				wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(55555, 4789, append(vx, inner...))))
		}
		// VNI 100 SYN -> SYN-ACK inside VXLAN with outer UDP ports preserved, IPv4 UDP csum=0, dynamic MSS=1410.
		ret, out := runProg(t, objs.XdpRxTcpServer, makeVXLAN(100, innerSyn4))
		if ret != xdpTx {
			t.Fatalf("VXLAN v4 SYN: ret %d, want XDP_TX", ret)
		}
		if !bytes.Equal(out[0:6], outerSrcMAC) || !bytes.Equal(out[6:12], outerDstMAC) {
			t.Fatal("outer MACs not swapped")
		}
		assertOuterIPv4(t, out, outerDst4, outerSrc4, 34)
		if binary.BigEndian.Uint16(out[34:36]) != 55555 || binary.BigEndian.Uint16(out[36:38]) != 4789 {
			t.Fatalf("outer UDP ports not preserved: sport=%d dport=%d",
				binary.BigEndian.Uint16(out[34:36]), binary.BigEndian.Uint16(out[36:38]))
		}
		if binary.BigEndian.Uint16(out[40:42]) != 0 {
			t.Fatalf("outer IPv4 UDP check = %#x, want 0", binary.BigEndian.Uint16(out[40:42]))
		}
		inner := decode(t, out[50:])
		if tcpFlags(inner.tcp) != tcpSYN|tcpACK || inner.tcp.Ack != 101 {
			t.Fatalf("inner SYN-ACK invalid: flags=%#x ack=%d", tcpFlags(inner.tcp), inner.tcp.Ack)
		}
		// MTU 1500 - (outer IP 20 + UDP 8 + VXLAN 8 + inner Eth 14 + inner IP 20 + TCP 20 = 90) = 1410.
		var gotMSS uint16
		for _, o := range inner.tcp.Options {
			if o.OptionType == layers.TCPOptionKindMSS {
				gotMSS = binary.BigEndian.Uint16(o.OptionData)
			}
		}
		if gotMSS != 1410 {
			t.Fatalf("VXLAN dynamic MSS = %d, want 1410", gotMSS)
		}

		// Same inner 4-tuple on VNI 200 with a different ISN (seq=500) must create
		// a distinct flow entry without recycling VNI 100.
		innerSyn4B := buildSeg(t, toServer(false, 500, 0, tcpSYN, 0))
		ret, out2 := runProg(t, objs.XdpRxTcpServer, makeVXLAN(200, innerSyn4B))
		if ret != xdpTx {
			t.Fatalf("VXLAN VNI 200 SYN: ret %d", ret)
		}
		if inner2 := decode(t, out2[50:]); inner2.tcp.Ack != 501 {
			t.Fatalf("VXLAN VNI 200 SYN-ACK ack = %d, want 501", inner2.tcp.Ack)
		}
		if st := srvStats(t, objs); st.Recycled != 0 {
			t.Fatalf("different VNIs collided: recycled=%d", st.Recycled)
		}
		k100 := srvKey(false)
		k100.EncapKind, k100.EncapId = 5, 100
		k100.OuterSrc, k100.OuterDst, k100.OuterIpVer = ipWords(outerSrc4), ipWords(outerDst4), 4
		k200 := k100
		k200.EncapKind, k200.EncapId = 5, 200
		var f100, f200 BpfTcpSrvFlow
		if err := objs.TcpSrvFlowMap.Lookup(&k100, &f100); err != nil || f100.RcvNxt != 101 {
			t.Fatalf("VNI 100 entry missing or mutated: err=%v %+v", err, f100)
		}
		if err := objs.TcpSrvFlowMap.Lookup(&k200, &f200); err != nil || f200.RcvNxt != 501 {
			t.Fatalf("VNI 200 entry missing or wrong: err=%v %+v", err, f200)
		}
	})

	t.Run("vxlan ipv6 LCO full lifecycle", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		setupServerTunnel(t, objs, false, 1500)
		wrapVXLAN6 := func(inner []byte) []byte {
			vx := []byte{0x08, 0, 0, 0, 0, 0, 42, 0}
			return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd,
				wrapIPv6(outerSrc6, outerDst6, 17, wrapUDP(49152, 4789, append(vx, inner...))))
		}
		// 1. SYN -> SYN-ACK (tail grows by +8B options)
		ret, out := runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(innerSyn4))
		if ret != xdpTx {
			t.Fatalf("VXLAN v6 SYN: ret %d", ret)
		}
		assertOuterIPv6(t, out, outerDst6, outerSrc6, 54)
		inner := decode(t, out[70:])
		if tcpFlags(inner.tcp) != tcpSYN|tcpACK || inner.tcp.Ack != 101 {
			t.Fatalf("VXLAN v6 inner SYN-ACK invalid")
		}
		iss := inner.tcp.Seq

		// 2. Handshake ACK -> XDP_DROP (ESTABLISHED)
		hAck := buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0))
		if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(hAck)); ret != xdpDrop {
			t.Fatalf("VXLAN v6 handshake ACK: ret %d", ret)
		}

		// 3. 500B PSH data -> ACK (tail shrinks by 500B; verifies shrunk outer lengths + LCO!)
		dataSeg := buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 500))
		ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(dataSeg))
		if ret != xdpTx {
			t.Fatalf("VXLAN v6 data: ret %d", ret)
		}
		assertOuterIPv6(t, out, outerDst6, outerSrc6, 54)
		inner = decode(t, out[70:])
		if tcpFlags(inner.tcp) != tcpACK || inner.tcp.Ack != 601 {
			t.Fatalf("VXLAN v6 data ACK invalid: flags=%#x ack=%d", tcpFlags(inner.tcp), inner.tcp.Ack)
		}

		// 4. FIN+ACK -> FIN+ACK, then final ACK -> entry removed
		finSeg := buildSeg(t, toServer(false, 601, iss+1, tcpFIN|tcpACK, 0))
		ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(finSeg))
		if ret != xdpTx {
			t.Fatalf("VXLAN v6 FIN: ret %d", ret)
		}
		assertOuterIPv6(t, out, outerDst6, outerSrc6, 54)
		inner = decode(t, out[70:])
		if tcpFlags(inner.tcp) != tcpFIN|tcpACK || inner.tcp.Ack != 602 {
			t.Fatalf("VXLAN v6 FIN+ACK invalid")
		}
		finalAck := buildSeg(t, toServer(false, 602, iss+2, tcpACK, 0))
		if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(finalAck)); ret != xdpDrop {
			t.Fatalf("VXLAN v6 final ACK: ret %d", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.BytesRcvd != 500 {
			t.Fatalf("VXLAN v6 lifecycle stats: %+v", st)
		}
	})

	t.Run("geneve with options", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		setupServerTunnel(t, objs, false, 1500)
		// opt_len=2 (8 bytes of options), proto=0x6558 (TEB), VNI=0x123456
		gnv := []byte{0x02, 0, 0x65, 0x58, 0x12, 0x34, 0x56, 0, 0x01, 0x02, 0x03, 0x01, 0xaa, 0xbb, 0xcc, 0xdd}
		pkt := wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
			wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(60000, 6081, append(gnv, innerSyn4...))))
		ret, out := runProg(t, objs.XdpRxTcpServer, pkt)
		if ret != xdpTx {
			t.Fatalf("GENEVE SYN: ret %d", ret)
		}
		assertOuterIPv4(t, out, outerDst4, outerSrc4, 34)
		if !bytes.Equal(out[50:58], gnv[8:16]) {
			t.Fatal("GENEVE options were not preserved")
		}
		inner := decode(t, out[58:])
		if tcpFlags(inner.tcp) != tcpSYN|tcpACK || inner.tcp.Ack != 101 {
			t.Fatal("GENEVE inner SYN-ACK invalid")
		}
		// GENEVE with >64B options (opt_len=17 -> 68B) passes cleanly via XDP_PASS.
		gnvBig := make([]byte, 8+68)
		gnvBig[0] = 17
		gnvBig[2], gnvBig[3] = 0x65, 0x58
		pktBig := wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
			wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(60000, 6081, append(gnvBig, innerSyn4...))))
		if ret, _ := runProg(t, objs.XdpRxTcpServer, pktBig); ret != xdpPass {
			t.Fatalf("GENEVE >64B opts: ret %d, want XDP_PASS", ret)
		}
	})

	t.Run("gtp-u ipv4 and ipv6", func(t *testing.T) {
		for _, outerV6 := range []bool{false, true} {
			objs := sharedTCPServerObjs(t)
			setupServerTunnel(t, objs, false, 1500)
			wrapGTPU := func(innerFrame []byte) []byte {
				innerIP := innerFrame[14:]
				gtpu := make([]byte, 8+len(innerIP))
				gtpu[0] = 0x30
				gtpu[1] = 0xff
				binary.BigEndian.PutUint16(gtpu[2:4], uint16(len(innerIP)))
				binary.BigEndian.PutUint32(gtpu[4:8], 0xdeadbeef)
				copy(gtpu[8:], innerIP)
				if outerV6 {
					return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd, wrapIPv6(outerSrc6, outerDst6, 17, wrapUDP(2152, 2152, gtpu)))
				}
				return wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(2152, 2152, gtpu)))
			}
			ret, out := runProg(t, objs.XdpRxTcpServer, wrapGTPU(innerSyn4))
			if ret != xdpTx {
				t.Fatalf("GTP-U outerV6=%v SYN: ret %d", outerV6, ret)
			}
			udpOff := 34
			if outerV6 {
				udpOff = 54
				assertOuterIPv6(t, out, outerDst6, outerSrc6, udpOff)
			} else {
				assertOuterIPv4(t, out, outerDst4, outerSrc4, udpOff)
			}
			gtpLen := binary.BigEndian.Uint16(out[udpOff+10 : udpOff+12])
			if gtpLen != 20+28 {
				t.Fatalf("GTP-U outerV6=%v SYN-ACK length = %d, want 48", outerV6, gtpLen)
			}
			inner := decode(t, wrapEth(macA, macB, 0x0800, out[udpOff+16:]))
			if tcpFlags(inner.tcp) != tcpSYN|tcpACK || inner.tcp.Ack != 101 {
				t.Fatalf("GTP-U outerV6=%v inner SYN-ACK invalid", outerV6)
			}
			// Handshake ACK + 300B data -> verify shrunk GTP-U length (20+20=40) and outer LCO.
			iss := inner.tcp.Seq
			runProg(t, objs.XdpRxTcpServer, wrapGTPU(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0))))
			ret, out = runProg(t, objs.XdpRxTcpServer, wrapGTPU(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 300))))
			if ret != xdpTx {
				t.Fatalf("GTP-U outerV6=%v data: ret %d", outerV6, ret)
			}
			if outerV6 {
				assertOuterIPv6(t, out, outerDst6, outerSrc6, udpOff)
			} else {
				assertOuterIPv4(t, out, outerDst4, outerSrc4, udpOff)
			}
			if gtpLen = binary.BigEndian.Uint16(out[udpOff+10 : udpOff+12]); gtpLen != 20+20 {
				t.Fatalf("GTP-U outerV6=%v data ACK length = %d, want 40", outerV6, gtpLen)
			}
		}
	})

	t.Run("unkeyed gre teb, sit ip6-in-ip4, single mpls, qinq", func(t *testing.T) {
		// GRE TEB
		objs := sharedTCPServerObjs(t)
		setupServerTunnel(t, objs, false, 1500)
		gre := append([]byte{0, 0, 0x65, 0x58}, innerSyn4...)
		pkt := wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, 47, gre))
		ret, out := runProg(t, objs.XdpRxTcpServer, pkt)
		if ret != xdpTx {
			t.Fatalf("GRE TEB: ret %d", ret)
		}
		assertOuterIPv4(t, out, outerDst4, outerSrc4, 0)
		if inner := decode(t, out[38:]); tcpFlags(inner.tcp) != tcpSYN|tcpACK {
			t.Fatal("GRE TEB inner SYN-ACK invalid")
		}

		// SIT (IPv6 inside IPv4)
		setupServerTunnel(t, objs, true, 1500)
		sit := wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, 41, innerSyn6[14:]))
		ret, out = runProg(t, objs.XdpRxTcpServer, sit)
		if ret != xdpTx {
			t.Fatalf("SIT: ret %d", ret)
		}
		assertOuterIPv4(t, out, outerDst4, outerSrc4, 0)
		if inner := decode(t, wrapEth(macA, macB, 0x86dd, out[34:])); tcpFlags(inner.tcp) != tcpSYN|tcpACK || inner.tcp.Ack != 201 {
			t.Fatal("SIT inner IPv6 SYN-ACK invalid")
		}

		// Restore the IPv4 listener after the IPv6 SIT case.
		setupServerTunnel(t, objs, false, 1500)
		// Single-label MPLS (label=1000, TC=0, BOS=1, TTL=12 -> reply TTL=64)
		// (1000 << 4) | 1 = 0x003e81
		mplsHdr := []byte{0x00, 0x3e, 0x81, 12}
		mpls := wrapEth(outerDstMAC, outerSrcMAC, 0x8847, append(mplsHdr, innerSyn4[14:]...))
		ret, out = runProg(t, objs.XdpRxTcpServer, mpls)
		if ret != xdpTx || out[17] != 64 || !bytes.Equal(out[14:17], mplsHdr[0:3]) {
			t.Fatalf("MPLS: ret %d hdr=%x", ret, out[14:18])
		}
		if inner := decode(t, wrapEth(macA, macB, 0x0800, out[18:])); tcpFlags(inner.tcp) != tcpSYN|tcpACK {
			t.Fatal("MPLS inner SYN-ACK invalid")
		}
		kMPLS := srvKey(false)
		kMPLS.EncapKind, kMPLS.EncapId = 2, 1000
		var fMPLS BpfTcpSrvFlow
		if err := objs.TcpSrvFlowMap.Lookup(&kMPLS, &fMPLS); err != nil {
			t.Fatalf("MPLS flow key (label=1000) not found: %v", err)
		}

		// QinQ (802.1ad VID 100 + 802.1Q VID 200)
		qinq := make([]byte, 0, len(innerSyn4)+8)
		qinq = append(qinq, innerSyn4[:12]...)
		qinq = append(qinq, 0x88, 0xa8, 0x00, 100, 0x81, 0x00, 0x00, 200)
		qinq = append(qinq, innerSyn4[12:]...)
		ret, out = runProg(t, objs.XdpRxTcpServer, qinq)
		if ret != xdpTx || !bytes.Equal(out[12:20], []byte{0x88, 0xa8, 0x00, 100, 0x81, 0x00, 0x00, 200}) {
			t.Fatalf("QinQ: ret %d tags=%x", ret, out[12:20])
		}
		if inner := decode(t, append(append([]byte{}, out[:12]...), out[20:]...)); tcpFlags(inner.tcp) != tcpSYN|tcpACK {
			t.Fatal("QinQ inner SYN-ACK invalid")
		}
	})

	t.Run("asymmetric tunnels and tunnel-off pass untouched", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		setupServerTunnel(t, objs, false, 1500)

		// SRv6 (IPPROTO_ROUTING = 43)
		srh := make([]byte, 24)
		srh[0] = 4 // next=IPIP
		srh[1] = 2 // hdrlen
		srh[2] = 4 // routing type SRH
		srv6 := wrapEth(outerDstMAC, outerSrcMAC, 0x86dd, wrapIPv6(outerSrc6, outerDst6, 43, append(srh, innerSyn4[14:]...)))
		if ret, _ := runProg(t, objs.XdpRxTcpServer, srv6); ret != xdpPass {
			t.Fatalf("SRv6: ret %d, want XDP_PASS", ret)
		}

		// GTP-U with extension header flag (0x34, valid inner IPv4 directly after 8B header so only flags==0x30 guard triggers)
		gtpuExt := make([]byte, 8+len(innerSyn4[14:]))
		gtpuExt[0] = 0x34
		gtpuExt[1] = 0xff
		binary.BigEndian.PutUint16(gtpuExt[2:4], uint16(len(innerSyn4[14:])))
		copy(gtpuExt[8:], innerSyn4[14:])
		if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(2152, 2152, gtpuExt)))); ret != xdpPass {
			t.Fatalf("GTP-U ext: ret %d, want XDP_PASS", ret)
		}

		// Multi-label MPLS (BOS=0 on first label, valid inner IPv4 directly after so only BOS guard triggers)
		mpls2 := wrapEth(outerDstMAC, outerSrcMAC, 0x8847, append([]byte{0x00, 0x3e, 0x80, 64}, innerSyn4[14:]...))
		if ret, _ := runProg(t, objs.XdpRxTcpServer, mpls2); ret != xdpPass {
			t.Fatalf("multi-label MPLS: ret %d, want XDP_PASS", ret)
		}

		// Tunnel mode OFF passes VXLAN-encapsulated SYN untouched via XDP_PASS.
		setupServer(t, objs, false, 1, false)
		vx := []byte{0x08, 0, 0, 0, 0, 0, 100, 0}
		vxPkt := wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
			wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(55555, 4789, append(vx, innerSyn4...))))
		if ret, out := runProg(t, objs.XdpRxTcpServer, vxPkt); ret != xdpPass || !bytes.Equal(out[:len(vxPkt)], vxPkt) {
			t.Fatalf("tunnel off VXLAN: ret %d, want unchanged XDP_PASS", ret)
		}
	})
}

func setupServerRespond(t *testing.T, objs *BpfObjects, v6 bool, tunnel bool, reqBytes uint32, respPayload []byte, closeAfter uint32) {
	t.Helper()
	cfg := BpfTcpSrvCfg{
		IpVersion:  4,
		AckEvery:   1,
		Mss:        1448,
		Mtu:        1500,
		RespBytes:  uint16(len(respPayload)),
		CloseAfter: closeAfter,
		ReqBytes:   reqBytes,
		ListenIp:   ipWords(ipB4),
	}
	if v6 {
		cfg.IpVersion = 6
		cfg.Mss = 1428
		cfg.ListenIp = ipWords(ipB6)
	}
	if tunnel {
		cfg.Tunnel = 1
	}
	cfg.ListenPorts[testDstPort>>5] |= 1 << (testDstPort & 31)
	zero := uint32(0)
	if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
		t.Fatal(err)
	}
	var resp BpfTcpSrvResp
	copy(resp.Data[:], respPayload)
	var acc uint32
	for i := 0; i < len(respPayload); i++ {
		if i&1 == 0 {
			acc += uint32(respPayload[i]) << 8
		} else {
			acc += uint32(respPayload[i])
		}
		resp.CsumPrefix[i+1] = acc
	}
	if err := objs.TcpSrvRespMap.Put(&zero, &resp); err != nil {
		t.Fatal(err)
	}
}

func deterministicPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*7 + 3) & 0xff)
	}
	return b
}

func TestTcpServerRespondSingleSegmentAndLoss(t *testing.T) {
	for _, tc := range []struct {
		name string
		v6   bool
		rLen int
	}{
		{"v4_even_256", false, 256},
		{"v4_odd_137", false, 137},
		{"v4_tiny_1", false, 1},
		{"v4_small_37", false, 37},
		{"v6_odd_137", true, 137},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := sharedTCPServerObjs(t)
			want := deterministicPayload(tc.rLen)
			setupServerRespond(t, objs, tc.v6, false, 300, want, 0)
			iss := handshake(t, objs, tc.v6)

			// Multi-segment request accumulation: 150B < Q=300 -> bare ACK, no payload.
			ret, d := srvRun(t, objs, toServer(tc.v6, 101, iss+1, tcpACK|tcpPSH, 150))
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 251 || len(d.tcp.Payload) != 0 {
				t.Fatalf("partial req: ret %d flags %#x ack %d payload %d", ret, tcpFlags(d.tcp), d.tcp.Ack, len(d.tcp.Payload))
			}

			// Second 150B reaches Q=300 -> single-segment response with exact payload & valid csum.
			ret, d = srvRun(t, objs, toServer(tc.v6, 251, iss+1, tcpACK|tcpPSH, 150))
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 401 {
				t.Fatalf("resp 1: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
			}
			if !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("resp 1 payload mismatch (len %d vs %d)", len(d.tcp.Payload), len(want))
			}
			if st := srvStats(t, objs); st.ResponsesSent != 1 || st.BytesSent != uint64(tc.rLen) || st.BytesRcvd != 300 {
				t.Fatalf("after resp 1 stats: %+v", st)
			}

			// Simulate lost response: retransmitted request (ack == snd_una) retransmits response
			// without double-counting ResponsesSent, BytesSent, or BytesRcvd, and counts RespRetransmits=1.
			ret, d = srvRun(t, objs, toServer(tc.v6, 251, iss+1, tcpACK|tcpPSH, 150))
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 401 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("retransmitted resp 1 invalid: ret %d seq %d ack %d len %d", ret, d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
			}
			if st := srvStats(t, objs); st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.BytesSent != uint64(tc.rLen) || st.BytesRcvd != 300 {
				t.Fatalf("retransmit stats: %+v", st)
			}

			// Pipelined Round 2 request arriving while Response 1 is still unacknowledged (ack == iss+1)
			// is NOT accepted (rcv_nxt stays 401) and resends Response 1 carrying ack=401; after the peer
			// ACKs Response 1 (ack == resp2Seq), its retransmitted Request 2 is accepted and answered.
			resp2Seq := iss + 1 + uint32(tc.rLen)
			ret, d = srvRun(t, objs, toServer(tc.v6, 401, iss+1, tcpACK|tcpPSH, 300))
			if ret != xdpTx {
				t.Fatalf("pipelined req 2 while resp 1 unacked: ret %d, want XDP_TX (resent resp 1 ack=401)", ret)
			}
			if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 401 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("pipelined req 2 while resp 1 unacked: flags %#x seq %d ack %d len %d, want resent resp 1 ack=401",
					tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
			}
			if f, ok := srvFlow(t, objs, tc.v6); !ok || f.RcvNxt != 401 || f.BytesRcvd != 300 || f.RespInFlight != uint16(tc.rLen) {
				t.Fatalf("flow after unaccepted pipelined req 2: ok=%v %+v", ok, f)
			}
			if ret, _ = srvRun(t, objs, toServer(tc.v6, 701, resp2Seq, tcpACK, 0)); ret != xdpDrop {
				t.Fatalf("ACK of resp 1: ret %d, want XDP_DROP", ret)
			}
			ret, d = srvRun(t, objs, toServer(tc.v6, 401, resp2Seq, tcpACK|tcpPSH, 300))
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != resp2Seq || d.tcp.Ack != 701 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("retransmitted req 2 after ACK of resp 1: ret %d, want XDP_TX resp 2", ret)
			}
			// ACK of Response 2 clears resp_in_flight and drops quietly.
			resp3Seq := resp2Seq + uint32(tc.rLen)
			if ret, _ := srvRun(t, objs, toServer(tc.v6, 701, resp3Seq, tcpACK, 0)); ret != xdpDrop {
				t.Fatalf("pure ACK of resp 2: ret %d, want XDP_DROP", ret)
			}
			if f, ok := srvFlow(t, objs, tc.v6); !ok || f.RespInFlight != 0 || f.RespsSent != 2 {
				t.Fatalf("after pure ACK: ok=%v %+v", ok, f)
			}
			if st := srvStats(t, objs); st.ResponsesSent != 2 || st.RespRetransmits != 2 || st.BytesSent != uint64(2*tc.rLen) || st.BytesRcvd != 600 {
				t.Fatalf("final stats: %+v", st)
			}
		})
	}

	t.Run("vxlan ipv6 LCO with odd response payload", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(137)
		setupServerRespond(t, objs, false, true, 64, want, 0)

		outerSrcMAC := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
		outerDstMAC := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
		outerSrc6 := net.ParseIP("2001:db8::1")
		outerDst6 := net.ParseIP("2001:db8::2")
		wrapVXLAN6 := func(inner []byte) []byte {
			vx := []byte{0x08, 0, 0, 0, 0, 0, 99, 0}
			return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd,
				wrapIPv6(outerSrc6, outerDst6, 17, wrapUDP(49152, 4789, append(vx, inner...))))
		}

		ret, out := runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))))
		if ret != xdpTx {
			t.Fatalf("SYN: ret %d", ret)
		}
		iss := decode(t, out[70:]).tcp.Seq
		if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
			t.Fatalf("handshake ACK: ret %d", ret)
		}
		ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))))
		if ret != xdpTx {
			t.Fatalf("VXLAN6 respond: ret %d", ret)
		}
		verifyIPv6UDPCsum(t, out[14:54], out[54:])
		inner := decode(t, out[70:])
		if !bytes.Equal(inner.tcp.Payload, want) {
			t.Fatalf("VXLAN6 odd payload mismatch (len %d)", len(inner.tcp.Payload))
		}
	})
}

func TestTcpServerRespondCloseAfterAndTimeWait(t *testing.T) {
	t.Run("close_after_2_and_time_wait_recycle", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(100)
		setupServerRespond(t, objs, false, false, 64, want, 2)
		iss := handshake(t, objs, false)

		// 1st response: PSH|ACK (no FIN yet), stays ESTABLISHED.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp 1: ret %d flags %#x", ret, tcpFlags(d.tcp))
		}
		// 2nd response: piggybacks FIN (TS_FIN_WAIT).
		seq2 := iss + 1 + 100
		ret, d = srvRun(t, objs, toServer(false, 165, seq2, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != seq2 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp 2+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsFinWait || f.FinSent != 1 || f.SndNxt != seq2+101 {
			t.Fatalf("after resp 2+FIN: ok=%v %+v", ok, f)
		}

		// Lost 2nd response+FIN: duplicate request retransmits FIN|PSH|ACK + payload.
		ret, d = srvRun(t, objs, toServer(false, 165, seq2, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != seq2 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("retransmit resp 2+FIN: ret %d flags %#x seq %d", ret, tcpFlags(d.tcp), d.tcp.Seq)
		}

		// Peer acks data only (ack == snd_nxt - 1): resp_in_flight clears and bare FIN|ACK is resent.
		ret, d = srvRun(t, objs, toServer(false, 229, seq2+100, tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != seq2+100 || len(d.tcp.Payload) != 0 {
			t.Fatalf("data-only ACK in FIN_WAIT: ret %d flags %#x seq %d len %d", ret, tcpFlags(d.tcp), d.tcp.Seq, len(d.tcp.Payload))
		}

		// Peer sends FIN|ACK acking our FIN -> TS_TIME_WAIT, Closed=1, bare ACK.
		ret, d = srvRun(t, objs, toServer(false, 229, seq2+101, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != seq2+101 || d.tcp.Ack != 230 {
			t.Fatalf("peer FIN|ACK: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsTimeWait {
			t.Fatalf("expected TS_TIME_WAIT: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.Closed != 1 {
			t.Fatalf("closed = %d, want 1", st.Closed)
		}

		// Retransmitted peer FIN|ACK in TIME_WAIT gets bare ACK; Closed stays 1.
		ret, d = srvRun(t, objs, toServer(false, 229, seq2+101, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 230 {
			t.Fatalf("TIME_WAIT FIN retransmit: ret %d flags %#x", ret, tcpFlags(d.tcp))
		}
		if st := srvStats(t, objs); st.Closed != 1 {
			t.Fatalf("TIME_WAIT double-counted closed = %d", st.Closed)
		}

		// SYN recycle on TIME_WAIT must NOT increment RecycledEst.
		ret, d = srvRun(t, objs, toServer(false, 9000, 0, tcpSYN, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 9001 {
			t.Fatalf("TIME_WAIT recycle SYN: ret %d flags %#x", ret, tcpFlags(d.tcp))
		}
		if st := srvStats(t, objs); st.Recycled != 1 || st.RecycledEst != 0 {
			t.Fatalf("TIME_WAIT recycle stats: recycled=%d recycled_est=%d, want 1/0", st.Recycled, st.RecycledEst)
		}
	})

	t.Run("simultaneous_close_and_time_wait_rst", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss := handshake(t, objs, false)

		// 1st response+FIN -> TS_FIN_WAIT (snd_nxt = iss + 1 + 80 + 1 = iss + 82).
		ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx {
			t.Fatalf("resp+FIN: ret %d", ret)
		}
		// Peer sends FIN|ACK acking data only (ack == snd_nxt - 1): simultaneous close -> TS_LAST_ACK.
		ret, d := srvRun(t, objs, toServer(false, 165, iss+81, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 166 {
			t.Fatalf("simultaneous FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsLastAck {
			t.Fatalf("expected TS_LAST_ACK: ok=%v %+v", ok, f)
		}
		// Final ACK deletes entry and increments Closed.
		if ret, _ := srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("final ACK: ret %d", ret)
		}
		if _, ok := srvFlow(t, objs, false); ok {
			t.Fatal("entry not deleted after simultaneous close")
		}
		if st := srvStats(t, objs); st.Closed != 1 {
			t.Fatalf("closed = %d, want 1", st.Closed)
		}

		// Open a 2nd flow into TIME_WAIT, then send RST at rcv_nxt: ResetEst must stay 0.
		iss2 := handshake(t, objs, false)
		srvRun(t, objs, toServer(false, 101, iss2+1, tcpACK|tcpPSH, 64))
		srvRun(t, objs, toServer(false, 165, iss2+82, tcpFIN|tcpACK, 0))
		if ret, _ := srvRun(t, objs, toServer(false, 166, 0, tcpRST, 0)); ret != xdpDrop {
			t.Fatalf("RST in TIME_WAIT: ret %d", ret)
		}
		if st := srvStats(t, objs); st.Closed != 2 || st.ResetEst != 0 {
			t.Fatalf("RST in TIME_WAIT stats: closed=%d reset_est=%d, want 2/0", st.Closed, st.ResetEst)
		}
	})
}

func TestTcpServerRespondBugFixes(t *testing.T) {
	t.Run("fin_wait_accepts_data_and_fin", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss := handshake(t, objs, false)

		// 64B request triggers 80B response + FIN -> TS_FIN_WAIT (snd_nxt = iss + 82, rcv_nxt = 165).
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Ack != 165 {
			t.Fatalf("resp+FIN: ret %d flags %#x ack %d", ret, tcpFlags(d.tcp), d.tcp.Ack)
		}

		// Peer sends 80B in-order data (>= Q=64) in half-closed state while ACKing our FIN:
		// must advance rcv_nxt to 245, ACK 245, count bytes, and NOT emit a new response after FIN.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+82, tcpACK|tcpPSH, 80))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+82 || d.tcp.Ack != 245 || len(d.tcp.Payload) != 0 {
			t.Fatalf("data in FIN_WAIT: ret %d flags %#x seq %d ack %d payload %d, want bare ACK 245",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsFinWait || f.RcvNxt != 245 || f.BytesRcvd != 144 {
			t.Fatalf("flow after FIN_WAIT data: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 1 || st.BytesRcvd != 144 || st.DataSegs != 2 {
			t.Fatalf("stats after FIN_WAIT data: %+v", st)
		}

		// Peer sends 40B more data piggybacked with FIN -> TS_TIME_WAIT, ACKing 245 + 40 + 1 = 286.
		ret, d = srvRun(t, objs, toServer(false, 245, iss+82, tcpFIN|tcpACK, 40))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+82 || d.tcp.Ack != 286 || len(d.tcp.Payload) != 0 {
			t.Fatalf("data+FIN in FIN_WAIT: ret %d flags %#x seq %d ack %d payload %d, want bare ACK 286",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsTimeWait || f.RcvNxt != 286 || f.BytesRcvd != 184 {
			t.Fatalf("flow after FIN_WAIT data+FIN: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.FinRcvd != 1 || st.ResponsesSent != 1 || st.BytesRcvd != 184 || st.DataSegs != 3 {
			t.Fatalf("stats after FIN_WAIT data+FIN: %+v", st)
		}
	})

	t.Run("req_bytes_u32_no_wrap", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(64)
		setupServerRespond(t, objs, false, false, math.MaxUint32, want, 0)
		iss := handshake(t, objs, false)

		// Seed req_bytes at UINT32_MAX - 100 so a 250B segment reaches UINT32_MAX + 150
		// without wrapping in 32-bit arithmetic; only the 100B up to the Q boundary is accepted.
		k := srvKey(false)
		f, ok := srvFlow(t, objs, false)
		if !ok {
			t.Fatal("missing established flow")
		}
		f.ReqBytes = math.MaxUint32 - 100
		if err := objs.TcpSrvFlowMap.Put(&k, &f); err != nil {
			t.Fatal(err)
		}

		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 250))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("Q=UINT32_MAX trigger: ret %d flags %#x seq %d ack %d payload %d, want ack=201",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		f, ok = srvFlow(t, objs, false)
		if !ok || f.RcvNxt != 201 || f.ReqBytes != 0 {
			t.Fatalf("after Q=UINT32_MAX trigger: ok=%v rcv_nxt=%d req_bytes=%d, want 201/0", ok, f.RcvNxt, f.ReqBytes)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 1 || st.BytesSent != 64 {
			t.Fatalf("stats after Q=UINT32_MAX trigger: %+v", st)
		}

		// Peer retransmits the unaccepted 150B tail (201..351) carrying ack of the 64B response.
		ret, d = srvRun(t, objs, toServer(false, 201, iss+1+64, tcpACK|tcpPSH, 150))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 351 || len(d.tcp.Payload) != 0 {
			t.Fatalf("retransmitted 150B tail: ret %d flags %#x ack %d len %d", ret, tcpFlags(d.tcp), d.tcp.Ack, len(d.tcp.Payload))
		}
		f, ok = srvFlow(t, objs, false)
		if !ok || f.ReqBytes != 150 {
			t.Fatalf("after 150B tail accepted: ok=%v req_bytes=%d, want 150", ok, f.ReqBytes)
		}
	})

	t.Run("mtu_overflow_acks_and_counts_build_error", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		// IPv4 VXLAN L3 overhead is 20 (outer IP4) + 8 (UDP) + 8 (VXLAN) + 14 (inner Eth) + 20 (inner IP4) + 20 (TCP) = 90B.
		// With MTU=1500, R=1420 needs 90 + 1420 = 1510B > 1500B.
		want := deterministicPayload(1420)
		setupServerRespond(t, objs, false, true, 64, want, 1)

		outerSrcMAC := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
		outerDstMAC := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
		outerSrc4 := net.IP{10, 0, 0, 1}
		outerDst4 := net.IP{10, 0, 0, 2}
		wrapVXLAN4 := func(inner []byte) []byte {
			vx := []byte{0x08, 0, 0, 0, 0, 0, 77, 0}
			return wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
				wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(50000, 4789, append(vx, inner...))))
		}

		syn := toServer(false, 100, 0, tcpSYN, 0)
		syn.opts = []layers.TCPOption{mssOpt(1460)}
		ret, out := runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, syn)))
		if ret != xdpTx {
			t.Fatalf("SYN: ret %d", ret)
		}
		iss := decode(t, out[50:]).tcp.Seq
		if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
			t.Fatalf("handshake ACK: ret %d", ret)
		}

		// 64B request triggers R=1420, which fits peer MSS (1460) but exceeds MTU 1500 inside VXLAN:
		// must count resp_too_large=1 (build_errors=0), emit NO response (and NO close_after FIN), and ACK the 64B data.
		ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))))
		if ret != xdpTx {
			t.Fatalf("oversized response dropped without ACK: ret %d, want XDP_TX", ret)
		}
		inner := decode(t, out[50:])
		if tcpFlags(inner.tcp) != tcpACK || inner.tcp.Seq != iss+1 || inner.tcp.Ack != 165 || len(inner.tcp.Payload) != 0 {
			t.Fatalf("MTU overflow reply: flags %#x seq %d ack %d len %d, want bare ACK 165",
				tcpFlags(inner.tcp), inner.tcp.Seq, inner.tcp.Ack, len(inner.tcp.Payload))
		}
		k := srvKey(false)
		k.EncapKind, k.EncapId = 5, 77
		k.OuterSrc, k.OuterDst, k.OuterIpVer = ipWords(outerSrc4), ipWords(outerDst4), 4
		var f BpfTcpSrvFlow
		if err := objs.TcpSrvFlowMap.Lookup(&k, &f); err != nil {
			t.Fatalf("lookup VXLAN flow: %v", err)
		}
		if f.State != tsEstablished || f.RcvNxt != 165 || f.SndUna != iss+1 || f.SndNxt != iss+1 || f.RespInFlight != 0 || f.RespsSent != 0 || f.FinSent != 0 {
			t.Fatalf("MTU overflow mutated send/close state: %+v", f)
		}
		if st := srvStats(t, objs); st.RespTooLarge != 1 || st.BuildErrors != 0 || st.ResponsesSent != 0 || st.BytesSent != 0 || st.BytesRcvd != 64 || st.AcksSent != 1 {
			t.Fatalf("MTU overflow stats: %+v", st)
		}
	})

	t.Run("coalesced_multi_q_segment", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)

		// One segment carrying 150B = 2*Q + 22B (101..251, Q=64): accepts only the 64B up to the
		// first Q boundary (165), emits Response 1 with ack=165, and leaves 165..251 unaccepted.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 150))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("150B segment (1st Q): ret %d flags %#x seq %d ack %d len %d, want ack=165",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 165 || f.ReqBytes != 0 || f.BytesRcvd != 64 {
			t.Fatalf("after 1st Q of 150B segment: ok=%v %+v", ok, f)
		}

		// Peer retransmits the unacknowledged 86B (165..251) carrying ack of Response 1:
		// accepts the next 64B up to 229, emits Response 2 with ack=229, leaving 229..251 (22B).
		seq2 := iss + 1 + 80
		ret, d = srvRun(t, objs, toServer(false, 165, seq2, tcpACK|tcpPSH, 86))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != seq2 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("86B retransmit (2nd Q): ret %d flags %#x seq %d ack %d len %d, want ack=229",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// Peer retransmits the remaining 22B (229..251) carrying ack of Response 2: accepted into ReqBytes=22.
		seq3 := seq2 + 80
		ret, d = srvRun(t, objs, toServer(false, 229, seq3, tcpACK|tcpPSH, 22))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != seq3 || d.tcp.Ack != 251 || len(d.tcp.Payload) != 0 {
			t.Fatalf("22B remainder: ret %d flags %#x ack %d len %d", ret, tcpFlags(d.tcp), d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.ReqBytes != 22 {
			t.Fatalf("after 22B remainder: ok=%v req_bytes=%d, want 22", ok, f.ReqBytes)
		}

		// Next 10B: 22 + 10 = 32 < 64 -> bare ACK, no response yet.
		ret, d = srvRun(t, objs, toServer(false, 251, seq3, tcpACK|tcpPSH, 10))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != seq3 || d.tcp.Ack != 261 || len(d.tcp.Payload) != 0 {
			t.Fatalf("10B follow-up triggered spurious response: ret %d flags %#x ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Ack, len(d.tcp.Payload))
		}
		if st := srvStats(t, objs); st.ResponsesSent != 2 {
			t.Fatalf("responses_sent = %d after 10B follow-up, want 2", st.ResponsesSent)
		}

		// Adding 32B more reaches 32 + 32 = 64 == Q -> triggers Response 3 (all 3*Q = 192B answered).
		ret, d = srvRun(t, objs, toServer(false, 261, seq3, tcpACK|tcpPSH, 32))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != seq3 || d.tcp.Ack != 293 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("32B completion: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.ReqBytes != 0 {
			t.Fatalf("after 3rd response: ok=%v req_bytes=%d, want 0", ok, f.ReqBytes)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 3 {
			t.Fatalf("responses_sent = %d, want 3", st.ResponsesSent)
		}
	})
}

func nonPeriodicPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*37 + (i>>6)*53 + (i>>8)*13 + 0x5a) & 0xff)
	}
	return b
}

func TestTcpServerRespondPayloadBoundaries(t *testing.T) {
	lengths := []int{2, 4, 8, 16, 32, 63, 64, 65, 2047, 2048}
	for _, v6 := range []bool{false, true} {
		ipHdrLen := 20
		if v6 {
			ipHdrLen = 40
		}
		for _, rLen := range lengths {
			name := fmt.Sprintf("v4_%d", rLen)
			if v6 {
				name = fmt.Sprintf("v6_%d", rLen)
			}
			t.Run(name, func(t *testing.T) {
				objs := sharedTCPServerObjs(t)
				want := nonPeriodicPayload(rLen)
				setupServerRespond(t, objs, v6, false, 64, want, 0)
				var iss uint32
				if rLen > 1400 {
					zero := uint32(0)
					var cfg BpfTcpSrvCfg
					if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
						t.Fatal(err)
					}
					cfg.Mtu = 9000
					cfg.Mss = 2060
					if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
						t.Fatal(err)
					}
					iss, _ = handshakeWithOpts(t, objs, v6, []layers.TCPOption{mssOpt(2060)}, nil)
				} else {
					iss = handshake(t, objs, v6)
				}

				ret, out := runProg(t, objs.XdpRxTcpServer, buildSeg(t, toServer(v6, 101, iss+1, tcpACK|tcpPSH, 64)))
				if ret != xdpTx {
					t.Fatalf("ret = %d, want XDP_TX", ret)
				}
				wantFrameLen := 14 + ipHdrLen + 20 + rLen
				if len(out) != wantFrameLen {
					t.Fatalf("frame len = %d, want %d", len(out), wantFrameLen)
				}
				d := decode(t, out)
				if !tcpChecksumOK(d) {
					t.Fatal("invalid TCP checksum")
				}
				if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
					t.Fatalf("flags=%#x seq=%d ack=%d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
				}
				if !bytes.Equal(d.tcp.Payload, want) {
					t.Fatalf("payload mismatch for len %d (got %d bytes)", rLen, len(d.tcp.Payload))
				}
			})
		}
	}
}

func TestTcpServerRespondCloseAndOptions(t *testing.T) {
	t.Run("four_way_active_close", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := nonPeriodicPayload(100)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss := handshake(t, objs, false)

		// 1. Request triggers 100B response + piggybacked FIN -> TS_FIN_WAIT.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 2. Peer sends pure ACK of our response + FIN (FIN-WAIT-2): quietly accepted, not yet closed.
		if ret, _ := srvRun(t, objs, toServer(false, 165, iss+102, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("pure ACK of our FIN: ret %d, want XDP_DROP", ret)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsFinWait || f.RespInFlight != 0 || f.SndUna != iss+102 {
			t.Fatalf("after pure ACK of FIN: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.Closed != 0 {
			t.Fatalf("closed = %d before peer FIN, want 0", st.Closed)
		}

		// 3. Peer sends its FIN|ACK -> bare ACK, moves to TS_TIME_WAIT, closed=1.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+102, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+102 || d.tcp.Ack != 166 || len(d.tcp.Payload) != 0 {
			t.Fatalf("peer FIN: ret %d flags %#x seq %d ack %d len %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsTimeWait || f.RcvNxt != 166 {
			t.Fatalf("after peer FIN: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.FinRcvd != 1 || st.FinSent != 1 {
			t.Fatalf("4-way close stats: %+v", st)
		}
	})

	t.Run("request_plus_fin_in_one_segment", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := nonPeriodicPayload(100)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)

		// Peer sends 64B request + FIN in one segment -> 100B response + FIN, TS_LAST_ACK, ack=166.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpFIN|tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("req+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsLastAck || f.FinSent != 1 || f.RespInFlight != 100 || f.RcvNxt != 166 {
			t.Fatalf("flow after req+FIN: ok=%v %+v", ok, f)
		}

		// Lost response+FIN: retransmitted peer FIN retransmits 100B response + FIN without double-counting.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("retransmit resp+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 1 || st.Closed != 0 {
			t.Fatalf("stats after retransmit: %+v", st)
		}

		// Final ACK of response + FIN deletes the LAST_ACK entry and counts closed=1.
		if ret, _ := srvRun(t, objs, toServer(false, 166, iss+102, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("final ACK: ret %d, want XDP_DROP", ret)
		}
		if _, ok := srvFlow(t, objs, false); ok {
			t.Fatal("LAST_ACK entry not deleted after final ACK")
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.BytesSent != 100 {
			t.Fatalf("final stats: %+v", st)
		}
	})

	t.Run("respond_with_timestamps", func(t *testing.T) {
		for _, v6 := range []bool{false, true} {
			objs := sharedTCPServerObjs(t)
			want := nonPeriodicPayload(137)
			setupServerRespond(t, objs, v6, false, 64, want, 1)

			syn := toServer(v6, 100, 0, tcpSYN, 0)
			syn.opts = []layers.TCPOption{tsOpt(1000, 0)}
			ret, d := srvRun(t, objs, syn)
			if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.DataOffset != 10 {
				t.Fatalf("v6=%v SYN-ACK: ret %d flags %#x doff %d", v6, ret, tcpFlags(d.tcp), d.tcp.DataOffset)
			}
			synTSVal, synTSEcr, ok := findTSOpt(d.tcp)
			if !ok || synTSEcr != 1000 {
				t.Fatalf("v6=%v SYN-ACK TS: ok=%v tsecr=%d", v6, ok, synTSEcr)
			}
			iss := d.tcp.Seq

			hAck := toServer(v6, 101, iss+1, tcpACK, 0)
			hAck.opts = []layers.TCPOption{tsOpt(1010, synTSVal)}
			if ret, _ := srvRun(t, objs, hAck); ret != xdpDrop {
				t.Fatalf("v6=%v handshake ACK: ret %d", v6, ret)
			}

			req := toServer(v6, 101, iss+1, tcpACK|tcpPSH, 64)
			req.opts = []layers.TCPOption{tsOpt(1025, synTSVal)}
			ret, d = srvRun(t, objs, req)
			if ret != xdpTx || d.tcp.DataOffset != 8 || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
				t.Fatalf("v6=%v TS resp: ret %d doff %d flags %#x seq %d ack %d",
					v6, ret, d.tcp.DataOffset, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
			}
			respTSVal, respTSEcr, ok := findTSOpt(d.tcp)
			if !ok || respTSEcr != 1025 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("v6=%v TS resp opt/payload: ok=%v tsecr=%d len=%d", v6, ok, respTSEcr, len(d.tcp.Payload))
			}

			// Retransmitted request with newer TSval echoes updated TSecr alongside the 137B payload.
			reqRtx := toServer(v6, 101, iss+1, tcpACK|tcpPSH, 64)
			reqRtx.opts = []layers.TCPOption{tsOpt(1035, synTSVal)}
			ret, d = srvRun(t, objs, reqRtx)
			if ret != xdpTx || d.tcp.DataOffset != 8 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("v6=%v TS rtx: ret %d doff %d", v6, ret, d.tcp.DataOffset)
			}
			if _, rtxTSEcr, ok := findTSOpt(d.tcp); !ok || rtxTSEcr != 1035 {
				t.Fatalf("v6=%v TS rtx tsecr=%d ok=%v, want 1035", v6, rtxTSEcr, ok)
			}

			fin := toServer(v6, 165, iss+139, tcpFIN|tcpACK, 0)
			fin.opts = []layers.TCPOption{tsOpt(1045, respTSVal)}
			ret, d = srvRun(t, objs, fin)
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.DataOffset != 8 || d.tcp.Ack != 166 {
				t.Fatalf("v6=%v TS peer FIN: ret %d flags %#x doff %d ack %d",
					v6, ret, tcpFlags(d.tcp), d.tcp.DataOffset, d.tcp.Ack)
			}
			if _, finTSEcr, ok := findTSOpt(d.tcp); !ok || finTSEcr != 1045 {
				t.Fatalf("v6=%v TS peer FIN tsecr=%d ok=%v, want 1045", v6, finTSEcr, ok)
			}
		}
	})

	t.Run("respond_with_vlan_reinserted", func(t *testing.T) {
		for _, v6 := range []bool{false, true} {
			objs := sharedTCPServerObjs(t)
			want := nonPeriodicPayload(137)
			setupServerRespond(t, objs, v6, false, 64, want, 0)
			zero := uint32(0)
			var cfg BpfTcpSrvCfg
			if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg.VlanId = testVlanID
			cfg.VlanPcp = 5
			if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
				t.Fatal(err)
			}

			ipHdrLen := 20
			if v6 {
				ipHdrLen = 40
			}

			// Untagged SYN (rx-vlan-offload) -> SYN-ACK with 802.1Q tag re-inserted.
			ret, d := srvRun(t, objs, toServer(v6, 100, 0, tcpSYN, 0))
			if ret != xdpTx || d.vlan == nil || d.vlan.VLANIdentifier != testVlanID || d.vlan.Priority != 5 {
				t.Fatalf("v6=%v VLAN SYN-ACK: ret %d vlan=%+v", v6, ret, d.vlan)
			}
			iss := d.tcp.Seq
			if ret, _ := srvRun(t, objs, toServer(v6, 101, iss+1, tcpACK, 0)); ret != xdpDrop {
				t.Fatalf("v6=%v VLAN handshake ACK: ret %d", v6, ret)
			}

			// Untagged 64B request -> 137B response with 802.1Q tag pushed after payload write.
			ret, out := runProg(t, objs.XdpRxTcpServer, buildSeg(t, toServer(v6, 101, iss+1, tcpACK|tcpPSH, 64)))
			if ret != xdpTx || len(out) != 14+4+ipHdrLen+20+137 {
				t.Fatalf("v6=%v VLAN untagged req: ret %d len %d, want %d", v6, ret, len(out), 14+4+ipHdrLen+20+137)
			}
			d = decode(t, out)
			if d.vlan == nil || d.vlan.VLANIdentifier != testVlanID || d.vlan.Priority != 5 {
				t.Fatalf("v6=%v VLAN tag missing on response: %+v", v6, d.vlan)
			}
			if !bytes.Equal(d.eth.SrcMAC, macB) || !bytes.Equal(d.eth.DstMAC, macA) {
				t.Fatalf("v6=%v MACs corrupted after push_vlan: %s -> %s", v6, d.eth.SrcMAC, d.eth.DstMAC)
			}
			if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("v6=%v VLAN response TCP/payload invalid: flags=%#x seq=%d ack=%d len=%d",
					v6, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
			}

			// Tagged 64B round-2 request -> response keeps single 802.1Q tag (no double tag).
			taggedReq := toServer(v6, 165, iss+138, tcpACK|tcpPSH, 64)
			taggedReq.vlan = testVlanID
			ret, out = runProg(t, objs.XdpRxTcpServer, buildSeg(t, taggedReq))
			if ret != xdpTx || len(out) != 14+4+ipHdrLen+20+137 {
				t.Fatalf("v6=%v VLAN tagged req: ret %d len %d", v6, ret, len(out))
			}
			d = decode(t, out)
			if d.vlan == nil || d.vlan.VLANIdentifier != testVlanID || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("v6=%v VLAN tagged response invalid: vlan=%+v len=%d", v6, d.vlan, len(d.tcp.Payload))
			}
		}
	})
}

func mssOpt(mss uint16) layers.TCPOption {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, mss)
	return layers.TCPOption{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: b}
}

func handshakeWithOpts(t *testing.T, objs *BpfObjects, v6 bool, synOpts []layers.TCPOption, ackOpts []layers.TCPOption) (uint32, uint32) {
	t.Helper()
	syn := toServer(v6, 100, 0, tcpSYN, 0)
	syn.opts = synOpts
	ret, d := srvRun(t, objs, syn)
	if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 101 {
		t.Fatalf("SYN: ret %d", ret)
	}
	iss := d.tcp.Seq
	synTSVal, _, _ := findTSOpt(d.tcp)
	hAck := toServer(v6, 101, iss+1, tcpACK, 0)
	hAck.opts = ackOpts
	if len(ackOpts) == 0 && synTSVal != 0 {
		hAck.opts = []layers.TCPOption{tsOpt(1010, synTSVal)}
	}
	if ret, _ := srvRun(t, objs, hAck); ret != xdpDrop {
		t.Fatalf("handshake ACK: ret %d, want XDP_DROP", ret)
	}
	return iss, synTSVal
}

func TestTcpServerRespondRound1Fixes(t *testing.T) {
	t.Run("half_close_fin_while_resp_in_flight", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)

		// 1. 64B request triggers 80B response: [iss+1, iss+81), ack=165.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 2. Peer half-closes immediately (nc -N / shutdown) before seeing the response:
		// separate FIN|ACK at seq=165, ack=iss+1. Per RFC 9293, accept the in-order FIN,
		// advance to TS_LAST_ACK, and send FIN|ACK at seq=iss+81, ack=166 (no duplicate response).
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 166 || len(d.tcp.Payload) != 0 {
			t.Fatalf("half-close FIN: ret %d flags %#x seq %d ack %d payload %d, want bare FIN|ACK seq=%d ack=166",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), iss+81)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsLastAck || f.RcvNxt != 166 || f.SndUna != iss+1 || f.SndNxt != iss+82 || f.RespInFlight != 80 {
			t.Fatalf("flow after half-close FIN: ok=%v %+v", ok, f)
		}

		// 3. If the initial 80B response was lost, the peer sees seq=iss+81 > iss+1 and sends
		// a duplicate ACK (seq=166, ack=iss+1, no data, no FIN): responder resends 80B + FIN.
		ret, d = srvRun(t, objs, toServer(false, 166, iss+1, tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("dup-ACK resend in LAST_ACK: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// 4. Final ACK covering response + FIN (ack=iss+82) closes and deletes the flow.
		if ret, _ := srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("final ACK: ret %d, want XDP_DROP", ret)
		}
		if _, ok := srvFlow(t, objs, false); ok {
			t.Fatal("flow entry still present after final ACK")
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.BytesSent != 80 {
			t.Fatalf("final stats: %+v", st)
		}
	})

	t.Run("simultaneous_close_fin_while_resp_in_flight", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss := handshake(t, objs, false)

		// 1. 64B request with --tcp-close-after 1 emits 80B + FIN -> TS_FIN_WAIT (snd_nxt = iss+82).
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
			t.Fatalf("resp+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 2. Simultaneous close: peer sent FIN|ACK with ack=iss+1 before receiving resp+FIN.
		// Never answer with a bare ACK while our FIN is unacknowledged: answer with FIN|ACK
		// at seq=iss+81, ack=166 so a peer that lost resp+FIN sees an out-of-order FIN and
		// replies with a duplicate ACK.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 166 || len(d.tcp.Payload) != 0 {
			t.Fatalf("simultaneous FIN with ack=iss+1: ret %d flags %#x seq %d ack %d payload %d, want FIN|ACK seq=%d ack=166",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), iss+81)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsLastAck || f.RcvNxt != 166 || f.RespInFlight != 80 {
			t.Fatalf("flow after simultaneous FIN: ok=%v %+v", ok, f)
		}

		// 3. Peer (in CLOSING) ACKs our response + FIN (seq=166, ack=iss+82) -> entry deleted, closed=1.
		if ret, _ := srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("closing ACK: ret %d, want XDP_DROP", ret)
		}
		if _, ok := srvFlow(t, objs, false); ok {
			t.Fatal("flow entry still present after CLOSING ACK")
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 0 {
			t.Fatalf("stats after simultaneous close: %+v", st)
		}
	})

	t.Run("pipelined_requests_while_resp_in_flight", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 100, want, 0)
		iss := handshake(t, objs, false)

		// Request 1 (100B == Q) -> Response 1 at [iss+1, iss+81), ack=201.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100))
		if ret != xdpTx || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp 1: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}

		// Pipelined 40B (< Q=100) with ack=iss+1 (Response 1 still unacked):
		// one request at a time, so bytes are NOT accepted (rcv_nxt stays 201, req_bytes stays 0),
		// and Response 1 is resent carrying ack=201 (counted in resp_retransmits).
		ret, d = srvRun(t, objs, toServer(false, 201, iss+1, tcpACK|tcpPSH, 40))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("pipelined 40B: ret %d flags %#x seq %d ack %d payload %d, want resent resp 1 ack=201",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 201 || f.ReqBytes != 0 || f.BytesRcvd != 100 || f.SndUna != iss+1 || f.SndNxt != iss+81 || f.RespInFlight != 80 {
			t.Fatalf("flow after unaccepted pipelined 40B: ok=%v %+v", ok, f)
		}

		// Pipelined 60B (241..301) arriving behind the unaccepted 201..241 is out of order (seq > rcv_nxt=201):
		// answered with a pure duplicate ACK (no payload) at seq=iss+81, ack=201.
		ret, d = srvRun(t, objs, toServer(false, 241, iss+1, tcpACK|tcpPSH, 60))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 201 || len(d.tcp.Payload) != 0 {
			t.Fatalf("pipelined OOO 60B: ret %d flags %#x seq %d ack %d len %d, want pure dup-ACK ack=201",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// Peer receives Response 1 and sends pure ACK (seq=301, ack=iss+81) -> clears RespInFlight.
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK of resp 1: ret %d, want XDP_DROP", ret)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 201 || f.SndUna != iss+81 || f.RespInFlight != 0 || f.RespsSent != 1 {
			t.Fatalf("after ACK of resp 1: ok=%v %+v", ok, f)
		}

		// Peer's RTO retransmits the unacknowledged 201..301 (with ack=iss+81) -> accepted and answered with Response 2.
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("retransmitted req 2: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// Pure ACK of Response 2 (ack=iss+161) clears RespInFlight.
		if ret, _ := srvRun(t, objs, toServer(false, 301, iss+161, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK of resp 2: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 2 || st.RespRetransmits != 1 || st.OutOfOrder != 1 || st.DupAcksSent != 1 || st.BytesSent != 160 || st.BytesRcvd != 200 {
			t.Fatalf("pipelined stats: %+v", st)
		}
	})

	t.Run("peer_mss_from_syn_and_rfc9293_defaults", func(t *testing.T) {
		// RFC 9293 default MSS without option: 536 for IPv4, 1220 for IPv6.
		for _, tc := range []struct {
			name string
			v6   bool
			opts []layers.TCPOption
			ts   bool
			maxR int
		}{
			{"v4_no_mss_opt", false, nil, false, 536},
			{"v6_no_mss_opt", true, nil, false, 1220},
			{"v4_explicit_mss_600_no_ts", false, []layers.TCPOption{mssOpt(600)}, false, 600},
			{"v4_explicit_mss_600_with_ts", false, []layers.TCPOption{mssOpt(600), tsOpt(1000, 0)}, true, 600 - 12},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// Exact maxR fits and sends response.
				objs := sharedTCPServerObjs(t)
				fitPayload := deterministicPayload(tc.maxR)
				setupServerRespond(t, objs, tc.v6, false, 64, fitPayload, 0)
				iss, synTS := handshakeWithOpts(t, objs, tc.v6, tc.opts, nil)
				req := toServer(tc.v6, 101, iss+1, tcpACK|tcpPSH, 64)
				if tc.ts {
					req.opts = []layers.TCPOption{tsOpt(1020, synTS)}
				}
				ret, d := srvRun(t, objs, req)
				if ret != xdpTx || len(d.tcp.Payload) != tc.maxR {
					t.Fatalf("R=%d should fit peer MSS: ret=%d payload=%d", tc.maxR, ret, len(d.tcp.Payload))
				}

				// maxR + 1 exceeds peer MSS minus TCP options: suppressed with bare ACK, ResponsesSent == 0, BuildErrors == 0.
				objs = sharedTCPServerObjs(t)
				tooBig := deterministicPayload(tc.maxR + 1)
				setupServerRespond(t, objs, tc.v6, false, 64, tooBig, 1)
				iss, synTS = handshakeWithOpts(t, objs, tc.v6, tc.opts, nil)
				req = toServer(tc.v6, 101, iss+1, tcpACK|tcpPSH, 64)
				if tc.ts {
					req.opts = []layers.TCPOption{tsOpt(1020, synTS)}
				}
				ret, d = srvRun(t, objs, req)
				if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 165 || len(d.tcp.Payload) != 0 {
					t.Fatalf("R=%d should exceed peer MSS: ret=%d flags=%#x ack=%d payload=%d",
						tc.maxR+1, ret, tcpFlags(d.tcp), d.tcp.Ack, len(d.tcp.Payload))
				}
				if st := srvStats(t, objs); st.RespTooLarge != 1 || st.ResponsesSent != 0 || st.BytesSent != 0 || st.BuildErrors != 0 {
					t.Fatalf("R=%d stats: %+v", tc.maxR+1, st)
				}
			})
		}
	})

	t.Run("build_failure_leaves_flow_and_response_counters_unchanged", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		zero := uint32(0)
		var cfg BpfTcpSrvCfg
		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.Mtu = 9000
		cfg.Mss = 2500
		// RespBytes > TCP_SRV_MAX_RESP (2048) passes tcp_srv_resp_fits when peer MSS and
		// MTU are large enough, then fails deterministically inside tcp_srv_build_reply.
		cfg.RespBytes = 2049
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		iss, _ := handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(2500)}, nil)

		ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpDrop {
			t.Fatalf("ret = %d, want XDP_DROP on reply build failure", ret)
		}
		f, ok := srvFlow(t, objs, false)
		if !ok || f.State != tsEstablished || f.SndNxt != iss+1 || f.RespInFlight != 0 || f.RespsSent != 0 || f.FinSent != 0 {
			t.Fatalf("build failure left flow as if response was sent: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.BuildErrors != 1 || st.ResponsesSent != 0 || st.BytesSent != 0 || st.FinSent != 0 {
			t.Fatalf("build failure stats: %+v, want build_errors=1 responses=0 bytes_sent=0 fin_sent=0", st)
		}
	})

	t.Run("zero_and_small_window_dupack_no_resend", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		// Handshake WITHOUT Window Scale (peer_wscale = 0) and peer MSS = 1460.
		iss, _ := handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(1460)}, nil)

		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || len(d.tcp.Payload) != 80 {
			t.Fatalf("initial resp: ret %d len %d", ret, len(d.tcp.Payload))
		}

		// Synthetic window-shrink boundary probe (Linux does not shrink its advertised window
		// without receiving data): duplicate-data retransmissions of 101..165 exercise the
		// < R suppression and >= R resend boundary in tcp_srv_retrans_inflight while keeping
		// the flow alive. (Linux zero-window payload drop + pure-ACK window update recovery is
		// covered in TestTcpServerRespondRound5Fixes/zero_window_response_drop_recovers_on_window_update.)
		wantStats := srvStats(t, objs)
		zw := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		zw.win = 0
		if ret, _ := srvRun(t, objs, zw); ret != xdpDrop {
			t.Fatalf("zero-window retransmit: ret %d, want XDP_DROP", ret)
		}
		// Retransmission advertising a window smaller than R (79 < 80) -> must NOT resend, flow stays alive.
		small := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		small.win = 79
		if ret, _ := srvRun(t, objs, small); ret != xdpDrop {
			t.Fatalf("small-window (79 < 80) retransmit: ret %d, want XDP_DROP", ret)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RespInFlight != 80 {
			t.Fatalf("flow after small-window retransmits: ok=%v %+v", ok, f)
		}

		wantStats.RespWndSuppressed += 2
		if got := srvStats(t, objs); got != wantStats {
			t.Fatalf("small windows: got %+v, want %+v", got, wantStats)
		}
		// A coalesced retransmission with FIN must leave the FIN unaccepted.
		small.flags |= tcpFIN
		if ret, _ := srvRun(t, objs, small); ret != xdpDrop {
			t.Fatalf("small window with FIN: got %d, want XDP_DROP", ret)
		}
		wantStats.RespWndSuppressed++
		if got := srvStats(t, objs); got != wantStats {
			t.Fatalf("small window with FIN: got %+v, want %+v", got, wantStats)
		}

		// Retransmission with window opened to 80 (>= R) -> resends the 80B response!
		open := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		open.win = 80
		ret, d = srvRun(t, objs, open)
		if ret != xdpTx || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("window-open retransmit (win=80): ret %d seq %d ack %d len %d",
				ret, d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if st := srvStats(t, objs); st.RespWndSuppressed != 3 || st.RespRetransmits != 1 || st.ResponsesSent != 1 {
			t.Fatalf("window-open stats: %+v", st)
		}

		// Window Scale check (RFC 7323): with WS=2, raw win=19 scales to 76 (< 80) -> drop;
		// raw win=20 scales to 80 (== R) -> resend.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		ws2 := layers.TCPOption{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{2}}
		iss, _ = handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(1460), ws2}, nil)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("WS=2 initial resp: ret %d", ret)
		}
		scaledSmall := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		scaledSmall.win = 19 // 19 << 2 = 76 < 80
		if ret, _ := srvRun(t, objs, scaledSmall); ret != xdpDrop {
			t.Fatalf("WS=2 scaled win 76 < 80: ret %d, want XDP_DROP", ret)
		}
		scaledFit := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		scaledFit.win = 20 // 20 << 2 = 80 == R
		if ret, d = srvRun(t, objs, scaledFit); ret != xdpTx || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("WS=2 scaled win 80 == R: ret %d len %d", ret, len(d.tcp.Payload))
		}
	})

	t.Run("mtu_overflow_does_not_count_build_errors", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(1420)
		setupServerRespond(t, objs, false, true, 64, want, 0)

		outerSrcMAC := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
		outerDstMAC := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
		outerSrc4 := net.IP{10, 0, 0, 1}
		outerDst4 := net.IP{10, 0, 0, 2}
		wrapVXLAN4 := func(inner []byte) []byte {
			vx := []byte{0x08, 0, 0, 0, 0, 0, 88, 0}
			return wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
				wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(50000, 4789, append(vx, inner...))))
		}

		syn := toServer(false, 100, 0, tcpSYN, 0)
		syn.opts = []layers.TCPOption{mssOpt(1460)}
		ret, out := runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, syn)))
		if ret != xdpTx {
			t.Fatalf("SYN: ret %d", ret)
		}
		iss := decode(t, out[50:]).tcp.Seq
		if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
			t.Fatalf("handshake ACK: ret %d", ret)
		}
		ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))))
		if ret != xdpTx || len(decode(t, out[50:]).tcp.Payload) != 0 {
			t.Fatalf("VXLAN MTU overflow: ret %d", ret)
		}
		if st := srvStats(t, objs); st.RespTooLarge != 1 || st.BuildErrors != 0 {
			t.Fatalf("MTU overflow stats: resp_too_large=%d build_errors=%d, want 1/0", st.RespTooLarge, st.BuildErrors)
		}
	})
}

func TestTcpServerRespondRound2Fixes(t *testing.T) {
	t.Run("simultaneous_close_fin_wait_no_loss_and_loss", func(t *testing.T) {
		want := deterministicPayload(80)

		// 1. No-loss variant: request 101..165 -> [S+1, S+81)+FIN (ack 165);
		// crossing peer FIN seq=165 ack=S+1 -> FIN|ACK seq=S+81 ack=166;
		// peer CLOSING ACK seq=166 ack=S+82 -> closed=1, resp_retransmits=0.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss := handshake(t, objs, false)
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
			t.Fatalf("no-loss resp+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 166 || len(d.tcp.Payload) != 0 {
			t.Fatalf("no-loss crossing FIN: ret %d flags %#x seq %d ack %d len %d, want FIN|ACK seq=%d ack=166",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), iss+81)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("no-loss closing ACK: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 0 {
			t.Fatalf("no-loss stats: %+v", st)
		}

		// 2. Loss variant: response+FIN [S+1, S+81)+FIN is lost on the wire.
		// Peer sends crossing FIN seq=165 ack=S+1 -> responder answers FIN|ACK seq=S+81 ack=166.
		// Because seq=S+81 > peer RCV.NXT (S+1) and FIN occupies sequence space, peer sends an
		// immediate duplicate ACK (seq=166, ack=S+1), which must bring back [S+1, S+81)+FIN.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss = handshake(t, objs, false)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("loss resp+FIN: ret %d", ret)
		}
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 166 || len(d.tcp.Payload) != 0 {
			t.Fatalf("loss crossing FIN: ret %d flags %#x seq %d ack %d len %d, want FIN|ACK seq=%d ack=166",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), iss+81)
		}
		ret, d = srvRun(t, objs, toServer(false, 166, iss+1, tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("dup-ACK after lost resp+FIN: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("loss final ACK: ret %d, want XDP_DROP", ret)
		}
		if _, ok := srvFlow(t, objs, false); ok {
			t.Fatal("flow entry still present after final ACK")
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.BytesSent != 80 {
			t.Fatalf("loss simultaneous close stats: %+v", st)
		}
	})

	t.Run("established_half_close_no_loss_and_loss", func(t *testing.T) {
		want := deterministicPayload(80)

		// 1. No loss: one 80B response, peer FIN while response in flight -> our FIN at seq=S+81
		// (immediately following [S+1, S+81), no duplicate response), final ACK S+82 closes.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("no-loss resp: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 166 || len(d.tcp.Payload) != 0 {
			t.Fatalf("no-loss peer FIN: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("no-loss final ACK: ret %d", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 0 || st.BytesSent != 80 {
			t.Fatalf("no-loss half-close stats: %+v", st)
		}

		// 2. Response lost: our FIN at S+81 causes peer dup-ACK (seq=166, ack=S+1) -> resends [S+1, S+81)+FIN.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss = handshake(t, objs, false)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("loss resp: ret %d", ret)
		}
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 166 {
			t.Fatalf("loss peer FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		ret, d = srvRun(t, objs, toServer(false, 166, iss+1, tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("loss dup-ACK recovery: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("loss final ACK: ret %d", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.BytesSent != 80 {
			t.Fatalf("loss half-close stats: %+v", st)
		}
	})

	t.Run("pipelined_requests_principal2_seq_a_both_lost", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 100, want, 0)
		iss := handshake(t, objs, false)

		// 1. Request 1 (101..201) -> Response 1 [S+1, S+81) ack=201 (lost).
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100)); ret != xdpTx {
			t.Fatalf("req 1: ret %d", ret)
		}
		// 2. Pipelined Request 2 (201..301, ack=S+1) while Response 1 is unacknowledged:
		// not accepted (rcv_nxt stays 201), resends Response 1 [S+1, S+81) ack=201 (suppose also lost).
		ret, d := srvRun(t, objs, toServer(false, 201, iss+1, tcpACK|tcpPSH, 100))
		if ret != xdpTx {
			t.Fatalf("req 2 while resp 1 unacked: ret %d, want XDP_TX (resent resp 1 ack=201)", ret)
		}
		if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("req 2 while resp 1 unacked: flags %#x seq %d ack %d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 3. Peer RTO resends Request 1 (101..201, ack=S+1): resends Response 1 [S+1, S+81) ack=201 (arrives at peer).
		ret, d = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("RTO req 1 resend: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 4. Peer receives Response 1 (ack=201), sends quickack S+81 (seq=301, ack=S+81) -> clears RespInFlight,
		// and in RTO loss recovery immediately retransmits the next unacknowledged segment 201..301 below.
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("seq A ACK S+81: ret %d, want XDP_DROP", ret)
		}

		// 5. Peer in loss recovery immediately retransmits Request 2 (201..301, ack=S+81) -> accepted,
		// emits Response 2 [S+81, S+161) ack=301 (lost).
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("seq A RTO req 2 -> resp 2: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// 6. Because Response 2 was lost, Request 2 (201..301) is still unacknowledged at the peer:
		// peer's next RTO retransmits Request 2 (201..301, ack=S+81) -> resends Response 2 [S+81, S+161) ack=301.
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("seq A RTO req 2 resend of resp 2: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+161, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("seq A final ACK: ret %d", ret)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 2 || st.RespRetransmits != 3 || st.BytesSent != 160 || st.BytesRcvd != 200 {
			t.Fatalf("seq A stats: %+v", st)
		}
	})

	t.Run("pipelined_requests_principal2_seq_b_resp2_and_ack1_lost", func(t *testing.T) {
		want := deterministicPayload(80)

		// Subcase B1: Response 1 arrives at peer, Request 2 (201..301, ack=S+1) was pipelined while
		// Response 1 was unacked (not accepted, resent Response 1 with ack=201), and peer's pure ACK
		// of Response 1 (seq=301, ack=S+81) is lost. Peer RTO retransmits Request 2 (201..301, ack=S+81):
		// responder processes ack=S+81 first, accepts 201..301, and emits Response 2 [S+81, S+161) ack=301.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 100, want, 0)
		iss := handshake(t, objs, false)
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100)); ret != xdpTx {
			t.Fatalf("B1 req 1: ret %d", ret)
		}
		ret, d := srvRun(t, objs, toServer(false, 201, iss+1, tcpACK|tcpPSH, 100))
		if ret != xdpTx {
			t.Fatalf("B1 pipelined req 2: ret %d, want XDP_TX (resent resp 1 ack=201)", ret)
		}
		if d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("B1 pipelined req 2: seq %d ack %d", d.tcp.Seq, d.tcp.Ack)
		}
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("B1 RTO req 2 with ack=S+81: ret %d flags %#x seq %d ack %d len %d, want resp 2",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+161, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("B1 ACK resp 2: ret %d", ret)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 2 || st.RespRetransmits != 1 || st.BytesRcvd != 200 {
			t.Fatalf("B1 stats: %+v", st)
		}

		// Subcase B2: Peer's pure ACK S+81 arrives, peer RTO retransmits unacknowledged Request 2
		// (201..301, ack=S+81) which emits Response 2 [S+81, S+161) ack=301, and Response 2 is LOST.
		// Peer's next RTO retransmits 201..301 with ack=S+81 -> responder resends Response 2.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 100, want, 0)
		iss = handshake(t, objs, false)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100)); ret != xdpTx {
			t.Fatalf("B2 req 1: ret %d", ret)
		}
		if ret, d = srvRun(t, objs, toServer(false, 201, iss+1, tcpACK|tcpPSH, 100)); ret != xdpTx || d.tcp.Ack != 201 {
			t.Fatalf("B2 pipelined req 2: ret %d ack %d", ret, d.tcp.Ack)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("B2 pure ACK S+81: ret %d, want XDP_DROP", ret)
		}
		// Peer RTO retransmits unacknowledged 201..301 -> emits Response 2 (lost on wire).
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 100))
		if ret != xdpTx || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("B2 initial resp 2: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}
		// Peer's next RTO retransmits 201..301 with ack=S+81 -> resends Response 2.
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("B2 RTO req 2 resend of resp 2: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+161, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("B2 final ACK: ret %d", ret)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 2 || st.RespRetransmits != 2 || st.BytesRcvd != 200 {
			t.Fatalf("B2 stats: %+v", st)
		}
	})

	t.Run("data_below_q_while_resp_in_flight_resp_lost", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 100, want, 0)
		iss := handshake(t, objs, false)

		// Request 1 (101..201) -> Response 1 [S+1, S+81) ack=201 (lost).
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100)); ret != xdpTx {
			t.Fatalf("req 1: ret %d", ret)
		}

		// Peer sends 40B (< Q=100) at 201..241 with ack=S+1 while Response 1 is unacknowledged:
		// under rule 1, new data is NOT accepted (rcv_nxt stays 201, req_bytes stays 0), and
		// Response 1 is resent carrying ack=201 (resp_retransmits=1).
		ret, d := srvRun(t, objs, toServer(false, 201, iss+1, tcpACK|tcpPSH, 40))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("40B < Q while resp in flight: ret %d flags %#x seq %d ack %d len %d, want resent resp 1 ack=201",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if st := srvStats(t, objs); st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.BytesRcvd != 100 {
			t.Fatalf("stats after 40B resend: %+v", st)
		}

		// Peer receives Response 1 and ACKs S+81 -> idle with rcv_nxt=201.
		if ret, _ = srvRun(t, objs, toServer(false, 241, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK S+81: ret %d", ret)
		}
		// Peer RTO retransmits unacknowledged 40B (201..241, ack=S+81) -> accepted (ReqBytes=40, bare ACK 241).
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 40))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 241 || len(d.tcp.Payload) != 0 {
			t.Fatalf("retransmitted 40B: ret %d flags %#x seq %d ack %d len %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		// Remaining 60B (241..301) completes Q=100 -> emits Response 2 [S+81, S+161) ack=301.
		ret, d = srvRun(t, objs, toServer(false, 241, iss+81, tcpACK|tcpPSH, 60))
		if ret != xdpTx || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("remaining 60B: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}
	})

	t.Run("data_in_fin_wait_resp_plus_fin_lost", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss := handshake(t, objs, false)

		// Request 1 (101..165) with --tcp-close-after 1 -> [S+1, S+81)+FIN ack=165 (lost).
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("req 1: ret %d", ret)
		}

		// Peer sends 40B more data (165..205, ack=S+1) in FIN_WAIT while response+FIN is still unacknowledged:
		// under rule 1, new data is not accepted (rcv_nxt stays 165) and [S+1, S+81)+FIN is resent with ack=165.
		ret, d := srvRun(t, objs, toServer(false, 165, iss+1, tcpACK|tcpPSH, 40))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("data in FIN_WAIT while resp+FIN unacked: ret %d flags %#x seq %d ack %d len %d, want resent resp+FIN ack=165",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 165 || f.BytesRcvd != 64 || f.RespInFlight != 80 {
			t.Fatalf("flow after unaccepted FIN_WAIT data: ok=%v %+v", ok, f)
		}

		// Peer receives [S+1, S+81)+FIN and retransmits its unacknowledged 40B (165..205, ack=S+82) ->
		// accepted in FIN_WAIT (rcv_nxt=205, no new response after FIN) and answered with ACK 205.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+82, tcpACK|tcpPSH, 40))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+82 || d.tcp.Ack != 205 || len(d.tcp.Payload) != 0 {
			t.Fatalf("retransmitted 40B in FIN_WAIT: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// Peer sends its own FIN (seq=205, ack=S+82) -> TS_TIME_WAIT, closed=1.
		ret, d = srvRun(t, objs, toServer(false, 205, iss+82, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+82 || d.tcp.Ack != 206 {
			t.Fatalf("peer FIN after recovery: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.BytesRcvd != 104 {
			t.Fatalf("FIN_WAIT data loss stats: %+v", st)
		}
	})

	t.Run("build_failure_changes_no_flow_field_and_retransmit_succeeds", func(t *testing.T) {
		want := deterministicPayload(80)
		zero := uint32(0)

		// 1. Single-segment request with --tcp-close-after 1: failed build leaves every flow field
		// untouched (send and receive side), drops the segment, counts build_errors=1, and the
		// peer's retransmitted request then triggers and receives the 80B+FIN response.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		var cfg BpfTcpSrvCfg
		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.Mtu = 9000
		cfg.Mss = 2500
		cfg.RespBytes = 2049 // passes tcp_srv_resp_fits, fails inside tcp_srv_build_reply
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		iss, _ := handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(2500)}, nil)
		before, ok := srvFlow(t, objs, false)
		if !ok {
			t.Fatal("missing flow after handshake")
		}

		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpDrop {
			t.Fatalf("failed build: ret %d, want XDP_DROP", ret)
		}
		afterFail, ok := srvFlow(t, objs, false)
		if !ok || afterFail != before {
			t.Fatalf("failed build mutated flow:\ngot  %+v\nwant %+v", afterFail, before)
		}
		if st := srvStats(t, objs); st.BuildErrors != 1 || st.BytesRcvd != 0 || st.DataSegs != 0 || st.ResponsesSent != 0 || st.FinSent != 0 {
			t.Fatalf("stats after failed build: %+v", st)
		}

		// Peer retransmits the 64B request once the reply can be built: gets 80B+FIN.
		cfg.RespBytes = uint16(len(want))
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("retransmitted request after build failure: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if st := srvStats(t, objs); st.BuildErrors != 1 || st.ResponsesSent != 1 || st.BytesSent != 80 || st.BytesRcvd != 64 || st.DataSegs != 1 {
			t.Fatalf("stats after retransmitted request succeeded: %+v", st)
		}

		// 2. Partial ReqBytes=32 + piggybacked peer FIN on the completing 32B segment:
		// failed build must roll back rcv_nxt, bytes_rcvd, req_bytes, and fin received.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.Mtu = 9000
		cfg.Mss = 2500
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		iss, _ = handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(2500)}, nil)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 32)); ret != xdpTx {
			t.Fatalf("first 32B: ret %d", ret)
		}
		before32, ok := srvFlow(t, objs, false)
		if !ok || before32.RcvNxt != 133 || before32.ReqBytes != 32 || before32.BytesRcvd != 32 {
			t.Fatalf("flow after 32B: ok=%v %+v", ok, before32)
		}
		cfg.RespBytes = 2049
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 133, iss+1, tcpFIN|tcpACK|tcpPSH, 32)); ret != xdpDrop {
			t.Fatalf("failed 32B+FIN build: ret %d, want XDP_DROP", ret)
		}
		afterFail32, ok := srvFlow(t, objs, false)
		if !ok || afterFail32 != before32 {
			t.Fatalf("failed 32B+FIN build mutated flow:\ngot  %+v\nwant %+v", afterFail32, before32)
		}
		if st := srvStats(t, objs); st.BuildErrors != 1 || st.FinRcvd != 0 || st.FinSent != 0 || st.BytesRcvd != 32 {
			t.Fatalf("stats after failed 32B+FIN: %+v", st)
		}
		cfg.RespBytes = uint16(len(want))
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		ret, d = srvRun(t, objs, toServer(false, 133, iss+1, tcpFIN|tcpACK|tcpPSH, 32))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("retransmitted 32B+FIN: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
	})

	t.Run("malformed_mss_opt_len_ignored_respond_off_and_on", func(t *testing.T) {
		badMSSOpts := func(badLen int, extra ...layers.TCPOption) []layers.TCPOption {
			data := make([]byte, badLen-2)
			for i := range data {
				data[i] = 0x01 // small value so we can tell if it was erroneously parsed
			}
			opts := []layers.TCPOption{{OptionType: layers.TCPOptionKindMSS, OptionLength: uint8(badLen), OptionData: data}}
			for pad := (4 - (badLen % 4)) % 4; pad > 0; pad-- {
				opts = append(opts, layers.TCPOption{OptionType: layers.TCPOptionKindNop})
			}
			return append(opts, extra...)
		}

		// 1. --tcp-respond OFF: SYN and data carrying Kind=2 with length != 4 (len=3 and len=5)
		// must NOT be dropped as bad_len, and options following it (WS=7) must still be parsed.
		objs := sharedTCPServerObjs(t)
		setupServer(t, objs, false, 1, false)
		ws7 := layers.TCPOption{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}}
		syn := toServer(false, 100, 0, tcpSYN, 0)
		syn.opts = badMSSOpts(3, ws7)
		synFrame := buildSeg(t, syn)
		if synFrame[34+20] != 2 || synFrame[34+21] != 3 {
			t.Fatalf("expected wire option Kind=2 Len=3, got %x %x", synFrame[34+20], synFrame[34+21])
		}
		ret, out := runProg(t, objs.XdpRxTcpServer, synFrame)
		if ret != xdpTx {
			t.Fatalf("respond=off SYN with MSS len=3 dropped: ret %d, want XDP_TX (bad_len=%d)", ret, srvStats(t, objs).BadLen)
		}
		d := decode(t, out)
		iss := d.tcp.Seq
		if f, ok := srvFlow(t, objs, false); !ok || f.WscaleOk != 1 || f.PeerMss != 536 {
			t.Fatalf("respond=off flow after MSS len=3: ok=%v %+v", ok, f)
		}
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("respond=off handshake ACK: ret %d", ret)
		}
		dataSeg := toServer(false, 101, iss+1, tcpACK|tcpPSH, 100)
		dataSeg.opts = badMSSOpts(5)
		ret, d = srvRun(t, objs, dataSeg)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 201 {
			t.Fatalf("respond=off data with MSS len=5: ret %d ack %d", ret, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.BadLen != 0 || st.BytesRcvd != 100 {
			t.Fatalf("respond=off stats: %+v", st)
		}

		// 2. --tcp-respond ON: malformed MSS option (len=3 on IPv4, len=5 on IPv6) is ignored,
		// keeping the RFC 9293 default MSS (536 IPv4 / 1220 IPv6) without dropping the segment.
		for _, tc := range []struct {
			v6      bool
			badLen  int
			wantMSS uint16
		}{
			{false, 3, 536},
			{true, 5, 1220},
		} {
			objs = sharedTCPServerObjs(t)
			fitPayload := deterministicPayload(int(tc.wantMSS))
			setupServerRespond(t, objs, tc.v6, false, 64, fitPayload, 0)
			iss, _ = handshakeWithOpts(t, objs, tc.v6, badMSSOpts(tc.badLen), nil)
			if f, ok := srvFlow(t, objs, tc.v6); !ok || f.PeerMss != tc.wantMSS {
				t.Fatalf("v6=%v PeerMss = %d, want default %d", tc.v6, f.PeerMss, tc.wantMSS)
			}
			req := toServer(tc.v6, 101, iss+1, tcpACK|tcpPSH, 64)
			req.opts = badMSSOpts(2)
			ret, d = srvRun(t, objs, req)
			if ret != xdpTx || len(d.tcp.Payload) != int(tc.wantMSS) {
				t.Fatalf("v6=%v R=%d with ignored malformed MSS: ret %d len %d", tc.v6, tc.wantMSS, ret, len(d.tcp.Payload))
			}
			if st := srvStats(t, objs); st.BadLen != 0 || st.ResponsesSent != 1 {
				t.Fatalf("v6=%v stats: %+v", tc.v6, st)
			}
		}
	})
}

func TestTcpServerRespondRound3Fixes(t *testing.T) {
	t.Run("pipelined_request_while_resp_in_flight_resent_then_accepted", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 100, want, 0)
		iss := handshake(t, objs, false)

		// 1. Request 1 (101..201) -> Response 1 [S+1, S+81) ack=201.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp 1: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 2. Pipelined Request 2 (201..301, ack=S+1) arrives while Response 1 is unacknowledged:
		// NOT accepted (rcv_nxt stays 201, bytes_rcvd stays 100, req_bytes stays 0), and Response 1
		// is resent with ack=201 (counted in resp_retransmits).
		ret, d = srvRun(t, objs, toServer(false, 201, iss+1, tcpACK|tcpPSH, 100))
		if ret != xdpTx {
			t.Fatalf("pipelined req 2 while resp 1 in flight: ret %d, want XDP_TX (resent resp 1 ack=201)", ret)
		}
		if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 201 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("pipelined req 2 while resp 1 in flight: flags %#x seq %d ack %d len %d, want resent resp 1 ack=201",
				tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 201 || f.BytesRcvd != 100 || f.ReqBytes != 0 || f.SndUna != iss+1 || f.SndNxt != iss+81 || f.RespInFlight != 80 || f.RespsSent != 1 {
			t.Fatalf("flow after unaccepted pipelined req 2: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.BytesRcvd != 100 || st.DataSegs != 1 {
			t.Fatalf("stats after unaccepted pipelined req 2: %+v", st)
		}

		// 3. Peer ACKs Response 1 (seq=301, ack=S+81) -> clears RespInFlight, rcv_nxt remains 201.
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK of resp 1: ret %d, want XDP_DROP", ret)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 201 || f.RespInFlight != 0 || f.SndUna != iss+81 {
			t.Fatalf("flow after ACK of resp 1: ok=%v %+v", ok, f)
		}

		// 4. Peer's RTO retransmits Request 2 (201..301, ack=S+81) -> accepted and answered with Response 2 [S+81, S+161) ack=301.
		ret, d = srvRun(t, objs, toServer(false, 201, iss+81, tcpACK|tcpPSH, 100))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 301 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("retransmitted req 2: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 301, iss+161, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK of resp 2: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 2 || st.RespRetransmits != 1 || st.BytesSent != 160 || st.BytesRcvd != 200 || st.DataSegs != 2 {
			t.Fatalf("final stats: %+v", st)
		}
	})

	t.Run("principal_round3_three_requests_lost_ack_no_stall", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)

		// 1. Req 1 (101..165, ack=S+1) -> Resp 1 [S+1, S+81) ack=165.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("step 1 resp 1: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 2. Pipelined Req 2 (165..229, ack=S+1) while Resp 1 in flight -> not accepted, resends Resp 1 [S+1, S+81) ack=165.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx {
			t.Fatalf("step 2 pipelined req 2: ret %d, want XDP_TX (resent resp 1 ack=165)", ret)
		}
		if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("step 2 pipelined req 2: flags %#x seq %d ack %d", tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 3. Pipelined Req 3 (229..293, ack=S+1) behind unaccepted Req 2 -> OOO (229 > 165), pure dup-ACK (seq=S+81, ack=165, len=0).
		ret, d = srvRun(t, objs, toServer(false, 229, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 165 || len(d.tcp.Payload) != 0 {
			t.Fatalf("step 3 pipelined req 3 OOO: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// 4. Peer receives Resp 1 (ack=165), ACKs Resp 1 (seq=293, ack=S+81) -> clears RespInFlight,
		// and with only one dup-ACK so far waits for its RTO on 165..293.
		if ret, _ = srvRun(t, objs, toServer(false, 293, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("step 4 pure ACK S+81: ret %d, want XDP_DROP", ret)
		}

		// 5. On peer RTO, Linux tcp_retrans_collapse merges unacknowledged Req 2 + Req 3 into one
		// 128B segment (165..293, ack=S+81): responder accepts only up to the next Q boundary (229),
		// emits Resp 2 [S+81, S+161) ack=229, and leaves Req 3 (229..293) unacknowledged at the peer.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 128))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("step 5 collapsed RTO 165..293 -> resp 2: ret %d flags %#x seq %d ack %d len %d, want ack=229",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// 6. Peer receives Resp 2 (ack=229); even if any pure quickack S+161 is lost, Req 3 (229..293) is
		// still unacknowledged (peer SND.UNA == 229), so in loss recovery / RTO the peer sends 229..293
		// carrying ack=S+161: responder processes ack=S+161 first, accepts Req 3, and emits Resp 3
		// [S+161, S+241) ack=293 (suppose Resp 3 is ALSO lost once on the wire).
		ret, d = srvRun(t, objs, toServer(false, 229, iss+161, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+161 || d.tcp.Ack != 293 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("step 6 RTO req 3 after lost ACK S+161 -> resp 3: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// 7. If Resp 3 was also lost, Req 3 (229..293) is still unacknowledged at the peer, so peer's next
		// RTO retransmits Req 3 (229..293, ack=S+161) -> resends Resp 3 [S+161, S+241) ack=293.
		ret, d = srvRun(t, objs, toServer(false, 229, iss+161, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+161 || d.tcp.Ack != 293 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("step 7 RTO req 3 resend of resp 3: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}

		// 8. Peer receives Resp 3 and sends pure ACK (seq=293, ack=S+241) -> all 3 responses acknowledged, idle.
		if ret, _ = srvRun(t, objs, toServer(false, 293, iss+241, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("step 8 final ACK S+241: ret %d, want XDP_DROP", ret)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsEstablished || f.RespInFlight != 0 || f.RespsSent != 3 || f.SndUna != iss+241 || f.RcvNxt != 293 {
			t.Fatalf("final flow: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 3 || st.RespRetransmits != 2 || st.BytesSent != 240 || st.BytesRcvd != 192 {
			t.Fatalf("final 3-request pipeline stats: %+v", st)
		}
	})

	t.Run("pipelined_request_then_half_close_fin", func(t *testing.T) {
		want := deterministicPayload(80)

		// 1. Two pipelined requests followed by a separate half-close FIN (nc -N / shutdown(SHUT_WR)):
		// every completed request gets its response, then our FIN.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)

		// Req 1 (101..165) -> Resp 1 [S+1, S+81) ack=165.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("sep-FIN req 1: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}
		// Pipelined Req 2 (165..229, ack=S+1) -> not accepted, resends Resp 1 ack=165.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx {
			t.Fatalf("sep-FIN pipelined req 2: ret %d, want XDP_TX (resent resp 1 ack=165)", ret)
		}
		if d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("sep-FIN pipelined req 2: seq %d ack %d", d.tcp.Seq, d.tcp.Ack)
		}
		// Separate half-close FIN (seq=229, ack=S+1) -> OOO (229 > rcv_nxt=165), pure dup-ACK ack=165, stays ESTABLISHED.
		ret, d = srvRun(t, objs, toServer(false, 229, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 165 || len(d.tcp.Payload) != 0 {
			t.Fatalf("sep-FIN early FIN: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsEstablished || f.RcvNxt != 165 {
			t.Fatalf("sep-FIN flow after early FIN: ok=%v %+v", ok, f)
		}
		// Peer receives Resp 1, RTO retransmits Req 2 (165..229, ack=S+81) -> Resp 2 [S+81, S+161) ack=229.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("sep-FIN RTO req 2 -> resp 2: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		// With cwnd 1 after an RTO, Linux sends its unacknowledged FIN once Resp 2 (ack=229) arrives,
		// so the FIN carries ack=S+161 (after_data FIN path) -> LAST_ACK, our FIN at S+161 ack=230.
		ret, d = srvRun(t, objs, toServer(false, 229, iss+161, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+161 || d.tcp.Ack != 230 || len(d.tcp.Payload) != 0 {
			t.Fatalf("sep-FIN peer FIN (ack=S+161) -> our FIN: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		// Final ACK covering our FIN (seq=230, ack=S+162) closes cleanly.
		if ret, _ = srvRun(t, objs, toServer(false, 230, iss+162, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("sep-FIN final ACK: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 2 || st.BytesSent != 160 || st.BytesRcvd != 128 {
			t.Fatalf("sep-FIN stats: %+v", st)
		}

		// Variant 1b: a peer that sent Req 2 and FIN back-to-back before Resp 2 arrived (FIN carries
		// ack=S+81, on_inflight FIN path) also reaches LAST_ACK with our FIN at S+161 ack=230.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss = handshake(t, objs, false)
		srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		srvRun(t, objs, toServer(false, 165, iss+1, tcpACK|tcpPSH, 64))
		srvRun(t, objs, toServer(false, 229, iss+1, tcpFIN|tcpACK, 0))
		srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 64))
		ret, d = srvRun(t, objs, toServer(false, 229, iss+81, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+161 || d.tcp.Ack != 230 || len(d.tcp.Payload) != 0 {
			t.Fatalf("sep-FIN back-to-back peer FIN (ack=S+81): ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 230, iss+162, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("sep-FIN back-to-back final ACK: ret %d, want XDP_DROP", ret)
		}

		// 2. Pipelined Req 2 + FIN in one segment while Resp 1 is unacknowledged:
		// under rule 2, a FIN with new data while a response is unacked is not accepted;
		// once peer ACKs Resp 1 and retransmits Req 2 + FIN, Resp 2 + our FIN are sent.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss = handshake(t, objs, false)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("coalesced-FIN req 1: ret %d", ret)
		}
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpFIN|tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("coalesced-FIN pipelined req2+FIN while resp1 unacked: ret %d flags %#x seq %d ack %d len %d, want resent resp 1 ack=165",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsEstablished || f.RcvNxt != 165 || f.FinSent != 0 {
			t.Fatalf("coalesced-FIN flow after unaccepted req2+FIN: ok=%v %+v", ok, f)
		}
		// Peer receives Resp 1 and RTO retransmits Req 2 + FIN (165..229+FIN, ack=S+81) -> Resp 2 + our FIN (seq=S+81, ack=230).
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpFIN|tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 230 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("coalesced-FIN RTO req2+FIN: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 230, iss+162, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("coalesced-FIN final ACK: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 2 || st.BytesSent != 160 || st.BytesRcvd != 128 {
			t.Fatalf("coalesced-FIN stats: %+v", st)
		}

		// 3. --tcp-close-after 2 with 3 pipelined requests: FIN rides on the 2nd sent response.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 2)
		iss = handshake(t, objs, false)
		ret, d = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
			t.Fatalf("close-after-2 req 1: ret %d flags %#x", ret, tcpFlags(d.tcp))
		}
		// Pipelined Req 2 resends Resp 1 STILL WITHOUT FIN; pipelined Req 3 draws OOO dup-ACK.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
			t.Fatalf("close-after-2 pipelined req 2: ret %d flags %#x", ret, tcpFlags(d.tcp))
		}
		ret, d = srvRun(t, objs, toServer(false, 229, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || len(d.tcp.Payload) != 0 || d.tcp.Ack != 165 {
			t.Fatalf("close-after-2 pipelined req 3: ret %d flags %#x len %d", ret, tcpFlags(d.tcp), len(d.tcp.Payload))
		}
		// RTO Req 2 with ack=S+81 emits 2nd response WITH FIN -> TS_FIN_WAIT.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("close-after-2 2nd resp+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		// RTO Req 3 with ack=S+162 in FIN_WAIT is accepted with bare ACK (no 3rd response).
		ret, d = srvRun(t, objs, toServer(false, 229, iss+162, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Ack != 293 || len(d.tcp.Payload) != 0 {
			t.Fatalf("close-after-2 req 3 in FIN_WAIT: ret %d flags %#x ack %d len %d", ret, tcpFlags(d.tcp), d.tcp.Ack, len(d.tcp.Payload))
		}
		if st := srvStats(t, objs); st.ResponsesSent != 2 || st.FinSent != 1 {
			t.Fatalf("close-after-2 stats: %+v", st)
		}
	})

	t.Run("out_of_order_data_while_resp_in_flight_pure_dupack", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)

		// Req 1 (101..165) -> Resp 1 [S+1, S+81) ack=165 (in flight).
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp 1: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}

		// Peer's 165..229 was lost in the network; three subsequent segments (229..293, 293..357, 357..421)
		// arrive while Resp 1 is unacknowledged. Each must draw a pure duplicate ACK (no payload) at
		// seq=S+81, ack=165 so Linux counts 3 duplicate ACKs and fast-retransmits 165..229.
		for i, seq := range []uint32{229, 293, 357} {
			ret, d = srvRun(t, objs, toServer(false, seq, iss+1, tcpACK|tcpPSH, 64))
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 165 || len(d.tcp.Payload) != 0 {
				t.Fatalf("OOO seg %d (seq=%d): ret %d flags %#x seq %d ack %d len %d, want pure dup-ACK seq=%d ack=165",
					i+1, seq, ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), iss+81)
			}
		}
		if st := srvStats(t, objs); st.OutOfOrder != 3 || st.DupAcksSent != 3 || st.RespRetransmits != 0 || st.BytesRcvd != 64 {
			t.Fatalf("stats after 3 OOO segments: %+v", st)
		}

		// On fast retransmit, Linux tcp_retrans_collapse merges the unacknowledged 165..421 (4*Q = 256B)
		// into one segment (now carrying ack=S+81). Each step accepts Q=64B up to the next Q boundary,
		// so all four remaining requests (165..229, 229..293, 293..357, 357..421) get their responses.
		for k := uint32(0); k < 4; k++ {
			segSeq := 165 + k*64
			segLen := int(421 - segSeq)
			ackIn := iss + 81 + k*80
			wantRespSeq := ackIn
			wantAckOut := segSeq + 64
			ret, d = srvRun(t, objs, toServer(false, segSeq, ackIn, tcpACK|tcpPSH, segLen))
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != wantRespSeq || d.tcp.Ack != wantAckOut || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("collapsed fast-retransmit round %d (seq=%d len=%d): ret %d flags %#x seq %d ack %d len %d, want seq=%d ack=%d",
					k+2, segSeq, segLen, ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), wantRespSeq, wantAckOut)
			}
		}
		if st := srvStats(t, objs); st.ResponsesSent != 5 || st.BytesSent != 400 || st.BytesRcvd != 320 {
			t.Fatalf("stats after 4*Q collapsed recovery: %+v", st)
		}
	})

	t.Run("build_failure_on_handshake_completing_segment_counts_accepted_once", func(t *testing.T) {
		want := deterministicPayload(80)
		zero := uint32(0)

		// 1. Handshake-completing ACK + FIN (SYN_RCVD -> LAST_ACK, no response triggered):
		// when reply build fails, accepted (and every other counter except build_errors) must NOT
		// advance, flow stays SYN_RCVD, and the peer's retransmitted ACK + FIN counts accepted=1.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, true, false, 64, want, 0)
		ret, d := srvRun(t, objs, toServer(true, 100, 0, tcpSYN, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK {
			t.Fatalf("SYN: ret %d", ret)
		}
		iss := d.tcp.Seq
		beforeSynRcvd, ok := srvFlow(t, objs, true)
		if !ok || beforeSynRcvd.State != tsSynRcvd {
			t.Fatalf("expected SYN_RCVD flow: ok=%v %+v", ok, beforeSynRcvd)
		}
		beforeStats := srvStats(t, objs)

		var cfg BpfTcpSrvCfg
		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		// IpVersion=7 parses via IPv6 bare path, then fails deterministically in tcp_srv_reply_inner.
		cfg.IpVersion = 7
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		if ret, _ = srvRun(t, objs, toServer(true, 101, iss+1, tcpFIN|tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("failed handshake ACK+FIN build: ret %d, want XDP_DROP", ret)
		}
		afterFail, ok := srvFlow(t, objs, true)
		if !ok || afterFail != beforeSynRcvd {
			t.Fatalf("failed handshake ACK+FIN mutated flow:\ngot  %+v\nwant %+v", afterFail, beforeSynRcvd)
		}
		wantAfterFailStats := beforeStats
		wantAfterFailStats.BuildErrors = 1
		if gotStats := srvStats(t, objs); gotStats != wantAfterFailStats {
			t.Fatalf("failed handshake ACK+FIN changed counters other than build_errors:\ngot  %+v\nwant %+v", gotStats, wantAfterFailStats)
		}

		// Peer retransmits handshake-completing ACK + FIN once build succeeds -> accepted=1 (not 2!).
		cfg.IpVersion = 6
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		ret, d = srvRun(t, objs, toServer(true, 101, iss+1, tcpFIN|tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 102 {
			t.Fatalf("retransmitted handshake ACK+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.Accepted != 1 || st.FinRcvd != 1 || st.FinSent != 1 || st.BuildErrors != 1 {
			t.Fatalf("stats after retransmitted handshake ACK+FIN: %+v", st)
		}

		// 2. Handshake-completing ACK + 64B request with --tcp-close-after 1 (SYN_RCVD -> FIN_WAIT):
		// build failure rolls back SYN_RCVD and all counters except build_errors; retry counts accepted=1.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.Mtu = 9000
		cfg.Mss = 2500
		cfg.RespBytes = 2049
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		syn4 := toServer(false, 100, 0, tcpSYN, 0)
		syn4.opts = []layers.TCPOption{mssOpt(2500)}
		ret, d = srvRun(t, objs, syn4)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK {
			t.Fatalf("SYN4: ret %d", ret)
		}
		iss4 := d.tcp.Seq
		beforeSyn4, ok := srvFlow(t, objs, false)
		if !ok || beforeSyn4.State != tsSynRcvd {
			t.Fatalf("expected SYN_RCVD flow: ok=%v %+v", ok, beforeSyn4)
		}
		beforeStats4 := srvStats(t, objs)

		if ret, _ = srvRun(t, objs, toServer(false, 101, iss4+1, tcpACK|tcpPSH, 64)); ret != xdpDrop {
			t.Fatalf("failed handshake ACK+64B build: ret %d, want XDP_DROP", ret)
		}
		afterFail4, ok := srvFlow(t, objs, false)
		if !ok || afterFail4 != beforeSyn4 {
			t.Fatalf("failed handshake ACK+64B mutated flow:\ngot  %+v\nwant %+v", afterFail4, beforeSyn4)
		}
		wantStats4 := beforeStats4
		wantStats4.BuildErrors = 1
		if gotStats := srvStats(t, objs); gotStats != wantStats4 {
			t.Fatalf("failed handshake ACK+64B changed counters:\ngot  %+v\nwant %+v", gotStats, wantStats4)
		}

		cfg.RespBytes = uint16(len(want))
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		ret, d = srvRun(t, objs, toServer(false, 101, iss4+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss4+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("retransmitted handshake ACK+64B: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.Accepted != 1 || st.ResponsesSent != 1 || st.FinSent != 1 || st.BuildErrors != 1 {
			t.Fatalf("stats after retransmitted handshake ACK+64B: %+v", st)
		}

		// 3. Build failure on OOO, PAWS reject, and ack > snd_nxt replies also changes no counter
		// except build_errors.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, true, false, 64, want, 0)
		iss6, synTS6 := handshakeWithOpts(t, objs, true, []layers.TCPOption{tsOpt(1000, 0)}, nil)
		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.IpVersion = 7
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		baseStats6 := srvStats(t, objs)
		baseFlow6, _ := srvFlow(t, objs, true)

		ooo6 := toServer(true, 200, iss6+1, tcpACK|tcpPSH, 32)
		ooo6.opts = []layers.TCPOption{tsOpt(1020, synTS6)}
		paws6 := toServer(true, 101, iss6+1, tcpACK|tcpPSH, 32)
		paws6.opts = []layers.TCPOption{tsOpt(500, synTS6)}
		beyond6 := toServer(true, 101, iss6+99, tcpACK, 0)
		beyond6.opts = []layers.TCPOption{tsOpt(1020, synTS6)}
		for i, badReplySeg := range []seg{ooo6, paws6, beyond6} {
			if ret, _ = srvRun(t, objs, badReplySeg); ret != xdpDrop {
				t.Fatalf("subcase %d failed build: ret %d, want XDP_DROP", i, ret)
			}
		}
		wantStats6 := baseStats6
		wantStats6.BuildErrors = 3
		if gotStats := srvStats(t, objs); gotStats != wantStats6 {
			t.Fatalf("failed OOO/PAWS/ack-beyond builds changed counters:\ngot  %+v\nwant %+v", gotStats, wantStats6)
		}
		if gotFlow, ok := srvFlow(t, objs, true); !ok || gotFlow != baseFlow6 {
			t.Fatalf("failed OOO/PAWS/ack-beyond builds mutated flow:\ngot  %+v\nwant %+v", gotFlow, baseFlow6)
		}
	})
}

func TestTcpServerRespondTunnelOuterHeadersAndFinWait(t *testing.T) {
	outerSrcMAC := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
	outerDstMAC := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
	outerSrc4 := net.IP{10, 0, 0, 1}
	outerDst4 := net.IP{10, 0, 0, 2}
	outerSrc6 := net.ParseIP("2001:db8::1")
	outerDst6 := net.ParseIP("2001:db8::2")

	t.Run("vxlan_ipv4_outer_lengths_on_payload_reply", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		const rLen = 137
		want := nonPeriodicPayload(rLen)
		setupServerRespond(t, objs, false, true, 64, want, 0)

		wrapVXLAN4 := func(inner []byte) []byte {
			vx := []byte{0x08, 0, 0, 0, 0, 0x01, 0x2d, 0} // VNI 301
			return wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
				wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(55555, 4789, append(vx, inner...))))
		}

		syn := toServer(false, 100, 0, tcpSYN, 0)
		syn.opts = []layers.TCPOption{mssOpt(1460)}
		ret, out := runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, syn)))
		if ret != xdpTx {
			t.Fatalf("SYN: ret %d", ret)
		}
		iss := decode(t, out[50:]).tcp.Seq
		if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
			t.Fatalf("handshake ACK: ret %d", ret)
		}

		// Derive expected outer lengths from the inner Ethernet frame size.
		const (
			wantInnerIPTotLen   = 20 + 20 + rLen             // IPv4(20) + TCP(20) + payload(137) = 177
			wantInnerFrameSize  = 14 + wantInnerIPTotLen     // Ethernet(14) + 177 = 191
			wantOuterUDPLen     = 8 + 8 + wantInnerFrameSize // UDP(8) + VXLAN(8) + 191 = 207
			wantOuterIPv4TotLen = 20 + wantOuterUDPLen       // outer IPv4(20) + 207 = 227
			wantWireLen         = 14 + wantOuterIPv4TotLen   // outer Ethernet(14) + 227 = 241
		)

		ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))))
		if ret != xdpTx {
			t.Fatalf("VXLAN4 respond: ret %d", ret)
		}
		if len(out) != wantWireLen {
			t.Fatalf("wire frame len = %d, want %d", len(out), wantWireLen)
		}
		if !bytes.Equal(out[0:6], outerSrcMAC) || !bytes.Equal(out[6:12], outerDstMAC) {
			t.Fatal("outer MACs not swapped")
		}
		if gotTot := int(binary.BigEndian.Uint16(out[16:18])); gotTot != wantOuterIPv4TotLen {
			t.Fatalf("outer IPv4 tot_len = %d, want %d", gotTot, wantOuterIPv4TotLen)
		}
		if !bytes.Equal(out[26:30], outerDst4.To4()) || !bytes.Equal(out[30:34], outerSrc4.To4()) {
			t.Fatalf("outer IPv4 addrs not swapped: src=%v dst=%v", net.IP(out[26:30]), net.IP(out[30:34]))
		}
		if ip4Csum(out[14:34]) != 0 {
			t.Fatal("outer IPv4 header checksum invalid")
		}
		if binary.BigEndian.Uint16(out[34:36]) != 55555 || binary.BigEndian.Uint16(out[36:38]) != 4789 {
			t.Fatalf("outer UDP ports not preserved")
		}
		if gotULen := int(binary.BigEndian.Uint16(out[38:40])); gotULen != wantOuterUDPLen {
			t.Fatalf("outer UDP length = %d, want %d", gotULen, wantOuterUDPLen)
		}
		if binary.BigEndian.Uint16(out[40:42]) != 0 {
			t.Fatalf("outer IPv4 UDP checksum = %#x, want 0", binary.BigEndian.Uint16(out[40:42]))
		}
		if len(out[50:]) != wantInnerFrameSize {
			t.Fatalf("inner frame size = %d, want %d", len(out[50:]), wantInnerFrameSize)
		}
		inner := decode(t, out[50:])
		if !bytes.Equal(inner.eth.DstMAC, macA) || !bytes.Equal(inner.eth.SrcMAC, macB) {
			t.Fatal("inner Ethernet MACs not swapped")
		}
		if int(inner.ip4.Length) != wantInnerIPTotLen || !bytes.Equal(inner.tcp.Payload, want) {
			t.Fatalf("inner IPv4 len=%d payload=%d, want %d/%d", inner.ip4.Length, len(inner.tcp.Payload), wantInnerIPTotLen, rLen)
		}
	})

	t.Run("vxlan_ipv6_outer_lengths_and_udp_csum_on_payload_reply", func(t *testing.T) {
		for _, innerV6 := range []bool{false, true} {
			objs := sharedTCPServerObjs(t)
			const rLen = 137
			want := nonPeriodicPayload(rLen)
			setupServerRespond(t, objs, innerV6, true, 64, want, 0)

			wrapVXLAN6 := func(inner []byte) []byte {
				vx := []byte{0x08, 0, 0, 0, 0, 0x01, 0x2e, 0} // VNI 302
				return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd,
					wrapIPv6(outerSrc6, outerDst6, 17, wrapUDP(49152, 4789, append(vx, inner...))))
			}

			syn := toServer(innerV6, 100, 0, tcpSYN, 0)
			syn.opts = []layers.TCPOption{mssOpt(1460)}
			ret, out := runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(buildSeg(t, syn)))
			if ret != xdpTx {
				t.Fatalf("innerV6=%v SYN: ret %d", innerV6, ret)
			}
			iss := decode(t, out[70:]).tcp.Seq
			if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(buildSeg(t, toServer(innerV6, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
				t.Fatalf("innerV6=%v handshake ACK: ret %d", innerV6, ret)
			}

			innerIPHdr := 20
			if innerV6 {
				innerIPHdr = 40
			}
			wantInnerFrameSize := 14 + innerIPHdr + 20 + rLen
			wantOuterUDPLen := 8 + 8 + wantInnerFrameSize
			wantOuterIPv6PayloadLen := wantOuterUDPLen
			wantWireLen := 14 + 40 + wantOuterIPv6PayloadLen

			ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN6(buildSeg(t, toServer(innerV6, 101, iss+1, tcpACK|tcpPSH, 64))))
			if ret != xdpTx {
				t.Fatalf("innerV6=%v VXLAN6 respond: ret %d", innerV6, ret)
			}
			if len(out) != wantWireLen {
				t.Fatalf("innerV6=%v wire len = %d, want %d", innerV6, len(out), wantWireLen)
			}
			if gotPLen := int(binary.BigEndian.Uint16(out[18:20])); gotPLen != wantOuterIPv6PayloadLen {
				t.Fatalf("innerV6=%v outer IPv6 payload_len = %d, want %d", innerV6, gotPLen, wantOuterIPv6PayloadLen)
			}
			if !bytes.Equal(out[22:38], outerDst6.To16()) || !bytes.Equal(out[38:54], outerSrc6.To16()) {
				t.Fatalf("innerV6=%v outer IPv6 addrs not swapped", innerV6)
			}
			if gotULen := int(binary.BigEndian.Uint16(out[58:60])); gotULen != wantOuterUDPLen {
				t.Fatalf("innerV6=%v outer UDP length = %d, want %d", innerV6, gotULen, wantOuterUDPLen)
			}
			verifyIPv6UDPCsum(t, out[14:54], out[54:])
			inner := decode(t, out[70:])
			if !bytes.Equal(inner.tcp.Payload, want) {
				t.Fatalf("innerV6=%v payload mismatch", innerV6)
			}
		}
	})

	t.Run("gtpu_ipv4_and_ipv6_lengths_on_payload_reply", func(t *testing.T) {
		for _, outerV6 := range []bool{false, true} {
			for _, useTS := range []bool{false, true} {
				objs := sharedTCPServerObjs(t)
				const rLen = 137
				want := nonPeriodicPayload(rLen)
				setupServerRespond(t, objs, false, true, 64, want, 0)

				wrapGTPU := func(innerFrame []byte) []byte {
					innerIP := innerFrame[14:]
					gtpu := make([]byte, 8+len(innerIP))
					gtpu[0] = 0x30
					gtpu[1] = 0xff
					binary.BigEndian.PutUint16(gtpu[2:4], uint16(len(innerIP)))
					binary.BigEndian.PutUint32(gtpu[4:8], 0xdeadbeef)
					copy(gtpu[8:], innerIP)
					if outerV6 {
						return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd, wrapIPv6(outerSrc6, outerDst6, 17, wrapUDP(2152, 2152, gtpu)))
					}
					return wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(2152, 2152, gtpu)))
				}

				udpOff := 34
				if outerV6 {
					udpOff = 54
				}

				syn := toServer(false, 100, 0, tcpSYN, 0)
				syn.opts = []layers.TCPOption{mssOpt(1460)}
				if useTS {
					syn.opts = append(syn.opts, tsOpt(1000, 0))
				}
				ret, out := runProg(t, objs.XdpRxTcpServer, wrapGTPU(buildSeg(t, syn)))
				if ret != xdpTx {
					t.Fatalf("outerV6=%v ts=%v SYN: ret %d", outerV6, useTS, ret)
				}
				synAck := decode(t, wrapEth(macA, macB, 0x0800, out[udpOff+16:]))
				iss := synAck.tcp.Seq
				synTS, _, _ := findTSOpt(synAck.tcp)

				hAck := toServer(false, 101, iss+1, tcpACK, 0)
				if useTS {
					hAck.opts = []layers.TCPOption{tsOpt(1010, synTS)}
				}
				if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapGTPU(buildSeg(t, hAck))); ret != xdpDrop {
					t.Fatalf("outerV6=%v ts=%v handshake ACK: ret %d", outerV6, useTS, ret)
				}

				req := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
				tcpHdrLen := 20
				if useTS {
					req.opts = []layers.TCPOption{tsOpt(1020, synTS)}
					tcpHdrLen = 32
				}
				// 3GPP TS 29.281: GTP-U Length is the octets after the mandatory 8B GTP-U header (= inner IP datagram size).
				wantInnerIPLen := 20 + tcpHdrLen + rLen
				wantGTPULen := wantInnerIPLen
				wantOuterUDPLen := 8 + 8 + wantGTPULen

				ret, out = runProg(t, objs.XdpRxTcpServer, wrapGTPU(buildSeg(t, req)))
				if ret != xdpTx {
					t.Fatalf("outerV6=%v ts=%v GTP-U respond: ret %d", outerV6, useTS, ret)
				}
				if outerV6 {
					wantWire := 14 + 40 + wantOuterUDPLen
					if len(out) != wantWire {
						t.Fatalf("GTP-U6 ts=%v wire len = %d, want %d", useTS, len(out), wantWire)
					}
					if gotPLen := int(binary.BigEndian.Uint16(out[18:20])); gotPLen != wantOuterUDPLen {
						t.Fatalf("GTP-U6 ts=%v outer IPv6 payload_len = %d, want %d", useTS, gotPLen, wantOuterUDPLen)
					}
					if gotULen := int(binary.BigEndian.Uint16(out[udpOff+4 : udpOff+6])); gotULen != wantOuterUDPLen {
						t.Fatalf("GTP-U6 ts=%v outer UDP len = %d, want %d", useTS, gotULen, wantOuterUDPLen)
					}
					verifyIPv6UDPCsum(t, out[14:54], out[udpOff:])
				} else {
					wantOuterIP4 := 20 + wantOuterUDPLen
					wantWire := 14 + wantOuterIP4
					if len(out) != wantWire {
						t.Fatalf("GTP-U4 ts=%v wire len = %d, want %d", useTS, len(out), wantWire)
					}
					if gotTot := int(binary.BigEndian.Uint16(out[16:18])); gotTot != wantOuterIP4 {
						t.Fatalf("GTP-U4 ts=%v outer IPv4 tot_len = %d, want %d", useTS, gotTot, wantOuterIP4)
					}
					if ip4Csum(out[14:34]) != 0 {
						t.Fatal("GTP-U4 outer IPv4 checksum invalid")
					}
					if gotULen := int(binary.BigEndian.Uint16(out[udpOff+4 : udpOff+6])); gotULen != wantOuterUDPLen {
						t.Fatalf("GTP-U4 ts=%v outer UDP len = %d, want %d", useTS, gotULen, wantOuterUDPLen)
					}
				}
				if gotGTPLen := int(binary.BigEndian.Uint16(out[udpOff+10 : udpOff+12])); gotGTPLen != wantGTPULen {
					t.Fatalf("outerV6=%v ts=%v GTP-U length = %d, want %d", outerV6, useTS, gotGTPLen, wantGTPULen)
				}
				inner := decode(t, wrapEth(macA, macB, 0x0800, out[udpOff+16:]))
				if int(inner.ip4.Length) != wantInnerIPLen || !bytes.Equal(inner.tcp.Payload, want) {
					t.Fatalf("outerV6=%v ts=%v inner IP len=%d payload=%d", outerV6, useTS, inner.ip4.Length, len(inner.tcp.Payload))
				}
			}
		}
	})

	t.Run("geneve_ipv4_and_ipv6_options_on_payload_reply", func(t *testing.T) {
		const rLen = 137
		want := nonPeriodicPayload(rLen)

		for _, tc := range []struct {
			name     string
			outerV6  bool
			optWords int
		}{
			{"ipv4_12b_opts", false, 3},
			{"ipv6_64b_max_opts", true, 16},
		} {
			t.Run(tc.name, func(t *testing.T) {
				objs := sharedTCPServerObjs(t)
				setupServerRespond(t, objs, false, true, 64, want, 0)

				optBytes := tc.optWords * 4
				gnvHdr := make([]byte, 8+optBytes)
				gnvHdr[0] = byte(tc.optWords)
				gnvHdr[2], gnvHdr[3] = 0x65, 0x58 // TEB
				gnvHdr[4], gnvHdr[5], gnvHdr[6] = 0x12, 0x34, 0x56
				for i := 0; i < optBytes; i++ {
					gnvHdr[8+i] = byte(0xa0 + i)
				}
				wrapGENEVE := func(innerFrame []byte) []byte {
					body := append(append([]byte(nil), gnvHdr...), innerFrame...)
					if tc.outerV6 {
						return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd, wrapIPv6(outerSrc6, outerDst6, 17, wrapUDP(60000, 6081, body)))
					}
					return wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, 17, wrapUDP(60000, 6081, body)))
				}

				udpOff := 34
				if tc.outerV6 {
					udpOff = 54
				}
				innerOff := udpOff + 8 + len(gnvHdr)

				syn := toServer(false, 100, 0, tcpSYN, 0)
				syn.opts = []layers.TCPOption{mssOpt(1460)}
				ret, out := runProg(t, objs.XdpRxTcpServer, wrapGENEVE(buildSeg(t, syn)))
				if ret != xdpTx {
					t.Fatalf("SYN: ret %d", ret)
				}
				iss := decode(t, out[innerOff:]).tcp.Seq
				if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapGENEVE(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
					t.Fatalf("handshake ACK: ret %d", ret)
				}

				wantInnerIPLen := 20 + 20 + rLen
				wantInnerFrame := 14 + wantInnerIPLen
				wantOuterUDPLen := 8 + len(gnvHdr) + wantInnerFrame

				ret, out = runProg(t, objs.XdpRxTcpServer, wrapGENEVE(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))))
				if ret != xdpTx {
					t.Fatalf("GENEVE respond: ret %d", ret)
				}
				if !bytes.Equal(out[0:6], outerSrcMAC) || !bytes.Equal(out[6:12], outerDstMAC) {
					t.Fatal("outer MACs not swapped")
				}
				if tc.outerV6 {
					wantWire := 14 + 40 + wantOuterUDPLen
					if len(out) != wantWire {
						t.Fatalf("wire len = %d, want %d", len(out), wantWire)
					}
					if gotPLen := int(binary.BigEndian.Uint16(out[18:20])); gotPLen != wantOuterUDPLen {
						t.Fatalf("outer IPv6 payload_len = %d, want %d", gotPLen, wantOuterUDPLen)
					}
					if !bytes.Equal(out[22:38], outerDst6.To16()) || !bytes.Equal(out[38:54], outerSrc6.To16()) {
						t.Fatal("outer IPv6 addrs not swapped")
					}
					verifyIPv6UDPCsum(t, out[14:54], out[udpOff:])
				} else {
					wantOuterIP4 := 20 + wantOuterUDPLen
					wantWire := 14 + wantOuterIP4
					if len(out) != wantWire {
						t.Fatalf("wire len = %d, want %d", len(out), wantWire)
					}
					if gotTot := int(binary.BigEndian.Uint16(out[16:18])); gotTot != wantOuterIP4 {
						t.Fatalf("outer IPv4 tot_len = %d, want %d", gotTot, wantOuterIP4)
					}
					if !bytes.Equal(out[26:30], outerDst4.To4()) || !bytes.Equal(out[30:34], outerSrc4.To4()) {
						t.Fatal("outer IPv4 addrs not swapped")
					}
					if ip4Csum(out[14:34]) != 0 {
						t.Fatal("outer IPv4 checksum invalid")
					}
					if binary.BigEndian.Uint16(out[udpOff+6:udpOff+8]) != 0 {
						t.Fatalf("outer IPv4 UDP checksum = %#x, want 0", binary.BigEndian.Uint16(out[udpOff+6:udpOff+8]))
					}
				}
				if gotULen := int(binary.BigEndian.Uint16(out[udpOff+4 : udpOff+6])); gotULen != wantOuterUDPLen {
					t.Fatalf("outer UDP len = %d, want %d", gotULen, wantOuterUDPLen)
				}
				if !bytes.Equal(out[udpOff+8:innerOff], gnvHdr) {
					t.Fatal("GENEVE header or options altered")
				}
				inner := decode(t, out[innerOff:])
				if !bytes.Equal(inner.eth.DstMAC, macA) || !bytes.Equal(inner.eth.SrcMAC, macB) {
					t.Fatal("inner MACs not swapped")
				}
				if int(inner.ip4.Length) != wantInnerIPLen || !bytes.Equal(inner.tcp.Payload, want) {
					t.Fatalf("inner IP len=%d payload=%d, want %d/%d", inner.ip4.Length, len(inner.tcp.Payload), wantInnerIPLen, rLen)
				}
			})
		}

		// Cross-check worst-case GENEVE MTU threshold (1500 - 52 - 142 = 1306):
		// outer QinQ + outer IPv6 + UDP + GENEVE(64B opts) + inner Eth+802.1Q + inner IPv4 + TCP + TS.
		gnvMax := make([]byte, 8+64)
		gnvMax[0] = 16
		gnvMax[2], gnvMax[3] = 0x65, 0x58
		wrapWorstGENEVE := func(s seg) []byte {
			s.vlan = 300 // inner 802.1Q (+4B)
			inner := buildSeg(t, s)
			outerIP6 := wrapIPv6(outerSrc6, outerDst6, 17, wrapUDP(60000, 6081, append(append([]byte(nil), gnvMax...), inner...)))
			qinq := make([]byte, 0, 14+8+len(outerIP6))
			qinq = append(qinq, outerDstMAC...)
			qinq = append(qinq, outerSrcMAC...)
			qinq = append(qinq, 0x88, 0xa8, 0x00, 100, 0x81, 0x00, 0x00, 200, 0x86, 0xdd)
			return append(qinq, outerIP6...)
		}
		for _, rTry := range []int{1306, 1307} {
			objs := sharedTCPServerObjs(t)
			setupServerRespond(t, objs, false, true, 64, nonPeriodicPayload(rTry), 0)
			syn := toServer(false, 100, 0, tcpSYN, 0)
			syn.opts = []layers.TCPOption{mssOpt(1460), tsOpt(1000, 0)}
			ret, out := runProg(t, objs.XdpRxTcpServer, wrapWorstGENEVE(syn))
			if ret != xdpTx {
				t.Fatalf("R=%d worst GENEVE SYN: ret %d", rTry, ret)
			}
			synAck := decode(t, out[22+40+8+72:])
			iss := synAck.tcp.Seq
			synTS, _, _ := findTSOpt(synAck.tcp)
			hAck := toServer(false, 101, iss+1, tcpACK, 0)
			hAck.opts = []layers.TCPOption{tsOpt(1010, synTS)}
			if ret, _ = runProg(t, objs.XdpRxTcpServer, wrapWorstGENEVE(hAck)); ret != xdpDrop {
				t.Fatalf("R=%d worst GENEVE ACK: ret %d", rTry, ret)
			}
			req := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
			req.opts = []layers.TCPOption{tsOpt(1020, synTS)}
			ret, out = runProg(t, objs.XdpRxTcpServer, wrapWorstGENEVE(req))
			if ret != xdpTx {
				t.Fatalf("R=%d worst GENEVE req: ret %d", rTry, ret)
			}
			gotPayload := len(decode(t, out[22+40+8+72:]).tcp.Payload)
			if rTry == 1306 && (gotPayload != 1306 || srvStats(t, objs).RespTooLarge != 0) {
				t.Fatalf("R=1306 should fit worst-case GENEVE MTU 1500: payload=%d resp_too_large=%d", gotPayload, srvStats(t, objs).RespTooLarge)
			}
			if rTry == 1307 && (gotPayload != 0 || srvStats(t, objs).RespTooLarge != 1) {
				t.Fatalf("R=1307 should exceed worst-case GENEVE MTU 1500: payload=%d resp_too_large=%d", gotPayload, srvStats(t, objs).RespTooLarge)
			}
		}
	})

	t.Run("gre_ipv4_and_ipv6_lengths_on_payload_reply", func(t *testing.T) {
		const rLen = 137
		want := nonPeriodicPayload(rLen)

		for _, outerV6 := range []bool{false, true} {
			for _, teb := range []bool{true, false} {
				objs := sharedTCPServerObjs(t)
				setupServerRespond(t, objs, false, true, 64, want, 0)

				greProto := uint16(0x0800)
				if teb {
					greProto = 0x6558
				}
				greHdr := []byte{0, 0, byte(greProto >> 8), byte(greProto)}
				wrapGRE := func(innerFrame []byte) []byte {
					inner := innerFrame[14:]
					if teb {
						inner = innerFrame
					}
					body := append(append([]byte(nil), greHdr...), inner...)
					if outerV6 {
						return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd, wrapIPv6(outerSrc6, outerDst6, 47, body))
					}
					return wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, 47, body))
				}

				greOff := 34
				if outerV6 {
					greOff = 54
				}

				syn := toServer(false, 100, 0, tcpSYN, 0)
				syn.opts = []layers.TCPOption{mssOpt(1460)}
				ret, out := runProg(t, objs.XdpRxTcpServer, wrapGRE(buildSeg(t, syn)))
				if ret != xdpTx {
					t.Fatalf("outerV6=%v teb=%v SYN: ret %d", outerV6, teb, ret)
				}
				var iss uint32
				if teb {
					iss = decode(t, out[greOff+4:]).tcp.Seq
				} else {
					iss = decode(t, wrapEth(macA, macB, 0x0800, out[greOff+4:])).tcp.Seq
				}
				if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapGRE(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
					t.Fatalf("outerV6=%v teb=%v handshake ACK: ret %d", outerV6, teb, ret)
				}

				wantInnerIPLen := 20 + 20 + rLen
				wantGREPayload := 4 + wantInnerIPLen
				if teb {
					wantGREPayload = 4 + 14 + wantInnerIPLen
				}

				ret, out = runProg(t, objs.XdpRxTcpServer, wrapGRE(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))))
				if ret != xdpTx {
					t.Fatalf("outerV6=%v teb=%v GRE respond: ret %d", outerV6, teb, ret)
				}
				if outerV6 {
					wantWire := 14 + 40 + wantGREPayload
					if len(out) != wantWire {
						t.Fatalf("GRE6 teb=%v wire len = %d, want %d", teb, len(out), wantWire)
					}
					if gotPLen := int(binary.BigEndian.Uint16(out[18:20])); gotPLen != wantGREPayload {
						t.Fatalf("GRE6 teb=%v outer IPv6 payload_len = %d, want %d", teb, gotPLen, wantGREPayload)
					}
					if !bytes.Equal(out[22:38], outerDst6.To16()) || !bytes.Equal(out[38:54], outerSrc6.To16()) {
						t.Fatal("GRE6 outer IPv6 addrs not swapped")
					}
				} else {
					wantOuterIP4 := 20 + wantGREPayload
					wantWire := 14 + wantOuterIP4
					if len(out) != wantWire {
						t.Fatalf("GRE4 teb=%v wire len = %d, want %d", teb, len(out), wantWire)
					}
					if gotTot := int(binary.BigEndian.Uint16(out[16:18])); gotTot != wantOuterIP4 {
						t.Fatalf("GRE4 teb=%v outer IPv4 tot_len = %d, want %d", teb, gotTot, wantOuterIP4)
					}
					if ip4Csum(out[14:34]) != 0 {
						t.Fatal("GRE4 outer IPv4 checksum invalid")
					}
				}
				if !bytes.Equal(out[greOff:greOff+4], greHdr) {
					t.Fatalf("GRE header = %x, want %x", out[greOff:greOff+4], greHdr)
				}
				var inner decoded
				if teb {
					inner = decode(t, out[greOff+4:])
					if !bytes.Equal(inner.eth.DstMAC, macA) || !bytes.Equal(inner.eth.SrcMAC, macB) {
						t.Fatal("GRE TEB inner MACs not swapped")
					}
				} else {
					inner = decode(t, wrapEth(macA, macB, 0x0800, out[greOff+4:]))
				}
				if int(inner.ip4.Length) != wantInnerIPLen || !bytes.Equal(inner.tcp.Payload, want) {
					t.Fatalf("outerV6=%v teb=%v inner len=%d payload=%d", outerV6, teb, inner.ip4.Length, len(inner.tcp.Payload))
				}
			}
		}
	})

	t.Run("ipip_and_sit_lengths_on_payload_reply", func(t *testing.T) {
		const rLen = 137
		want := nonPeriodicPayload(rLen)

		for _, outerV6 := range []bool{false, true} {
			for _, innerV6 := range []bool{false, true} {
				objs := sharedTCPServerObjs(t)
				setupServerRespond(t, objs, innerV6, true, 64, want, 0)

				nextProto := uint8(4) // IPPROTO_IPIP
				innerEthType := uint16(0x0800)
				innerIPHdr := 20
				if innerV6 {
					nextProto = 41 // IPPROTO_IPV6
					innerEthType = 0x86dd
					innerIPHdr = 40
				}
				wrapIPIP := func(innerFrame []byte) []byte {
					innerIP := innerFrame[14:]
					if outerV6 {
						return wrapEth(outerDstMAC, outerSrcMAC, 0x86dd, wrapIPv6(outerSrc6, outerDst6, nextProto, innerIP))
					}
					return wrapEth(outerDstMAC, outerSrcMAC, 0x0800, wrapIPv4(outerSrc4, outerDst4, nextProto, innerIP))
				}
				innerOff := 34
				if outerV6 {
					innerOff = 54
				}

				syn := toServer(innerV6, 100, 0, tcpSYN, 0)
				syn.opts = []layers.TCPOption{mssOpt(1460)}
				ret, out := runProg(t, objs.XdpRxTcpServer, wrapIPIP(buildSeg(t, syn)))
				if ret != xdpTx {
					t.Fatalf("outerV6=%v innerV6=%v SYN: ret %d", outerV6, innerV6, ret)
				}
				iss := decode(t, wrapEth(macA, macB, innerEthType, out[innerOff:])).tcp.Seq
				if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapIPIP(buildSeg(t, toServer(innerV6, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
					t.Fatalf("outerV6=%v innerV6=%v handshake ACK: ret %d", outerV6, innerV6, ret)
				}

				wantInnerIPLen := innerIPHdr + 20 + rLen
				ret, out = runProg(t, objs.XdpRxTcpServer, wrapIPIP(buildSeg(t, toServer(innerV6, 101, iss+1, tcpACK|tcpPSH, 64))))
				if ret != xdpTx {
					t.Fatalf("outerV6=%v innerV6=%v IPIP respond: ret %d", outerV6, innerV6, ret)
				}
				if outerV6 {
					wantWire := 14 + 40 + wantInnerIPLen
					if len(out) != wantWire {
						t.Fatalf("IPIP6 innerV6=%v wire len = %d, want %d", innerV6, len(out), wantWire)
					}
					if gotPLen := int(binary.BigEndian.Uint16(out[18:20])); gotPLen != wantInnerIPLen {
						t.Fatalf("IPIP6 innerV6=%v outer IPv6 payload_len = %d, want %d", innerV6, gotPLen, wantInnerIPLen)
					}
					if !bytes.Equal(out[22:38], outerDst6.To16()) || !bytes.Equal(out[38:54], outerSrc6.To16()) {
						t.Fatal("IPIP6 outer IPv6 addrs not swapped")
					}
				} else {
					wantOuterIP4 := 20 + wantInnerIPLen
					wantWire := 14 + wantOuterIP4
					if len(out) != wantWire {
						t.Fatalf("IPIP4 innerV6=%v wire len = %d, want %d", innerV6, len(out), wantWire)
					}
					if gotTot := int(binary.BigEndian.Uint16(out[16:18])); gotTot != wantOuterIP4 {
						t.Fatalf("IPIP4 innerV6=%v outer IPv4 tot_len = %d, want %d", innerV6, gotTot, wantOuterIP4)
					}
					if !bytes.Equal(out[26:30], outerDst4.To4()) || !bytes.Equal(out[30:34], outerSrc4.To4()) {
						t.Fatal("IPIP4 outer IPv4 addrs not swapped")
					}
					if ip4Csum(out[14:34]) != 0 {
						t.Fatal("IPIP4 outer IPv4 checksum invalid")
					}
				}
				inner := decode(t, wrapEth(macA, macB, innerEthType, out[innerOff:]))
				if !bytes.Equal(inner.tcp.Payload, want) {
					t.Fatalf("outerV6=%v innerV6=%v payload mismatch", outerV6, innerV6)
				}
			}
		}
	})

	t.Run("mpls_ipv4_and_ipv6_lengths_on_payload_reply", func(t *testing.T) {
		const rLen = 137
		want := nonPeriodicPayload(rLen)
		// Label=1000 (0x3e8), TC=3, BOS=1, incoming TTL=12 -> (0x3e8 << 12) | (3 << 9) | (1 << 8) | 12 = 0x003e870c.
		mplsHdr := []byte{0x00, 0x3e, 0x87, 12}

		for _, innerV6 := range []bool{false, true} {
			objs := sharedTCPServerObjs(t)
			setupServerRespond(t, objs, innerV6, true, 64, want, 0)

			innerEthType := uint16(0x0800)
			innerIPHdr := 20
			if innerV6 {
				innerEthType = 0x86dd
				innerIPHdr = 40
			}
			wrapMPLS := func(innerFrame []byte) []byte {
				return wrapEth(outerDstMAC, outerSrcMAC, 0x8847, append(append([]byte(nil), mplsHdr...), innerFrame[14:]...))
			}

			syn := toServer(innerV6, 100, 0, tcpSYN, 0)
			syn.opts = []layers.TCPOption{mssOpt(1460)}
			ret, out := runProg(t, objs.XdpRxTcpServer, wrapMPLS(buildSeg(t, syn)))
			if ret != xdpTx {
				t.Fatalf("innerV6=%v MPLS SYN: ret %d", innerV6, ret)
			}
			iss := decode(t, wrapEth(macA, macB, innerEthType, out[18:])).tcp.Seq
			if ret, _ := runProg(t, objs.XdpRxTcpServer, wrapMPLS(buildSeg(t, toServer(innerV6, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
				t.Fatalf("innerV6=%v MPLS handshake ACK: ret %d", innerV6, ret)
			}

			wantInnerIPLen := innerIPHdr + 20 + rLen
			wantWireLen := 14 + 4 + wantInnerIPLen
			ret, out = runProg(t, objs.XdpRxTcpServer, wrapMPLS(buildSeg(t, toServer(innerV6, 101, iss+1, tcpACK|tcpPSH, 64))))
			if ret != xdpTx {
				t.Fatalf("innerV6=%v MPLS respond: ret %d", innerV6, ret)
			}
			if len(out) != wantWireLen {
				t.Fatalf("innerV6=%v MPLS wire len = %d, want %d", innerV6, len(out), wantWireLen)
			}
			if !bytes.Equal(out[0:6], outerSrcMAC) || !bytes.Equal(out[6:12], outerDstMAC) || binary.BigEndian.Uint16(out[12:14]) != 0x8847 {
				t.Fatalf("innerV6=%v outer Ethernet header invalid", innerV6)
			}
			if !bytes.Equal(out[14:17], mplsHdr[:3]) || out[17] != 64 {
				t.Fatalf("innerV6=%v MPLS shim = %x, want label/TC/BOS %x + TTL 64", innerV6, out[14:18], mplsHdr[:3])
			}
			inner := decode(t, wrapEth(macA, macB, innerEthType, out[18:]))
			if !bytes.Equal(inner.tcp.Payload, want) {
				t.Fatalf("innerV6=%v MPLS payload mismatch", innerV6)
			}
		}
	})

	t.Run("fin_wait_rst_and_syn", func(t *testing.T) {
		// 1. RST in FIN_WAIT: while resp+FIN or our FIN is unacknowledged, an off-rcv_nxt RST
		// answers with that unacknowledged segment carrying ack=165 (challenge_acks++); once our
		// FIN is acknowledged (FIN_WAIT_2), it answers with a bare ACK; exact rcv_nxt deletes.
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss := handshake(t, objs, false)
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatal("failed to enter FIN_WAIT")
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsFinWait || f.RcvNxt != 165 {
			t.Fatalf("expected TS_FIN_WAIT at rcv_nxt=165: ok=%v %+v", ok, f)
		}

		// Off-sequence RST (win=0, as Linux sends on RST) while resp+FIN is unacknowledged ->
		// resends resp+FIN carrying ack=165, flow remains in FIN_WAIT.
		rstOff := toServer(false, 900, 0, tcpRST, 0)
		rstOff.win = 0
		ret, d := srvRun(t, objs, rstOff)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("off-seq RST in FIN_WAIT with resp+FIN unacked: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		// Peer ACKs our response+FIN (FIN_WAIT_2, nothing unacknowledged) -> off-seq RST now gets bare ACK.
		if ret, _ = srvRun(t, objs, toServer(false, 165, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK of resp+FIN: ret %d, want XDP_DROP", ret)
		}
		ret, d = srvRun(t, objs, rstOff)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+82 || d.tcp.Ack != 165 || len(d.tcp.Payload) != 0 {
			t.Fatalf("off-seq RST in FIN_WAIT_2: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsFinWait {
			t.Fatalf("off-seq RST mutated FIN_WAIT flow: ok=%v %+v", ok, f)
		}

		// Exact-sequence RST at rcv_nxt=165 -> deletes flow, increments ResetEst=1, leaves Closed=0.
		if ret, _ := srvRun(t, objs, toServer(false, 165, 0, tcpRST, 0)); ret != xdpDrop {
			t.Fatalf("exact RST in FIN_WAIT: ret %d, want XDP_DROP", ret)
		}
		if _, ok := srvFlow(t, objs, false); ok {
			t.Fatal("FIN_WAIT entry still present after RST at rcv_nxt")
		}
		if st := srvStats(t, objs); st.RstRcvd != 3 || st.ChallengeAcks != 2 || st.ResetEst != 1 || st.Closed != 0 {
			t.Fatalf("FIN_WAIT RST stats: %+v", st)
		}

		// 2. SYN in FIN_WAIT: recycles in place to TS_SYN_RCVD, increments Recycled=1 and RecycledEst=1, leaves Closed=0.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss = handshake(t, objs, false)
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatal("failed to enter FIN_WAIT")
		}
		newSyn := toServer(false, 7000, 0, tcpSYN, 0)
		newSyn.opts = []layers.TCPOption{mssOpt(1200)}
		ret, d = srvRun(t, objs, newSyn)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK || d.tcp.Ack != 7001 {
			t.Fatalf("SYN in FIN_WAIT: ret %d flags %#x ack %d", ret, tcpFlags(d.tcp), d.tcp.Ack)
		}
		newISS := d.tcp.Seq
		f, ok := srvFlow(t, objs, false)
		if !ok || f.State != tsSynRcvd || f.FinSent != 0 || f.RespInFlight != 0 || f.ReqBytes != 0 || f.RespsSent != 0 || f.PeerMss != 1200 {
			t.Fatalf("recycled FIN_WAIT flow not reset cleanly: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.Recycled != 1 || st.RecycledEst != 1 || st.Closed != 0 {
			t.Fatalf("FIN_WAIT SYN recycle stats: %+v", st)
		}
		if ret, _ := srvRun(t, objs, toServer(false, 7001, newISS+1, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("recycled handshake ACK: ret %d", ret)
		}
		ret, d = srvRun(t, objs, toServer(false, 7001, newISS+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != newISS+1 || d.tcp.Ack != 7065 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("recycled flow request failed: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
	})
}

func TestTcpServerRespondRound4Fixes(t *testing.T) {
	t.Run("collapsed_retransmission_accepts_up_to_q_boundary_only", func(t *testing.T) {
		want := deterministicPayload(80)

		// 1. TCP_NODELAY client pipelines 3 requests (Q=64, R=80) with no wire loss; on RTO Linux
		// tcp_retrans_collapse merges unacknowledged Req 2 + Req 3 into one 128B (2*Q) segment.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)

		// Req 1 (101..165) -> Resp 1 [S+1, S+81) ack=165.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("req 1: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		// Req 2 (165..229, ack=S+1) while Resp 1 unacked -> not accepted, resends Resp 1 ack=165.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
			t.Fatalf("pipelined req 2: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		// Req 3 (229..293, ack=S+1) -> OOO pure dup-ACK ack=165.
		ret, d = srvRun(t, objs, toServer(false, 229, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 165 || len(d.tcp.Payload) != 0 {
			t.Fatalf("pipelined req 3: ret %d flags %#x seq %d ack %d len %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		// Peer ACKs Resp 1 (seq=293, ack=S+81) -> clears RespInFlight.
		if ret, _ = srvRun(t, objs, toServer(false, 293, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK S+81: ret %d, want XDP_DROP", ret)
		}

		// Peer RTO collapses Req 2 + Req 3 into 165..293 (128B, ack=S+81):
		// must accept only 165..229 (64B == Q), answer with Resp 2 carrying ack=229, and leave 229..293 unaccepted.
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 128))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("collapsed 2*Q retransmission: ret %d flags %#x seq %d ack %d len %d, want Resp 2 with ack=229",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 229 || f.BytesRcvd != 128 || f.ReqBytes != 0 || f.RespInFlight != 80 {
			t.Fatalf("flow after collapsed 2*Q retransmission: ok=%v %+v", ok, f)
		}

		// Peer receives Resp 2 (ack=229) and retransmits unacknowledged 229..293 carrying ack=S+161 -> Resp 3 ack=293.
		ret, d = srvRun(t, objs, toServer(false, 229, iss+161, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+161 || d.tcp.Ack != 293 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("remaining req 3 (229..293): ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, toServer(false, 293, iss+241, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("final ACK S+241: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.ResponsesSent != 3 || st.BytesSent != 240 || st.BytesRcvd != 192 {
			t.Fatalf("3-request collapsed stats: %+v", st)
		}

		// 2. Coalesced 2*Q + FIN in one segment (101..229+FIN): trimming at the first Q boundary (165)
		// must NOT accept the trailing FIN early; the peer's retransmission of 165..229+FIN delivers
		// Response 2 + our FIN cleanly.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss = handshake(t, objs, false)
		ret, d = srvRun(t, objs, toServer(false, 101, iss+1, tcpFIN|tcpACK|tcpPSH, 128))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("2*Q+FIN first Q: ret %d flags %#x seq %d ack %d, want PSH|ACK (no FIN) ack=165",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsEstablished || f.FinSent != 0 || f.RcvNxt != 165 {
			t.Fatalf("flow after 2*Q+FIN first Q: ok=%v %+v", ok, f)
		}
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpFIN|tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 230 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("2*Q+FIN second Q+FIN: ret %d flags %#x seq %d ack %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 230, iss+162, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("2*Q+FIN final ACK: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 2 || st.BytesRcvd != 128 {
			t.Fatalf("2*Q+FIN stats: %+v", st)
		}
	})

	t.Run("pure_acks_old_ack_ignored_and_established_no_spurious_resend", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 3)
		iss := handshake(t, objs, false)

		// Round 1 (k=1): Request 1 (101..165) -> Response 1 [S+1, S+81) ack=165.
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64))
		if ret != xdpTx || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 {
			t.Fatalf("resp 1: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}

		// Round 2 (k+1=2): client ACKs Response 1 and sends Request 2 (165..229, ack=S+81) ->
		// Response 2 [S+81, S+161) ack=229 is now in flight (snd_una=S+81, rcv_nxt=229).
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 64))
		if ret != xdpTx || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp 2: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}

		// Client's late pure ACK of a duplicate copy of Response 1 (ack = end of Response 1 = S+81,
		// seq = rcv_nxt = 229, no payload, no FIN) arrives in ESTABLISHED while Response 2 is in flight:
		// must be DROPPED with nothing resent!
		if ret, _ = srvRun(t, objs, toServer(false, 229, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("late pure ACK of resp k at seq=rcv_nxt in ESTABLISHED: ret %d, want XDP_DROP", ret)
		}
		// Pure ACKs with ack < snd_una (RFC 9293 3.10.7.4), both at seq=rcv_nxt and seq < rcv_nxt,
		// must also be ignored without resending.
		if ret, _ = srvRun(t, objs, toServer(false, 229, iss+1, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("pure ACK with ack < snd_una (seq=229): ret %d, want XDP_DROP", ret)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 228, iss+1, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("pure ACK with ack < snd_una (seq=228): ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.RespRetransmits != 0 {
			t.Fatalf("spurious resp_retransmits = %d, want 0", st.RespRetransmits)
		}

		// Keepalive (seq = rcv_nxt - 1 = 228, ack = snd_una = S+81; sent by Linux with SO_KEEPALIVE
		// only once nothing of its own is unacknowledged, e.g. after accepting our response's ack on
		// a zero-window payload drop) and duplicate data (165..229) in ESTABLISHED DO resend Response 2.
		ret, d = srvRun(t, objs, toServer(false, 228, iss+81, tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("keepalive (seq < rcv_nxt) in ESTABLISHED: ret %d flags %#x seq %d ack %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		ret, d = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("dup data in ESTABLISHED: ret %d flags %#x seq %d ack %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.RespRetransmits != 2 {
			t.Fatalf("resp_retransmits after keepalive + dup data = %d, want 2", st.RespRetransmits)
		}

		// Round 3 (--tcp-close-after 3): Request 3 (229..293, ack=S+161) -> Response 3 + FIN in FIN_WAIT
		// (snd_una = S+161, rcv_nxt = 293). Old pure ACK (ack = S+81 < snd_una) is ignored, whereas
		// current pure dup-ACK (ack = S+161 == snd_una, seq = 293) DOES resend Response 3 + FIN.
		ret, d = srvRun(t, objs, toServer(false, 229, iss+161, tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+161 || d.tcp.Ack != 293 {
			t.Fatalf("resp 3+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 293, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("old pure ACK (ack < snd_una) in FIN_WAIT: ret %d, want XDP_DROP", ret)
		}
		ret, d = srvRun(t, objs, toServer(false, 293, iss+161, tcpACK, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+161 || d.tcp.Ack != 293 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("pure dup-ACK in FIN_WAIT: ret %d flags %#x seq %d ack %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		if st := srvStats(t, objs); st.RespRetransmits != 3 {
			t.Fatalf("final resp_retransmits = %d, want 3", st.RespRetransmits)
		}
	})

	t.Run("abnormal_paths_answer_with_unacked_resp_or_fin", func(t *testing.T) {
		objs := sharedTCPServerObjs(t)
		want := deterministicPayload(80)
		setupServerRespond(t, objs, false, false, 64, want, 2)
		iss, synTS := handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(1460), tsOpt(1000, 0)}, nil)

		// 1. ESTABLISHED with Response 1 [S+1, S+81) unacknowledged (rcv_nxt=165, ts_recent=2000):
		// PAWS reject, stale SYN challenge, off-seq RST challenge (win=0), and ack > snd_nxt must
		// ALL answer with Response 1 carrying ack=165 instead of a bare ACK.
		req1 := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		req1.opts = []layers.TCPOption{tsOpt(2000, synTS)}
		ret, d := srvRun(t, objs, req1)
		if ret != xdpTx || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("resp 1: ret %d seq %d ack %d", ret, d.tcp.Seq, d.tcp.Ack)
		}

		pawsDup := toServer(false, 101, iss+1, tcpACK, 0)
		pawsDup.opts = []layers.TCPOption{tsOpt(1000, synTS)} // TSval 1000 < ts_recent 2000
		staleSyn := toServer(false, 9000, 0, tcpSYN, 0)
		offRst := toServer(false, 900, 0, tcpRST, 0)
		offRst.win = 0
		ackBeyond := toServer(false, 165, iss+500, tcpACK, 0)
		ackBeyond.opts = []layers.TCPOption{tsOpt(2010, synTS)}
		for name, s := range map[string]seg{
			"paws":       pawsDup,
			"stale_syn":  staleSyn,
			"off_rst":    offRst,
			"ack_beyond": ackBeyond,
		} {
			ret, d = srvRun(t, objs, s)
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("ESTABLISHED unacked resp (%s): ret %d flags %#x seq %d ack %d len %d, want Resp 1 ack=165",
					name, ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
			}
		}

		// Once Response 1 is acknowledged (nothing unacknowledged), all 4 abnormal paths send a bare ACK.
		// Advance ackBeyond's TSval past ack1's TSval=2020 so it reaches ack > snd_nxt instead of PAWS.
		ack1 := toServer(false, 165, iss+81, tcpACK, 0)
		ack1.opts = []layers.TCPOption{tsOpt(2020, synTS)}
		if ret, _ = srvRun(t, objs, ack1); ret != xdpDrop {
			t.Fatalf("ACK of resp 1: ret %d", ret)
		}
		ackBeyondIdle := ackBeyond
		ackBeyondIdle.opts = []layers.TCPOption{tsOpt(2025, synTS)}
		for name, s := range map[string]seg{
			"paws":       pawsDup,
			"stale_syn":  staleSyn,
			"off_rst":    offRst,
			"ack_beyond": ackBeyondIdle,
		} {
			ret, d = srvRun(t, objs, s)
			if ret != xdpTx || tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+81 || d.tcp.Ack != 165 || len(d.tcp.Payload) != 0 {
				t.Fatalf("ESTABLISHED idle (%s): ret %d flags %#x seq %d ack %d len %d, want bare ACK",
					name, ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
			}
		}

		// 2. FIN_WAIT (--tcp-close-after 2): Request 2 (165..229) -> Response 2 + FIN [S+81, S+161)+FIN ack=229.
		req2 := toServer(false, 165, iss+81, tcpACK|tcpPSH, 64)
		req2.opts = []layers.TCPOption{tsOpt(2030, synTS)}
		ret, d = srvRun(t, objs, req2)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 {
			t.Fatalf("resp 2+FIN: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		ackBeyond2 := toServer(false, 229, iss+500, tcpACK, 0)
		ackBeyond2.opts = []layers.TCPOption{tsOpt(2035, synTS)}
		for name, s := range map[string]seg{"paws": pawsDup, "off_rst": offRst, "ack_beyond": ackBeyond2} {
			ret, d = srvRun(t, objs, s)
			if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
				t.Fatalf("FIN_WAIT unacked resp+FIN (%s): ret %d flags %#x seq %d ack %d len %d",
					name, ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
			}
		}

		// Peer ACKs response data only (ack=S+161, our FIN at S+161 still unacknowledged) ->
		// abnormal paths answer with our FIN (seq=S+161, ack=229, len=0).
		// Advance ackBeyond's TSval past ackDataOnly's TSval=2040 so it reaches ack > snd_nxt instead of PAWS.
		ackDataOnly := toServer(false, 229, iss+161, tcpACK, 0)
		ackDataOnly.opts = []layers.TCPOption{tsOpt(2040, synTS)}
		ret, d = srvRun(t, objs, ackDataOnly)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+161 || d.tcp.Ack != 229 {
			t.Fatalf("data-only ACK in FIN_WAIT: ret %d flags %#x seq %d ack %d", ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack)
		}
		ackBeyondFinOnly := ackBeyond2
		ackBeyondFinOnly.opts = []layers.TCPOption{tsOpt(2045, synTS)}
		for name, s := range map[string]seg{"paws": pawsDup, "off_rst": offRst, "ack_beyond": ackBeyondFinOnly} {
			ret, d = srvRun(t, objs, s)
			if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+161 || d.tcp.Ack != 229 || len(d.tcp.Payload) != 0 {
				t.Fatalf("FIN_WAIT unacked FIN only (%s): ret %d flags %#x seq %d ack %d len %d, want FIN|ACK",
					name, ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
			}
		}
		if st := srvStats(t, objs); st.Unexpected != 4 || st.PawsDrops != 4 {
			t.Fatalf("abnormal path classification: unexpected=%d paws_drops=%d, want 4/4", st.Unexpected, st.PawsDrops)
		}
	})

	t.Run("in_order_fin_with_dup_data_answers_with_resp_plus_fin", func(t *testing.T) {
		want := deterministicPayload(80)

		// 1. ESTABLISHED: both Response 1 [S+1, S+81) and the peer's initial separate FIN at 165
		// are lost (if that separate FIN had arrived, the flow would already be in LAST_ACK); on RTO
		// the peer collapses its unacknowledged request tail + FIN into 101..165+FIN (end == rcv_nxt,
		// payload_len > 0). Accept the FIN and answer immediately with Response 1 + our FIN
		// (seq=S+1, ack=166) instead of a bare FIN.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss := handshake(t, objs, false)
		if ret, _ := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("req 1: ret %d", ret)
		}
		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpFIN|tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("collapsed dup-data+FIN in ESTABLISHED: ret %d flags %#x seq %d ack %d len %d, want resp+FIN seq=%d ack=166",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), iss+1)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsLastAck || f.RcvNxt != 166 || f.FinSent != 1 || f.SndUna != iss+1 || f.SndNxt != iss+82 || f.RespInFlight != 80 {
			t.Fatalf("flow after collapsed dup-data+FIN: ok=%v %+v", ok, f)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("final ACK: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.FinRcvd != 1 || st.FinSent != 1 {
			t.Fatalf("ESTABLISHED collapsed dup-data+FIN stats: %+v", st)
		}

		// 2. FIN_WAIT (--tcp-close-after 1): Response 1 + FIN [S+1, S+81)+FIN is lost; peer closes
		// and its RTO collapses 101..165+FIN -> accept the FIN and answer with Response 1 + our FIN
		// (seq=S+1, ack=166) instead of a bare FIN.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 1)
		iss = handshake(t, objs, false)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("close-after req 1: ret %d", ret)
		}
		ret, d = srvRun(t, objs, toServer(false, 101, iss+1, tcpFIN|tcpACK|tcpPSH, 64))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpFIN|tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 166 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("collapsed dup-data+FIN in FIN_WAIT: ret %d flags %#x seq %d ack %d len %d, want resp+FIN seq=%d ack=166",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload), iss+1)
		}
		if ret, _ = srvRun(t, objs, toServer(false, 166, iss+82, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("close-after final ACK: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.Closed != 1 || st.ResponsesSent != 1 || st.RespRetransmits != 1 || st.FinRcvd != 1 || st.FinSent != 1 {
			t.Fatalf("FIN_WAIT collapsed dup-data+FIN stats: %+v", st)
		}
	})

	t.Run("staged_counters_no_stats_snapshot_and_failed_builds_touch_only_build_errors", func(t *testing.T) {
		if _, hasSnapshot := reflect.TypeOf(BpfTcpSrvReply{}).FieldByName("SavedStats"); hasSnapshot {
			t.Fatal("BpfTcpSrvReply still contains SavedStats snapshot field")
		}

		want := deterministicPayload(80)
		zero := uint32(0)

		// 1. Failed SYN-ACK build on a brand-new SYN (f == NULL):
		// must change no counter except build_errors, and retry counts syn_rcvd=1, synack_sent=1.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, true, false, 64, want, 0)
		var cfg BpfTcpSrvCfg
		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		baseStats := srvStats(t, objs)
		cfg.IpVersion = 7 // parses IPv6 bare path, fails deterministically in tcp_srv_reply_inner
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		if ret, _ := srvRun(t, objs, toServer(true, 100, 0, tcpSYN, 0)); ret != xdpDrop {
			t.Fatalf("failed new SYN build: ret %d, want XDP_DROP", ret)
		}
		wantStats := baseStats
		wantStats.BuildErrors = 1
		if got := srvStats(t, objs); got != wantStats {
			t.Fatalf("failed new SYN build changed counters:\ngot  %+v\nwant %+v", got, wantStats)
		}

		cfg.IpVersion = 6
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		ret, d := srvRun(t, objs, toServer(true, 100, 0, tcpSYN, 0))
		if ret != xdpTx || tcpFlags(d.tcp) != tcpSYN|tcpACK {
			t.Fatalf("retried SYN: ret %d", ret)
		}
		if st := srvStats(t, objs); st.SynRcvd != 1 || st.SynackSent != 1 || st.BuildErrors != 1 {
			t.Fatalf("stats after retried SYN: %+v", st)
		}

		// 2. Failed build on all four abnormal paths while a response is in flight:
		// must leave flow state and every counter except build_errors untouched.
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, true, false, 64, want, 0)
		iss6, synTS6 := handshakeWithOpts(t, objs, true, []layers.TCPOption{mssOpt(1220), tsOpt(1000, 0)}, nil)
		req6 := toServer(true, 101, iss6+1, tcpACK|tcpPSH, 64)
		req6.opts = []layers.TCPOption{tsOpt(2000, synTS6)}
		if ret, _ = srvRun(t, objs, req6); ret != xdpTx {
			t.Fatalf("initial IPv6 resp: ret %d", ret)
		}
		inFlightStats := srvStats(t, objs)
		inFlightFlow, _ := srvFlow(t, objs, true)

		if err := objs.TcpSrvCfgMap.Lookup(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.IpVersion = 7
		if err := objs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
			t.Fatal(err)
		}
		paws6 := toServer(true, 101, iss6+1, tcpACK, 0)
		paws6.opts = []layers.TCPOption{tsOpt(1000, synTS6)}
		rst6 := toServer(true, 900, 0, tcpRST, 0)
		rst6.win = 0
		syn6 := toServer(true, 9000, 0, tcpSYN, 0)
		beyond6 := toServer(true, 165, iss6+500, tcpACK, 0)
		beyond6.opts = []layers.TCPOption{tsOpt(2010, synTS6)}
		for i, s := range []seg{paws6, rst6, syn6, beyond6} {
			if ret, _ = srvRun(t, objs, s); ret != xdpDrop {
				t.Fatalf("failed abnormal build %d: ret %d, want XDP_DROP", i, ret)
			}
		}
		wantInFlight := inFlightStats
		wantInFlight.BuildErrors = 4
		if got := srvStats(t, objs); got != wantInFlight {
			t.Fatalf("failed abnormal builds changed counters:\ngot  %+v\nwant %+v", got, wantInFlight)
		}
		if gotFlow, ok := srvFlow(t, objs, true); !ok || gotFlow != inFlightFlow {
			t.Fatalf("failed abnormal builds mutated flow:\ngot  %+v\nwant %+v", gotFlow, inFlightFlow)
		}
	})
}

func TestTcpServerRespondRound5Fixes(t *testing.T) {
	t.Run("zero_window_response_drop_recovers_on_window_update", func(t *testing.T) {
		want := deterministicPayload(80)

		// 1. Linux zero-window payload drop: peer sends Request 1 (101..165) advertising win=0;
		// responder emits Response 1 [S+1, S+81) with ack=165 and marks the flow. Linux accepts
		// ack=165 (stopping its retransmit timer), drops the 80B payload (TCPZeroWindowDrop),
		// ACKs seq=165 ack=S+1 win=0, and later sends a pure-ACK window update at seq=165.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		iss, _ := handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(1460)}, nil)

		req1 := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		req1.win = 0
		ret, d := srvRun(t, objs, req1)
		if ret != xdpTx || tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("initial resp into zero window: ret %d flags %#x seq %d ack %d len %d",
				ret, tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}

		// Peer accepted ack=165 and dropped payload -> sends pure ACK seq=165, ack=S+1, win=0 -> drop.
		zwAck := toServer(false, 165, iss+1, tcpACK, 0)
		zwAck.win = 0
		if ret, _ = srvRun(t, objs, zwAck); ret != xdpDrop {
			t.Fatalf("peer zero-window ACK: ret %d, want XDP_DROP", ret)
		}
		// Partial window update still < R (79 < 80) -> drop, keep mark set.
		smallUpd := toServer(false, 165, iss+1, tcpACK, 0)
		smallUpd.win = 79
		if ret, _ = srvRun(t, objs, smallUpd); ret != xdpDrop {
			t.Fatalf("partial window update (79 < 80): ret %d, want XDP_DROP", ret)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RespWndBlocked != 1 {
			t.Fatalf("flow mark after <R window update: ok=%v %+v, want RespWndBlocked=1", ok, f)
		}
		if st := srvStats(t, objs); st.RespRetransmits != 0 || st.RespWndSuppressed != 2 {
			t.Fatalf("before window >= R: got %+v, want two suppressions and no retransmits", st)
		}

		// First pure-ACK window update opening window to >= R (win=80) resends Response 1 once and clears mark.
		openUpd := toServer(false, 165, iss+1, tcpACK, 0)
		openUpd.win = 80
		ret, d = srvRun(t, objs, openUpd)
		if ret != xdpTx {
			t.Fatalf("window update (win=80): ret %d, want XDP_TX Resp 1 resend", ret)
		}
		if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("window update (win=80): flags %#x seq %d ack %d len %d, want Resp 1 resend",
				tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RespWndBlocked != 0 {
			t.Fatalf("flow mark after >=R window update resend: ok=%v %+v, want RespWndBlocked=0", ok, f)
		}
		// Duplicate pure ACK at seq=165 with open window must NOT resend again once the mark is cleared.
		dupOpen := toServer(false, 165, iss+1, tcpACK, 0)
		dupOpen.win = 65535
		if ret, _ = srvRun(t, objs, dupOpen); ret != xdpDrop {
			t.Fatalf("second open-window pure ACK after mark cleared: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.RespRetransmits != 1 || st.ResponsesSent != 1 {
			t.Fatalf("stats after single window-update resend: %+v", st)
		}
		// Peer ACKs Response 1 -> clears RespInFlight.
		if ret, _ = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK, 0)); ret != xdpDrop {
			t.Fatalf("ACK of resent Resp 1: ret %d, want XDP_DROP", ret)
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RespInFlight != 0 {
			t.Fatalf("flow after ACK of Resp 1: ok=%v %+v", ok, f)
		}

		// 2. Synthetic window-shrink stimulus for WS=2 (Linux does not shrink its advertised window
		// without receiving data): Request 1 goes out with an open window (mark initially 0), then a
		// synthetic duplicate-data segment with raw win=19 (19 << 2 = 76 < 80) exercises
		// tcp_srv_retrans_inflight suppressing the resend and setting resp_wnd_blocked=1, followed by
		// pure-ACK window updates at raw win=19 (still < R) and raw win=20 (80 == R, resends once and
		// clears the mark). Request 2 below then covers a Linux zero-window pure ACK after an
		// open-window request (receive-memory drop).
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, want, 0)
		ws2 := layers.TCPOption{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{2}}
		iss, _ = handshakeWithOpts(t, objs, false, []layers.TCPOption{mssOpt(1460), ws2}, nil)
		if ret, _ = srvRun(t, objs, toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("WS=2 req 1: ret %d", ret)
		}
		suppressedRtx := toServer(false, 101, iss+1, tcpACK|tcpPSH, 64)
		suppressedRtx.win = 19 // synthetic shrunk window: 19 << 2 = 76 < 80 -> suppressed, marks flow
		if ret, _ = srvRun(t, objs, suppressedRtx); ret != xdpDrop {
			t.Fatalf("WS=2 window-suppressed rtx: ret %d, want XDP_DROP", ret)
		}
		updSmall := toServer(false, 165, iss+1, tcpACK, 0)
		updSmall.win = 19
		if ret, _ = srvRun(t, objs, updSmall); ret != xdpDrop {
			t.Fatalf("WS=2 window update 76 < 80: ret %d, want XDP_DROP", ret)
		}
		updFit := toServer(false, 165, iss+1, tcpACK, 0)
		updFit.win = 20 // 20 << 2 = 80 == R -> resends once and clears mark
		ret, d = srvRun(t, objs, updFit)
		if ret != xdpTx {
			t.Fatalf("WS=2 window update 80 == R: ret %d, want XDP_TX", ret)
		}
		if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+1 || d.tcp.Ack != 165 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("WS=2 window update 80 == R: flags %#x seq %d ack %d len %d",
				tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, updFit); ret != xdpDrop {
			t.Fatalf("WS=2 duplicate window update: ret %d, want XDP_DROP", ret)
		}

		// Peer sends Request 2 (165..229) with open window, then drops Response 2 on zero window
		// (sending pure ACK seq=229, ack=S+81, win=0) and opens window to raw win=20 -> resends once.
		if ret, _ = srvRun(t, objs, toServer(false, 165, iss+81, tcpACK|tcpPSH, 64)); ret != xdpTx {
			t.Fatalf("WS=2 req 2: ret %d", ret)
		}
		zw2 := toServer(false, 229, iss+81, tcpACK, 0)
		zw2.win = 0
		if ret, _ = srvRun(t, objs, zw2); ret != xdpDrop {
			t.Fatalf("WS=2 req 2 zero-window ACK: ret %d, want XDP_DROP", ret)
		}
		upd2 := toServer(false, 229, iss+81, tcpACK, 0)
		upd2.win = 20
		ret, d = srvRun(t, objs, upd2)
		if ret != xdpTx {
			t.Fatalf("WS=2 req 2 window update: ret %d, want XDP_TX", ret)
		}
		if tcpFlags(d.tcp) != tcpACK|tcpPSH || d.tcp.Seq != iss+81 || d.tcp.Ack != 229 || !bytes.Equal(d.tcp.Payload, want) {
			t.Fatalf("WS=2 req 2 window update: flags %#x seq %d ack %d len %d",
				tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if ret, _ = srvRun(t, objs, upd2); ret != xdpDrop {
			t.Fatalf("WS=2 req 2 second window update: ret %d, want XDP_DROP", ret)
		}
		if st := srvStats(t, objs); st.RespRetransmits != 2 || st.ResponsesSent != 2 {
			t.Fatalf("WS=2 final stats: %+v", st)
		}
	})

	t.Run("resp_too_large_accepts_whole_segment_without_q_clamp", func(t *testing.T) {
		// 1. Peer MSS too small (Q=64, R=1000 > default IPv4 peer_mss=536 when SYN omits MSS):
		// streaming 1448B segments (22*Q + 40B) must be accepted as a whole, not clamped to Q=64.
		objs := sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, false, 64, deterministicPayload(1000), 0)
		iss := handshake(t, objs, false) // no MSS option -> peer_mss = 536

		ret, d := srvRun(t, objs, toServer(false, 101, iss+1, tcpACK, 1448))
		if ret != xdpTx {
			t.Fatalf("1448B segment under resp_too_large: ret %d, want XDP_TX", ret)
		}
		if tcpFlags(d.tcp) != tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 1549 || len(d.tcp.Payload) != 0 {
			t.Fatalf("1448B segment under resp_too_large: flags %#x seq %d ack %d len %d, want bare ACK 1549",
				tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.RcvNxt != 1549 || f.BytesRcvd != 1448 || f.ReqBytes != 0 || f.RespInFlight != 0 {
			t.Fatalf("flow after 1448B resp_too_large segment: ok=%v %+v", ok, f)
		}

		// Second 1448B segment with trailing FIN (1549..2997+FIN) -> whole segment and FIN accepted.
		ret, d = srvRun(t, objs, toServer(false, 1549, iss+1, tcpFIN|tcpACK|tcpPSH, 1448))
		if ret != xdpTx {
			t.Fatalf("1448B+FIN under resp_too_large: ret %d, want XDP_TX", ret)
		}
		if tcpFlags(d.tcp) != tcpFIN|tcpACK || d.tcp.Seq != iss+1 || d.tcp.Ack != 2998 || len(d.tcp.Payload) != 0 {
			t.Fatalf("1448B+FIN under resp_too_large: flags %#x seq %d ack %d len %d, want FIN|ACK 2998",
				tcpFlags(d.tcp), d.tcp.Seq, d.tcp.Ack, len(d.tcp.Payload))
		}
		if f, ok := srvFlow(t, objs, false); !ok || f.State != tsLastAck || f.RcvNxt != 2998 || f.BytesRcvd != 2896 || f.ReqBytes != 0 {
			t.Fatalf("flow after 1448B+FIN resp_too_large: ok=%v %+v", ok, f)
		}
		if st := srvStats(t, objs); st.RespTooLarge != 2 || st.ResponsesSent != 0 || st.BytesRcvd != 2896 || st.FinRcvd != 1 || st.FinSent != 1 {
			t.Fatalf("peer-MSS resp_too_large stats: %+v", st)
		}

		// 2. Device MTU overflow inside VXLAN tunnel (Q=64, R=1420 fits peer_mss=1460, exceeds MTU 1500):
		// multi-Q 200B segment (101..301) is accepted as a whole (ack=301).
		objs = sharedTCPServerObjs(t)
		setupServerRespond(t, objs, false, true, 64, deterministicPayload(1420), 0)
		outerSrcMAC := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
		outerDstMAC := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
		wrapVXLAN4 := func(inner []byte) []byte {
			vx := []byte{0x08, 0, 0, 0, 0, 0, 88, 0}
			return wrapEth(outerDstMAC, outerSrcMAC, 0x0800,
				wrapIPv4(net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}, 17, wrapUDP(50000, 4789, append(vx, inner...))))
		}
		syn := toServer(false, 100, 0, tcpSYN, 0)
		syn.opts = []layers.TCPOption{mssOpt(1460)}
		ret, out := runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, syn)))
		if ret != xdpTx {
			t.Fatalf("VXLAN SYN: ret %d", ret)
		}
		iss = decode(t, out[50:]).tcp.Seq
		if ret, _ = runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK, 0)))); ret != xdpDrop {
			t.Fatalf("VXLAN handshake ACK: ret %d", ret)
		}
		ret, out = runProg(t, objs.XdpRxTcpServer, wrapVXLAN4(buildSeg(t, toServer(false, 101, iss+1, tcpACK|tcpPSH, 200))))
		if ret != xdpTx {
			t.Fatalf("VXLAN 200B under resp_too_large: ret %d, want XDP_TX", ret)
		}
		inner := decode(t, out[50:])
		if tcpFlags(inner.tcp) != tcpACK || inner.tcp.Ack != 301 || len(inner.tcp.Payload) != 0 {
			t.Fatalf("VXLAN 200B under resp_too_large: flags %#x ack %d len %d, want bare ACK 301",
				tcpFlags(inner.tcp), inner.tcp.Ack, len(inner.tcp.Payload))
		}
		if st := srvStats(t, objs); st.RespTooLarge != 1 || st.BytesRcvd != 200 || st.ResponsesSent != 0 {
			t.Fatalf("VXLAN resp_too_large stats: %+v", st)
		}
	})
}

var _ = xdpAborted
var _ = tfClosed
var _ = tfDone
var _ = tsEstablished
var _ = tsLastAck

func TestTcpFlowLedger(t *testing.T) {
	t.Run("tx data", func(t *testing.T) {
		objs := loadTCPObjs(t)
		frame := setupClient(t, objs, clientOpts{}, established(1000))
		for i := 0; i < 3; i++ {
			if ret, _ := txOnce(t, objs, frame); ret != xdpTx {
				t.Fatalf("frame %d: ret %d", i, ret)
			}
		}
		if f := getFlow(t, objs, 0); f.TxPkts != 3 || f.TxData != 3 || f.TxRtx != 0 {
			t.Fatalf("ledger tx=%d data=%d rtx=%d, want 3/3/0", f.TxPkts, f.TxData, f.TxRtx)
		}
	})
	t.Run("tx retransmission", func(t *testing.T) {
		objs := loadTCPObjs(t)
		f := established(0)
		f.SndUna, f.SndNxt, f.SndMax = 1, 1001, 1001
		frame := setupClient(t, objs, clientOpts{rtoNs: 1000}, f) // LastSendNs = 0: RTO expired
		if ret, _ := txOnce(t, objs, frame); ret != xdpTx {
			t.Fatalf("ret %d", ret)
		}
		if g := getFlow(t, objs, 0); g.TxPkts != 1 || g.TxData != 0 || g.TxRtx != 1 {
			t.Fatalf("ledger tx=%d data=%d rtx=%d, want 1/0/1", g.TxPkts, g.TxData, g.TxRtx)
		}
	})
	t.Run("rx reply", func(t *testing.T) {
		objs := loadTCPObjs(t)
		setupClient(t, objs, clientOpts{}, synSent(1000))
		s := fromPeer(false, 0, 5000, 1001, tcpSYN|tcpACK)
		s.win = 1000
		if ret, _ := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, s)); ret != xdpTx {
			t.Fatalf("ret %d", ret)
		}
		if f := getFlow(t, objs, 0); f.RxPkts != 1 || f.RxReplies != 1 || f.TxPkts != 0 {
			t.Fatalf("ledger rx=%d replies=%d tx=%d, want 1/1/0", f.RxPkts, f.RxReplies, f.TxPkts)
		}
	})
}

// Retained old tuples must remain reachable after their concurrency slot advances.
func TestTcpRepeatedConnections(t *testing.T) {
	for _, tc := range []struct {
		name      string
		drain     bool
		states    []uint8
		wantIndex uint32
	}{
		{"advance", false, []uint8{tfDone, tfClosed}, 1},
		{"failed attempt", false, []uint8{tfFailed, tfClosed}, 1},
		{"finite end", false, []uint8{tfDone}, math.MaxUint32},
		{"drain prevents refill", true, []uint8{tfDone, tfClosed}, math.MaxUint32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := loadTCPObjs(t)
			flows := make([]BpfTcpFlow, len(tc.states))
			for i, s := range tc.states {
				flows[i] = BpfTcpFlow{State: s, Iss: 1000 + uint32(i), SndNxt: 1001, SndMax: 1001, RcvNxt: 5002, Started: 1}
			}
			if len(flows) > 1 {
				flows[1].Started = 0
			}
			frame := setupClient(t, objs, clientOpts{}, flows...)
			var cfg BpfTcpCfg
			if err := objs.TcpCfgMap.Lookup(uint32(0), &cfg); err != nil {
				t.Fatal(err)
			}
			cfg.SlotCount = 1
			if tc.drain {
				cfg.Drain = 1
			}
			if err := objs.TcpCfgMap.Put(uint32(0), cfg); err != nil {
				t.Fatal(err)
			}
			n := ebpf.MustPossibleCPU()
			cpus := make([]BpfTcpCpuState, n)
			for i := range cpus {
				cpus[i] = BpfTcpCpuState{Stride: 1, Count: 1}
			}
			if err := objs.TcpCpuStateMap.Put(uint32(0), cpus); err != nil {
				t.Fatal(err)
			}
			if err := objs.MixedCfgMap.Put(uint32(0), BpfMixedCfg{Workers: 1}); err != nil {
				t.Fatal(err)
			}
			if err := objs.TcpSlotMap.Put(uint32(0), uint32(0)); err != nil {
				t.Fatal(err)
			}
			ret, out := runProg(t, objs.XdpTxTcpMixed, frame)
			var current uint32
			if err := objs.TcpSlotMap.Lookup(uint32(0), &current); err != nil {
				t.Fatal(err)
			}
			if current != tc.wantIndex {
				t.Fatalf("current=%d want=%d", current, tc.wantIndex)
			}
			if current != math.MaxUint32 {
				if ret != xdpTx || uint16(decode(t, out).tcp.SrcPort) != testPortBase+1 {
					t.Fatal("next connection did not use fresh port")
				}
				if clientStats(t, objs).Started != 1 {
					t.Fatal("initial SYN not counted")
				}
				runProg(t, objs.XdpTxTcpMixed, frame)
				if clientStats(t, objs).Started != 1 {
					t.Fatal("SYN counted twice")
				}
				before := getFlow(t, objs, 1)
				for _, flags := range []uint8{tcpFIN | tcpACK, tcpACK, tcpRST | tcpACK} {
					ret, _ := runProg(t, objs.XdpRxTcpMixed, buildSeg(t, fromPeer(false, 0, 5001, 1001, flags)))
					if flags == tcpFIN|tcpACK && ret != xdpTx {
						t.Fatal("old FIN was not ACKed")
					}
					if got := getFlow(t, objs, 1); got != before {
						t.Fatal("old packet changed new connection")
					}
				}
			} else {
				var closed uint32
				if err := objs.MixedClosedMap.Lookup(uint32(0), &closed); err != nil {
					t.Fatal(err)
				}
				if closed != 1 {
					t.Fatalf("retired slots=%d", closed)
				}
				runProg(t, objs.XdpTxTcpMixed, frame)
				if err := objs.MixedClosedMap.Lookup(uint32(0), &closed); err != nil {
					t.Fatal(err)
				}
				if closed != 1 {
					t.Fatal("slot retired twice")
				}
			}
		})
	}
}

func TestTcpRepeatedStopFlags(t *testing.T) {
	for _, stopGlobal := range []bool{false, true} {
		t.Run(fmt.Sprint(stopGlobal), func(t *testing.T) {
			objs := loadTCPObjs(t)
			frame := setupClient(t, objs, clientOpts{}, BpfTcpFlow{State: tfDone}, BpfTcpFlow{State: tfClosed, Iss: 1000}, BpfTcpFlow{State: tfClosed, Iss: 2000})
			var cfg BpfTcpCfg
			if err := objs.TcpCfgMap.Lookup(uint32(0), &cfg); err != nil {
				t.Fatal(err)
			}
			cfg.SlotCount = 1
			if stopGlobal {
				cfg.Drain = 1
			}
			if err := objs.TcpCfgMap.Put(uint32(0), cfg); err != nil {
				t.Fatal(err)
			}
			var tmpl BpfTcpTemplate
			if err := objs.TcpTemplateMap.Lookup(uint32(0), &tmpl); err != nil {
				t.Fatal(err)
			}
			if !stopGlobal {
				tmpl.Cfg.Drain = 1
			} // deliberately disagree during a map update
			if err := objs.TcpTemplateMap.Put(uint32(0), tmpl); err != nil {
				t.Fatal(err)
			}
			states := make([]BpfTcpCpuState, ebpf.MustPossibleCPU())
			for i := range states {
				states[i] = BpfTcpCpuState{Count: 1, Stride: 1}
			}
			if err := objs.TcpCpuStateMap.Put(uint32(0), states); err != nil {
				t.Fatal(err)
			}
			if err := objs.MixedCfgMap.Put(uint32(0), BpfMixedCfg{Workers: 1}); err != nil {
				t.Fatal(err)
			}
			if err := objs.TcpSlotMap.Put(uint32(0), uint32(0)); err != nil {
				t.Fatal(err)
			}
			ret, _ := runProg(t, objs.XdpTxTcpMixed, frame)
			if stopGlobal {
				if ret != xdpDrop || getFlow(t, objs, 1).State != tfClosed {
					t.Fatal("global drain allowed refill")
				}
				if err := objs.TcpSlotMap.Put(uint32(0), uint32(1)); err != nil {
					t.Fatal(err)
				}
				ret, _ = runProg(t, objs.XdpTxTcpMixed, frame)
				if ret != xdpDrop || getFlow(t, objs, 1).State != tfSkipped {
					t.Fatal("global drain allowed first SYN")
				}
			} else if ret != xdpTx || getFlow(t, objs, 1).State != tfSynSent || getFlow(t, objs, 2).State != tfClosed {
				t.Fatal("template stop flags consumed unstarted connections")
			}
		})
	}
}

func TestTcpRepeatedUnevenCompletion(t *testing.T) {
	objs := loadTCPObjs(t)
	// Slots 0/1/3 stall while slot 2 finishes its last reserved connection first.
	flows := []BpfTcpFlow{established(1000), established(2000), {State: tfDone}, established(4000), {State: tfClosed, Iss: 5000}, {State: tfClosed, Iss: 6000}}
	for i := range flows {
		flows[i].SndWnd = 0
	}
	frame := setupClient(t, objs, clientOpts{}, flows...)
	var cfg BpfTcpCfg
	if err := objs.TcpCfgMap.Lookup(uint32(0), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.SlotCount = 4
	if err := objs.TcpCfgMap.Put(uint32(0), cfg); err != nil {
		t.Fatal(err)
	}
	states := make([]BpfTcpCpuState, ebpf.MustPossibleCPU())
	for i := range states {
		states[i] = BpfTcpCpuState{Count: 4, Stride: 1}
	}
	if err := objs.TcpCpuStateMap.Put(uint32(0), states); err != nil {
		t.Fatal(err)
	}
	if err := objs.MixedCfgMap.Put(uint32(0), BpfMixedCfg{Workers: 1}); err != nil {
		t.Fatal(err)
	}
	for i := uint32(0); i < 4; i++ {
		if err := objs.TcpSlotMap.Put(i, i); err != nil {
			t.Fatal(err)
		}
	}
	runProg(t, objs.XdpTxTcpMixed, frame)
	var retired uint32
	if err := objs.MixedClosedMap.Lookup(uint32(0), &retired); err != nil {
		t.Fatal(err)
	}
	if retired != 1 || getFlow(t, objs, 4).State != tfClosed || getFlow(t, objs, 5).State != tfClosed {
		t.Fatal("unexpected early completion")
	}
	finish := func(idx uint32) {
		f := getFlow(t, objs, idx)
		f.State = tfDone
		if err := objs.TcpFlowMap.Put(idx, f); err != nil {
			t.Fatal(err)
		}
	}
	finish(0)
	finish(1)
	ports := map[uint16]bool{}
	for range 2 {
		ret, out := runProg(t, objs.XdpTxTcpMixed, frame)
		if ret != xdpTx {
			t.Fatal("remaining slots did not replenish")
		}
		ports[uint16(decode(t, out).tcp.SrcPort)] = true
	}
	if !ports[testPortBase+4] || !ports[testPortBase+5] {
		t.Fatalf("remaining ports not used: %v", ports)
	}
	if err := objs.MixedClosedMap.Lookup(uint32(0), &retired); err != nil {
		t.Fatal(err)
	}
	if retired != 1 {
		t.Fatal("worker stopped before reserved connections finished")
	}
	finish(3)
	finish(4)
	finish(5)
	runProg(t, objs.XdpTxTcpMixed, frame)
	if err := objs.MixedClosedMap.Lookup(uint32(0), &retired); err != nil {
		t.Fatal(err)
	}
	if retired != 4 {
		t.Fatalf("slots still active after all six connections finished: %d", retired)
	}
}

func TestTcpServerTunnelEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name  string
		proto uint8
		shim  []byte
		v6    bool
	}{
		{"ipip", 4, nil, false},
		{"gre", 47, []byte{0, 0, 8, 0}, false},
		{"ip6tnl", 4, nil, true},
		{"keyed ip6gre", 47, []byte{0x20, 0, 8, 0, 0, 0, 0, 7}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := sharedTCPServerObjs(t)
			setupServerTunnel(t, objs, false, 1500)
			// Only the outer source or destination differs. Each handshake
			// must succeed while the other connections are established.
			for _, pair := range [][2]byte{{1, 2}, {3, 2}, {1, 4}} {
				wrap := func(inner []byte) []byte {
					payload := append(tc.shim, inner[14:]...)
					if tc.v6 {
						src, dst := net.ParseIP("2001:db8::"), net.ParseIP("2001:db8::")
						src[15], dst[15] = pair[0], pair[1]
						return wrapEth(macB, macA, 0x86dd, wrapIPv6(src, dst, tc.proto, payload))
					}
					src, dst := net.IP{192, 0, 2, pair[0]}, net.IP{192, 0, 2, pair[1]}
					return wrapEth(macB, macA, 0x0800, wrapIPv4(src, dst, tc.proto, payload))
				}
				syn := buildSeg(t, toServer(false, 100, 0, tcpSYN, 0))
				frame := wrap(syn)
				ret, out := runProg(t, objs.XdpRxTcpServer, frame)
				if ret != xdpTx {
					t.Fatalf("peer %v: SYN returned %d", pair, ret)
				}
				reply := decode(t, wrapEth(macA, macB, 0x0800, out[len(frame)-len(syn)+14:]))
				if tcpFlags(reply.tcp) != tcpSYN|tcpACK || reply.tcp.Ack != 101 {
					t.Fatalf("peer %v: want SYN-ACK, got %+v", pair, reply.tcp)
				}
				ack := buildSeg(t, toServer(false, 101, reply.tcp.Seq+1, tcpACK, 0))
				if ret, _ := runProg(t, objs.XdpRxTcpServer, wrap(ack)); ret != xdpDrop {
					t.Fatalf("peer %v: handshake ACK returned %d", pair, ret)
				}
			}
			if st := srvStats(t, objs); st.Accepted != 3 || st.Recycled != 0 {
				t.Fatalf("want three independent connections: %+v", st)
			}
		})
	}
}

func TestTcpServerVLANsSeparateSameVNI(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServerTunnel(t, objs, false, 1500)
	for i, vid := range []byte{100, 200} {
		syn := buildSeg(t, toServer(false, uint32(100+i), 0, tcpSYN, 0))
		vx := append([]byte{8, 0, 0, 0, 0, 0, 77, 0}, syn...)
		ip := wrapIPv4(ipA4, ipB4, 17, wrapUDP(50000, 4789, vx))
		frame := wrapEth(macB, macA, 0x88a8, append([]byte{0, vid, 0x81, 0, 0, 7, 8, 0}, ip...))
		if ret, _ := runProg(t, objs.XdpRxTcpServer, frame); ret != xdpTx {
			t.Fatalf("VLAN %d: SYN returned %d", vid, ret)
		}
	}
	if st := srvStats(t, objs); st.Recycled != 0 || st.SynackSent != 2 {
		t.Fatalf("want two independent half-open connections: %+v", st)
	}
}

func TestTcpServerBusyRST(t *testing.T) {
	objs := sharedTCPServerObjs(t)
	setupServer(t, objs, false, 1, false)
	handshake(t, objs, false)
	k := srvKey(false)
	for _, tc := range []struct{ next, seq uint32 }{
		{101, 101}, {0, 0}, {math.MaxUint32, math.MaxUint32},
		{101, 151}, // The owner is still processing 50 bytes before the RST.
	} {
		f, ok := srvFlow(t, objs, false)
		if !ok {
			t.Fatal("missing established flow")
		}
		f.Busy, f.RcvNxt = 1, tc.next
		if err := objs.TcpSrvFlowMap.Put(&k, &f); err != nil {
			t.Fatal(err)
		}
		if ret, _ := srvRun(t, objs, toServer(false, tc.seq, 0, tcpRST, 0)); ret != xdpDrop {
			t.Fatalf("contended RST: ret %d", ret)
		}
		// A second, stale reset must not displace the pending one.
		if ret, _ := srvRun(t, objs, toServer(false, tc.next-1, 0, tcpRST, 0)); ret != xdpDrop {
			t.Fatalf("second RST: ret %d", ret)
		}
		got, ok := srvFlow(t, objs, false)
		if !ok || got.Busy != uint64(tc.seq)<<32|2 || got.RcvNxt != tc.next || got.State != tsEstablished {
			t.Fatalf("no reset handed to owner for seq %d: %+v", tc.seq, got)
		}
	}
	if st := srvStats(t, objs); st.RstRcvd != 4 || st.ResetEst != 0 || st.BusyDrops != 4 {
		t.Fatalf("count receipt now and retirement only on delete: %+v", st)
	}
}

package xdperf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
)

func tcpTestTunnel(name string, outer6, inner6 bool, mode string) guest.PacketVariant {
	inner := tcpTestBase(inner6, 0).Data
	iplen := 20
	if outer6 {
		iplen = 40
	}
	outer := tcpTestBase(outer6, 0).Data[:14+iplen]
	outer = append([]byte(nil), outer...)
	udp := len(outer)
	if outer6 {
		outer[20] = 17
	} else {
		outer[23] = 17
	}
	port := uint16(4789)
	if name == "geneve" {
		port = 6081
	}
	outer = append(outer, 0, 0, byte(port>>8), byte(port), 0, 0, 0, 0)
	if name == "geneve" {
		outer = append(outer, 1, 0, 0x65, 0x58, 0, 0, 7, 0, 0x12, 0x34, 1, 0)
	} else {
		outer = append(outer, 8, 0, 0, 0, 0, 0, 7, 0)
	}
	innerStart := len(outer)
	b := append(outer, inner...)
	l3 := innerStart + 14
	l4 := l3 + 20
	if inner6 {
		l4 += 20
	}
	field, kind, constant := 16, "ipv4", l4-14
	var ipcs []uint16
	if outer6 {
		field, kind, constant = 18, "ipv6", l4-54
	} else {
		ipcs = []uint16{14}
	}
	e := &guest.TCPEncapsulation{InnerL3Offset: uint16(l3), InnerL4Offset: uint16(l4), Lengths: []guest.TCPLengthField{{Offset: uint16(field), Kind: kind, Constant: uint16(constant)}, {Offset: uint16(udp + 4), Kind: "udp", Constant: uint16(l4 - udp)}}, IPv4Checksums: ipcs, UDPChecksums: []guest.TCPUDPChecksum{{Offset: uint16(udp), IPOffset: 14, Mode: mode}}, UDPSourcePort: &guest.TCPUDPSourcePort{Offset: uint16(udp), Base: 49152, Count: 16384}}
	return guest.PacketVariant{Kind: "tcp_flow", Weight: 1, Base: guest.BasePacket{Data: b, Length: uint16(len(b))}, TCPFlow: &guest.TCPFlowVariant{Encapsulation: e, SynOptions: []byte{4, 2, 1, 1}, DataOptions: []byte{1, 1, 1, 1}, Flows: []guest.TCPFlow{{Bytes: "65539"}}}}
}

func tcpMaxGeneveTemplate() guest.PacketVariant {
	v := tcpTestTunnel("geneve", false, false, "lco")
	b := append([]byte(nil), v.Base.Data[:54]...)
	// Existing four-byte option plus 37 more minimum-size options.
	for i := 0; i < 37; i++ {
		b = append(b, 0x12, 0x34, 1, 0)
	}
	b = append(b, v.Base.Data[54:]...)
	b[42] = 38
	v.Base = guest.BasePacket{Data: b, Length: uint16(len(b))}
	e := v.TCPFlow.Encapsulation
	e.InnerL3Offset += 148
	e.InnerL4Offset += 148
	for i := range e.Lengths {
		e.Lengths[i].Constant += 148
	}
	return v
}

// Raw IPv4 saves the inner Ethernet header, allowing 41 minimum options.
func tcpMaxRawGeneveTemplate() guest.PacketVariant {
	v := tcpMaxGeneveTemplate()
	b := append([]byte(nil), v.Base.Data[:202]...)
	for i := 0; i < 3; i++ {
		b = append(b, 0x12, 0x34, 1, 0)
	}
	b = append(b, v.Base.Data[216:]...)
	b[42] = 41
	binary.BigEndian.PutUint16(b[44:], 0x0800)
	v.Base = guest.BasePacket{Data: b, Length: uint16(len(b))}
	e := v.TCPFlow.Encapsulation
	e.InnerL3Offset -= 2
	e.InnerL4Offset -= 2
	for i := range e.Lengths {
		e.Lengths[i].Constant -= 2
	}
	return v
}

func TestTCPEncapValidation(t *testing.T) {
	maxTemplate := tcpMaxGeneveTemplate()
	if maxTemplate.Base.Length != 256 {
		t.Fatal("bad maximum fixture")
	}
	if _, err := parseTCPVariant(maxTemplate); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vxlan", "geneve"} {
		for _, outer6 := range []bool{false, true} {
			for _, inner6 := range []bool{false, true} {
				v := tcpTestTunnel(name, outer6, inner6, "lco")
				if _, err := parseTCPVariant(v); err != nil {
					t.Fatalf("%s %v %v: %v", name, outer6, inner6, err)
				}
			}
		}
	}
	for name, mutate := range map[string]func(*guest.PacketVariant){
		"missing lengths":      func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.Lengths = nil },
		"wrong constant":       func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.Lengths[0].Constant++ },
		"duplicate length":     func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.Lengths[1] = v.TCPFlow.Encapsulation.Lengths[0] },
		"wrong kind":           func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.Lengths[0].Kind = "udp" },
		"missing IP checksum":  func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.IPv4Checksums = nil },
		"missing UDP checksum": func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.UDPChecksums = nil },
		"wrong UDP checksum":   func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.UDPChecksums[0].IPOffset++ },
		"unknown mode":         func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.UDPChecksums[0].Mode = "full" },
		"offset":               func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.InnerL3Offset++ },
		"entropy overlap":      func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.UDPSourcePort.Offset++ },
		"entropy overflow":     func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.UDPSourcePort.Base = 65535 },
		"entropy zero":         func(v *guest.PacketVariant) { v.TCPFlow.Encapsulation.UDPSourcePort.Count = 0 },
		"VXLAN I flag":         func(v *guest.PacketVariant) { v.Base.Data[42] = 0 },
		"unknown tunnel":       func(v *guest.PacketVariant) { binary.BigEndian.PutUint16(v.Base.Data[36:], 9999) },
		"fragment":             func(v *guest.PacketVariant) { v.Base.Data[20] = 0x20 },
		"oversize": func(v *guest.PacketVariant) {
			v.Base.Data = append(v.Base.Data, make([]byte, 256)...)
			v.Base.Length = uint16(len(v.Base.Data))
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := tcpTestTunnel("vxlan", false, false, "zero")
			mutate(&v)
			if _, err := parseTCPVariant(v); err == nil {
				t.Fatal("accepted invalid metadata/header")
			}
		})
	}
	v := tcpTestTunnel("vxlan", true, false, "zero")
	if _, err := parseTCPVariant(v); err == nil {
		t.Fatal("zero IPv6 UDP checksum accepted")
	}
	v = tcpTestTunnel("geneve", false, false, "lco")
	v.Base.Data[52] |= 0x80
	if _, err := parseTCPVariant(v); err == nil {
		t.Fatal("critical GENEVE option accepted")
	}
}

func verifyTCPEncapFrame(t *testing.T, frame []byte, tmpl coreelf.BpfTcpTemplate) {
	t.Helper()
	l3, l4 := int(tmpl.Cfg.L3Off), int(tmpl.Cfg.L4Off)
	if !checksumValid(tmpl.Cfg.PseudoSum + 6 + uint32(len(frame)-l4) + checksumSum(frame[l4:])) {
		t.Fatal("invalid inner TCP checksum")
	}
	if tmpl.Cfg.IpVersion == 4 && !checksumValid(checksumSum(frame[l3:l3+20])) {
		t.Fatal("invalid inner IP checksum")
	}
	for i := 0; i < int(tmpl.LengthCount); i++ {
		p := tmpl.Lengths[i]
		if got := int(binary.BigEndian.Uint16(frame[p.Offset:])); got != int(p.Constant)+len(frame)-l4 {
			t.Fatalf("length %d=%d", p.Offset, got)
		}
	}
	for i := 0; i < int(tmpl.OuterIpCount); i++ {
		p := tmpl.OuterIps[i]
		if p.Version == 4 && tmpl.Cfg.IpIdShared != 0 && tmpl.Cfg.IpVersion == 4 && !bytes.Equal(frame[int(p.Offset)+4:int(p.Offset)+6], frame[l3+4:l3+6]) {
			t.Fatal("shared outer IP ID")
		}
		if p.Version == 4 && !checksumValid(checksumSum(frame[p.Offset:int(p.Offset)+20])) {
			t.Fatal("outer IPv4 checksum")
		}
	}
	for i := 0; i < int(tmpl.UdpCount); i++ {
		u := tmpl.Udps[i]
		off := int(u.Offset)
		if u.Mode == 0 {
			if binary.BigEndian.Uint16(frame[off+6:]) != 0 {
				t.Fatal("nonzero disabled checksum")
			}
		} else if !checksumValid(u.PseudoSum + 17 + uint32(len(frame)-off) + checksumSum(frame[off:])) {
			t.Fatalf("outer UDP LCO mismatch at %d", off)
		}
	}
}

func TestTCPEncapBPF(t *testing.T)        { testTCPEncapBPF(t, "all") }
func TestTCPRawGeneveBPF(t *testing.T)    { testTCPEncapBPF(t, "raw-geneve") }
func TestTCPZeroUDPEncapBPF(t *testing.T) { testTCPEncapBPF(t, "zero") }
func TestTCPMPLSOnlyBPF(t *testing.T)     { testTCPEncapBPF(t, "mpls") }

func testTCPEncapBPF(t *testing.T, profile string) {
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	x := &Xdperf{cfg: mixedConfig(), Device: &net.Interface{MTU: 1500}, bpfSpec: spec, cpus: []int{0}, Logger: zap.NewNop()}
	r := mixedResponse()
	r.VariablePacketTemplate.Variants = r.VariablePacketTemplate.Variants[:1]
	for _, name := range []string{"vxlan", "geneve"} {
		for _, outer6 := range []bool{false, true} {
			for _, inner6 := range []bool{false, true} {
				r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants, tcpTestTunnel(name, outer6, inner6, "lco"))
			}
		}
	}
	r.VariablePacketTemplate.Variants[1].TCPFlow.Encapsulation.UDPChecksums[0].Mode = "zero"
	r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants, tcpMaxGeneveTemplate())
	for _, name := range []string{"ipip", "gre", "srv6", "gtpu", "mpls", "nested"} {
		r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants, tcpOtherTunnel(name))
	}
	if profile == "raw-geneve" {
		r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants[:1], tcpMaxRawGeneveTemplate())
	} else if profile == "zero" {
		r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants[:1], tcpTestTunnel("vxlan", false, false, "zero"))
	} else if profile == "mpls" {
		r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants[:1], tcpOtherTunnel("mpls"))
	}
	for i := range r.VariablePacketTemplate.Variants {
		if f := r.VariablePacketTemplate.Variants[i].TCPFlow; f != nil {
			f.IPID = "shared"
		}
	}
	if err := x.prepareMixed(r); err != nil {
		t.Fatal(err)
	}
	if profile == "zero" && (x.mixed.features.LCO || x.mixed.features.UDPs != 1) {
		t.Fatalf("expected UDP fixups without LCO: %+v", x.mixed.features)
	}
	if profile == "mpls" && x.mixed.features != (coreelf.MixedProgramFeatures{}) {
		t.Fatalf("MPLS-only template must not require envelope edits: %+v", x.mixed.features)
	}
	objs := loadMixedTestObjects(t, x.mixed.features)
	x.bpfobjs = objs
	target, err := parseTCPVariant(x.mixed.groups[0].variant)
	if err != nil {
		t.Fatal(err)
	}
	target.mss = 1024
	if err := x.initTCPMaps(target, x.mixed.groups[0].variant.Base.Data); err != nil {
		t.Fatal(err)
	}
	for i := range x.mixed.groups {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			var tmpl coreelf.BpfTcpTemplate
			if err := objs.TcpTemplateMap.Lookup(uint32(i), &tmpl); err != nil {
				t.Fatal(err)
			}
			selectMixedTestFlow(t, objs, uint32(i))
			for _, syn := range []bool{true, false} {
				f := coreelf.BpfTcpFlow{TemplateId: uint32(i), State: tcpFlowEstablished, SrcPort: uint16(40000 + i), Iss: 100, SndUna: 101, SndNxt: 101, SndMax: 101, RcvNxt: 5001, SndWnd: 65535, Mss: tmpl.Cfg.Mss, BytesTarget: 3}
				if syn {
					f.State = tcpFlowClosed
				}
				if err := objs.TcpFlowMap.Put(uint32(i), f); err != nil {
					t.Fatal(err)
				}
				action, frame, err := objs.XdpTxTcpMixed.Test(bytes.Repeat([]byte{0xa5}, 2049))
				if err != nil || action != 3 {
					t.Fatalf("TX %d %v", action, err)
				}
				verifyTCPEncapFrame(t, frame, tmpl)
				if profile == "mpls" {
					if !bytes.Equal(frame[:tmpl.Cfg.L3Off], tmpl.Prefix[:tmpl.Cfg.L3Off]) {
						t.Fatal("MPLS/Ethernet prefix changed")
					}
					wantLen := int(tmpl.Cfg.L4Off) + 20 + int(tmpl.DataLen) + 3
					if syn {
						wantLen = int(tmpl.Cfg.L4Off) + 20 + int(tmpl.SynLen)
					}
					if len(frame) != wantLen {
						t.Fatalf("MPLS frame length = %d, want %d", len(frame), wantLen)
					}
				}
				if tmpl.EntropyCount != 0 && binary.BigEndian.Uint16(frame[tmpl.EntropyOffset:]) != uint16(49152+i) {
					t.Fatal("flow entropy")
				}
				if !syn {
					if !bytes.Equal(frame[len(frame)-3:], []byte{0, 0, 0}) {
						t.Fatal("payload contamination")
					}
					continue
				}
				l3, l4 := int(tmpl.Cfg.L3Off), int(tmpl.Cfg.L4Off)
				addrStart, addrLen := l3+12, 4
				if tmpl.Cfg.IpVersion == 6 {
					addrStart, addrLen = l3+8, 16
				}
				tmp := append([]byte(nil), frame[addrStart:addrStart+addrLen]...)
				copy(frame[addrStart:addrStart+addrLen], frame[addrStart+addrLen:addrStart+2*addrLen])
				copy(frame[addrStart+addrLen:], tmp)
				binary.BigEndian.PutUint16(frame[l4:], tmpl.Cfg.DstPort)
				binary.BigEndian.PutUint16(frame[l4+2:], uint16(40000+i))
				binary.BigEndian.PutUint32(frame[l4+4:], 5000)
				binary.BigEndian.PutUint32(frame[l4+8:], 101)
				frame[l4+13] = 0x12
				// Outer tuple/VNI intentionally remain in the TX direction; they are not keys.
				action, reply, err := objs.XdpRxTcpMixed.Test(frame)
				if err != nil || action != 3 {
					t.Fatalf("encap RX %d %v", action, err)
				}
				verifyTCPEncapFrame(t, reply, tmpl)
				if tmpl.UdpCount > 0 {
					// A shorter UDP envelope must not expose the inner TCP carried in padding.
					bad := append([]byte(nil), frame...)
					binary.BigEndian.PutUint16(bad[int(tmpl.Udps[0].Offset)+4:], 8)
					action, _, err = objs.XdpRxTcpMixed.Test(bad)
					if err != nil || action != 2 {
						t.Fatalf("short parent UDP %d %v", action, err)
					}
				}
				// Bare responses accepted; the configured outer envelope is restored.
				bare := append([]byte(nil), tcpTestBase(tmpl.Cfg.IpVersion == 6, 0).Data[:14]...)
				bare = append(bare, frame[l3:]...)
				action, reply, err = objs.XdpRxTcpMixed.Test(bare)
				if err != nil || action != 3 {
					t.Fatalf("bare RX %d %v", action, err)
				}
				verifyTCPEncapFrame(t, reply, tmpl)
			}
		})
	}
}

func tcpOtherTunnel(name string) guest.PacketVariant {
	inner := tcpTestBase(false, 0).Data[14:]
	b := append([]byte(nil), tcpTestBase(false, 0).Data[:34]...)
	e := &guest.TCPEncapsulation{}
	switch name {
	case "ipip":
		b[23] = 4
	case "gre":
		b[23] = 47
		b = append(b, 0x20, 0, 8, 0, 0, 0, 0, 7)
	case "srv6":
		b = append([]byte(nil), tcpTestBase(true, 0).Data[:54]...)
		b[20] = 43
		b = append(b, 4, 2, 4, 0, 0, 0, 0, 0)
		b = append(b, net.ParseIP("2001:db8::2").To16()...)
	case "gtpu":
		b[23] = 17
		b = append(b, 0xc0, 0, 8, 0x68, 0, 0, 0, 0, 0x30, 0xff, 0, 0, 0, 0, 0, 7)
	case "mpls":
		b = b[:14]
		binary.BigEndian.PutUint16(b[12:], 0x8847)
		b = append(b, 0, 1, 1, 64)
	case "nested":
		v := tcpTestTunnel("vxlan", false, false, "lco")
		b = append([]byte(nil), v.Base.Data[:50]...)
		b = append(b, v.Base.Data...)
		e = &guest.TCPEncapsulation{InnerL3Offset: 114, InnerL4Offset: 134, Lengths: []guest.TCPLengthField{{Offset: 16, Kind: "ipv4", Constant: 120}, {Offset: 38, Kind: "udp", Constant: 100}, {Offset: 66, Kind: "ipv4", Constant: 70}, {Offset: 88, Kind: "udp", Constant: 50}}, IPv4Checksums: []uint16{14, 64}, UDPChecksums: []guest.TCPUDPChecksum{{Offset: 34, IPOffset: 14, Mode: "lco"}, {Offset: 84, IPOffset: 64, Mode: "lco"}}}
		return guest.PacketVariant{Kind: "tcp_flow", Weight: 1, Base: guest.BasePacket{Data: b, Length: uint16(len(b))}, TCPFlow: &guest.TCPFlowVariant{Encapsulation: e, Flows: []guest.TCPFlow{{Bytes: "65539"}}}}
	}
	l3, l4 := len(b), len(b)+20
	b = append(b, inner...)
	e.InnerL3Offset, e.InnerL4Offset = uint16(l3), uint16(l4)
	if name == "srv6" {
		e.Lengths = []guest.TCPLengthField{{Offset: 18, Kind: "ipv6", Constant: uint16(l4 - 54)}}
	} else if name != "mpls" {
		e.Lengths = []guest.TCPLengthField{{Offset: 16, Kind: "ipv4", Constant: uint16(l4 - 14)}}
		e.IPv4Checksums = []uint16{14}
	}
	if name == "gtpu" {
		e.Lengths = append(e.Lengths, guest.TCPLengthField{Offset: 38, Kind: "udp", Constant: uint16(l4 - 34)}, guest.TCPLengthField{Offset: 44, Kind: "gtpu", Constant: uint16(l4 - 50)})
		e.UDPChecksums = []guest.TCPUDPChecksum{{Offset: 34, IPOffset: 14, Mode: "lco"}}
	}
	return guest.PacketVariant{Kind: "tcp_flow", Weight: 1, Base: guest.BasePacket{Data: b, Length: uint16(len(b))}, TCPFlow: &guest.TCPFlowVariant{Encapsulation: e, Flows: []guest.TCPFlow{{Bytes: "65539"}}}}
}

func TestTCPKnownTunnelParsers(t *testing.T) {
	for _, name := range []string{"ipip", "gre", "srv6", "gtpu", "mpls", "nested"} {
		t.Run(name, func(t *testing.T) {
			v := tcpOtherTunnel(name)
			if _, err := parseTCPVariant(v); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMixedUDPOptionsAccounting(t *testing.T) {
	objs := loadMixedTestObjects(t, coreelf.MixedProgramFeatures{Lengths: 8, OuterIPs: 4, UDPs: 4, LCO: true})
	if err := objs.MixedCfgMap.Put(uint32(0), coreelf.BpfMixedCfg{Receive: 1}); err != nil {
		t.Fatal(err)
	}
	packet := append([]byte(nil), tcpTestBase(false, 0).Data[:34]...)
	packet[14] = 0x46
	packet[23] = 17
	packet = append(packet, 1, 1, 1, 1, 0xc0, 0, 0x27, 0x10, 0, 8, 0, 0)
	binary.BigEndian.PutUint16(packet[16:], uint16(len(packet)-14))
	for _, receiver := range []bool{true, false} {
		t.Run(fmt.Sprint(receiver), func(t *testing.T) {
			var cfg coreelf.BpfMixedCfg
			if receiver {
				cfg.Receive = 1
			}
			if err := objs.MixedCfgMap.Put(uint32(0), cfg); err != nil {
				t.Fatal(err)
			}
			before := make([]coreelf.BpfDatarec, ebpf.MustPossibleCPU())
			if err := objs.RxStatsMap.Lookup(uint32(0), &before); err != nil {
				t.Fatal(err)
			}
			action, _, err := objs.XdpRxMixed.Test(packet)
			wantAction := uint32(2)
			if receiver {
				wantAction = 1
			} // The legacy receiver counts and drops.
			if err != nil || action != wantAction {
				t.Fatalf("action=%d err=%v", action, err)
			}
			after := make([]coreelf.BpfDatarec, len(before))
			if err := objs.RxStatsMap.Lookup(uint32(0), &after); err != nil {
				t.Fatal(err)
			}
			var packets, nbytes uint64
			for i := range after {
				packets += after[i].Packets - before[i].Packets
				nbytes += after[i].Bytes - before[i].Bytes
			}
			want := uint64(0)
			if receiver {
				want = 1
			}
			if packets != want || nbytes != want*uint64(len(packet)) {
				t.Fatalf("packets=%d bytes=%d", packets, nbytes)
			}
		})
	}
}

func TestTCPGRESequenceRejected(t *testing.T) {
	for _, key := range []bool{false, true} {
		t.Run(fmt.Sprint(key), func(t *testing.T) {
			v := tcpOtherTunnel("gre")
			v.Base.Data[34] = 0x10
			if key {
				v.Base.Data[34] |= 0x20
				b := append([]byte(nil), v.Base.Data[:42]...)
				b = append(b, 0, 0, 0, 9)
				b = append(b, v.Base.Data[42:]...)
				v.Base = guest.BasePacket{Data: b, Length: uint16(len(b))}
				e := v.TCPFlow.Encapsulation
				e.InnerL3Offset += 4
				e.InnerL4Offset += 4
				for i := range e.Lengths {
					e.Lengths[i].Constant += 4
				}
			}
			if _, err := parseTCPVariant(v); err == nil || !strings.Contains(err.Error(), "sequence unsupported") {
				t.Fatalf("sequence accepted or wrong validation: %v", err)
			}
		})
	}
}

func TestTCPGTPSequenceRejected(t *testing.T) {
	for _, flags := range []byte{1, 2, 3, 5, 6, 7} {
		t.Run(fmt.Sprint(flags), func(t *testing.T) {
			v := tcpOtherTunnel("gtpu")
			b := append([]byte(nil), v.Base.Data[:50]...)
			b[42] |= flags
			b = append(b, 0, 9, 7, 0)
			b = append(b, v.Base.Data[50:]...)
			v.Base = guest.BasePacket{Data: b, Length: uint16(len(b))}
			e := v.TCPFlow.Encapsulation
			e.InnerL3Offset += 4
			e.InnerL4Offset += 4
			for i := range e.Lengths {
				e.Lengths[i].Constant += 4
			}
			if _, err := parseTCPVariant(v); err == nil || !strings.Contains(err.Error(), "GTP-U sequence/N-PDU numbering unsupported") {
				t.Fatalf("numbering accepted or wrong validation: %v", err)
			}
		})
	}
}

func tcpEncapEth(proto uint16) []byte {
	b := append([]byte(nil), tcpTestBase(false, 0).Data[:14]...)
	binary.BigEndian.PutUint16(b[12:], proto)
	return b
}

func tcpEncapIPv4(next byte) []byte {
	b := append([]byte(nil), tcpTestBase(false, 0).Data[14:34]...)
	b[9] = next
	return b
}

func tcpEncapFrame(e guest.TCPEncapsulation, parts ...[]byte) guest.PacketVariant {
	var b []byte
	for _, part := range parts {
		b = append(b, part...)
	}
	return guest.PacketVariant{Base: guest.BasePacket{Data: b, Length: uint16(len(b))}, TCPFlow: &guest.TCPFlowVariant{Encapsulation: &e}}
}

func TestTCPEncapParseResult(t *testing.T) {
	type udp = tcpOuterUDP
	type length = guest.TCPLengthField
	inner4, inner6 := tcpTestBase(false, 0).Data[14:], tcpTestBase(true, 0).Data[14:]
	srh := tcpOtherTunnel("srv6").Base.Data[:78]
	srh[54] = 143
	vlanVXLAN := guest.TCPEncapsulation{InnerL3Offset: 76, InnerL4Offset: 96, Lengths: []length{{Offset: 24, Kind: "ipv4", Constant: 74}, {Offset: 46, Kind: "udp", Constant: 54}}, IPv4Checksums: []uint16{22}, UDPChecksums: []guest.TCPUDPChecksum{{Offset: 42, IPOffset: 22, Mode: "lco"}}}
	for _, tc := range []struct {
		name   string
		v      guest.PacketVariant
		l3, l4 uint16
		ipv    uint8
		ips    []tcpOuterIP
		udps   []tcpOuterUDP
	}{
		{"vxlan4", tcpTestTunnel("vxlan", false, false, "zero"), 64, 84, 4, []tcpOuterIP{{14, 4}}, []udp{{34, 14, 4}}},
		{"vxlan4-inner6", tcpTestTunnel("vxlan", false, true, "lco"), 64, 104, 6, []tcpOuterIP{{14, 4}}, []udp{{34, 14, 4}}},
		{"vxlan6", tcpTestTunnel("vxlan", true, false, "lco"), 84, 104, 4, []tcpOuterIP{{14, 6}}, []udp{{54, 14, 6}}},
		{"geneve4", tcpTestTunnel("geneve", false, false, "lco"), 68, 88, 4, []tcpOuterIP{{14, 4}}, []udp{{34, 14, 4}}},
		{"geneve-max", tcpMaxGeneveTemplate(), 216, 236, 4, []tcpOuterIP{{14, 4}}, []udp{{34, 14, 4}}},
		{"geneve-raw", tcpMaxRawGeneveTemplate(), 214, 234, 4, []tcpOuterIP{{14, 4}}, []udp{{34, 14, 4}}},
		{"ipip", tcpOtherTunnel("ipip"), 34, 54, 4, []tcpOuterIP{{14, 4}}, nil},
		{"gre", tcpOtherTunnel("gre"), 42, 62, 4, []tcpOuterIP{{14, 4}}, nil},
		{"srv6", tcpOtherTunnel("srv6"), 78, 98, 4, []tcpOuterIP{{14, 6}}, nil},
		{"gtpu", tcpOtherTunnel("gtpu"), 50, 70, 4, []tcpOuterIP{{14, 4}}, []udp{{34, 14, 4}}},
		{"mpls", tcpOtherTunnel("mpls"), 18, 38, 4, nil, nil},
		{"nested", tcpOtherTunnel("nested"), 114, 134, 4, []tcpOuterIP{{14, 4}, {64, 4}}, []udp{{34, 14, 4}, {84, 64, 4}}},
		{"mpls-inner6", tcpEncapFrame(guest.TCPEncapsulation{InnerL3Offset: 18, InnerL4Offset: 58}, tcpEncapEth(0x8847), []byte{0, 1, 1, 64}, inner6), 18, 58, 6, nil, nil},
		{"ip6-in-ip4", tcpEncapFrame(guest.TCPEncapsulation{InnerL3Offset: 34, InnerL4Offset: 74, Lengths: []length{{Offset: 16, Kind: "ipv4", Constant: 60}}, IPv4Checksums: []uint16{14}}, tcpEncapEth(0x0800), tcpEncapIPv4(41), inner6), 34, 74, 6, []tcpOuterIP{{14, 4}}, nil},
		{"srv6-ethernet", tcpEncapFrame(guest.TCPEncapsulation{InnerL3Offset: 92, InnerL4Offset: 112, Lengths: []length{{Offset: 18, Kind: "ipv6", Constant: 58}}}, srh, tcpEncapEth(0x0800), inner4), 92, 112, 4, []tcpOuterIP{{14, 6}}, nil},
		{"gretap", tcpEncapFrame(guest.TCPEncapsulation{InnerL3Offset: 52, InnerL4Offset: 72, Lengths: []length{{Offset: 16, Kind: "ipv4", Constant: 58}}, IPv4Checksums: []uint16{14}}, tcpEncapEth(0x0800), tcpEncapIPv4(47), []byte{0, 0, 0x65, 0x58}, tcpEncapEth(0x0800), inner4), 52, 72, 4, []tcpOuterIP{{14, 4}}, nil},
		{"vlan-vxlan", tcpEncapFrame(vlanVXLAN, tcpTestBase(false, 2).Data[:22], tcpEncapIPv4(17), []byte{0, 0, 0x12, 0xb5, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 7, 0}, tcpTestBase(false, 1).Data[:18], inner4), 76, 96, 4, []tcpOuterIP{{22, 4}}, []udp{{42, 22, 4}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.v.TCPFlow.Encapsulation
			p, err := parseTCPEncapsulation(tc.v.Base, e)
			if err != nil {
				t.Fatal(err)
			}
			got := p.target
			if got.l3Off != tc.l3 || got.l4Off != tc.l4 || got.hdrLen != tc.l4+20 || got.ipVersion != tc.ipv || got.dstPort != 5201 {
				t.Fatalf("target %+v", got)
			}
			if !bytes.Equal(got.srcMAC, tc.v.Base.Data[6:12]) || !bytes.Equal(got.dstMAC, tc.v.Base.Data[:6]) {
				t.Fatalf("MACs %v %v", got.srcMAC, got.dstMAC)
			}
			if !reflect.DeepEqual(p.ips, tc.ips) || !reflect.DeepEqual(p.udps, tc.udps) {
				t.Fatalf("ips %+v udps %+v", p.ips, p.udps)
			}
			if !reflect.DeepEqual(p.lengths, e.Lengths) {
				t.Fatalf("lengths %+v, want %+v", p.lengths, e.Lengths)
			}
		})
	}
}

func TestTCPEncapParseErrors(t *testing.T) {
	inner := tcpTestBase(false, 0).Data[14:]
	eth, ipv4 := tcpEncapEth, tcpEncapIPv4
	gtpPort := []byte{0, 0, 0x08, 0x68, 0, 0, 0, 0}
	gtp := func(flags byte) []byte { return []byte{flags, 0xff, 0, 0, 0, 0, 0, 7} }
	frame := func(parts ...[]byte) guest.PacketVariant { return tcpEncapFrame(guest.TCPEncapsulation{}, parts...) }
	set := func(v guest.PacketVariant, off int, b ...byte) guest.PacketVariant {
		copy(v.Base.Data[off:], b)
		return v
	}
	cut := func(v guest.PacketVariant, n int) guest.PacketVariant {
		v.Base.Data, v.Base.Length = v.Base.Data[:n], uint16(n)
		return v
	}
	meta := func(v guest.PacketVariant, mutate func(*guest.TCPEncapsulation)) guest.PacketVariant {
		mutate(v.TCPFlow.Encapsulation)
		return v
	}
	vx4 := func() guest.PacketVariant { return tcpTestTunnel("vxlan", false, false, "zero") }
	gen4 := func() guest.PacketVariant { return tcpTestTunnel("geneve", false, false, "lco") }
	gtpu := func() guest.PacketVariant { return tcpOtherTunnel("gtpu") }
	srv6 := func() guest.PacketVariant { return tcpOtherTunnel("srv6") }
	mismatch := vx4()
	mismatch.Base.Length--
	trailing := vx4()
	trailing.Base.Data = append(trailing.Base.Data, 0)
	trailing.Base.Length++
	oversize := tcpMaxGeneveTemplate()
	oversize.Base.Data = append(oversize.Base.Data, 0)
	oversize.Base.Length++
	plain := frame(tcpTestBase(false, 0).Data)
	plain.TCPFlow.Encapsulation = &guest.TCPEncapsulation{InnerL3Offset: 14, InnerL4Offset: 34}
	gtp3 := frame(eth(0x0800), ipv4(17), gtpPort, gtp(0x30), ipv4(17), gtpPort, gtp(0x30), ipv4(17), gtpPort, gtp(0x30), inner)
	gtp3.TCPFlow.Encapsulation = &guest.TCPEncapsulation{InnerL3Offset: 122, InnerL4Offset: 142}
	gtpChain := []byte{0, 0, 0, 0x85}
	for i := 0; i < 8; i++ {
		gtpChain = append(gtpChain, 1, 0, 0, 0x85)
	}
	const (
		baseLen   = "encapsulated TCP base length must match data and be 54..256"
		udpSpec   = "invalid outer UDP checksum specification"
		entropy   = "invalid UDP source port entropy range/offset"
		srhLength = "invalid SRH length/segments"
	)
	for _, tc := range []struct {
		name string
		v    guest.PacketVariant
		want string
	}{
		{"length mismatch", mismatch, baseLen},
		{"short", frame(eth(0x0800), inner[:39]), baseLen},
		{"oversize", oversize, baseLen},
		{"inner Ethernet", cut(vx4(), 54), "truncated inner Ethernet"},
		{"inner VLAN", cut(set(vx4(), 62, 0x81, 0), 66), "truncated VLAN"},
		{"GTP inner IP missing", cut(set(gtpu(), 42, 0x34), 54), "missing inner IP"},
		{"MPLS inner version", set(tcpOtherTunnel("mpls"), 18, 0x55), "unknown inner IP version"},
		{"MPLS truncated", cut(set(tcpOtherTunnel("gre"), 36, 0x88, 0x47), 54), "truncated MPLS"},
		{"MPLS depth", frame(eth(0x8847), make([]byte, 32), inner), "MPLS stack exceeds 8 labels"},
		{"IPv4 options", set(vx4(), 14, 0x46), "unsupported outer IPv4 options/version/fragment"},
		{"IPv4 fragment", set(vx4(), 20, 0x20), "unsupported outer IPv4 options/version/fragment"},
		{"IPv6 version", set(tcpTestTunnel("vxlan", true, false, "lco"), 14, 0x40), "invalid outer IPv6"},
		{"EtherType", set(vx4(), 12, 0x08, 0x06), "unsupported encapsulation EtherType 0x806"},
		{"inner port", set(vx4(), 86, 0, 0), "TCP base requires unicast IP addresses and a nonzero destination port"},
		{"inner trailing", trailing, "TCP base_packet must end after the fixed TCP header; use syn_options/data_options"},
		{"IP depth", frame(eth(0x0800), ipv4(4), ipv4(4), ipv4(4), ipv4(4), ipv4(4), inner), "TCP encapsulation exceeds four outer IP layers"},
		{"SRH type", set(srv6(), 56, 0), "only SRH routing headers are supported"},
		{"SRH length", set(srv6(), 55, 0), srhLength},
		{"SRH segments left", set(srv6(), 57, 2), srhLength},
		{"SRH next", set(srv6(), 54, 17), "SRH requires an inner IP or Ethernet packet"},
		{"SRH Ethernet truncated", cut(set(srv6(), 54, 143), 80), "truncated inner Ethernet"},
		{"UDP truncated", frame(eth(0x0800), ipv4(4), ipv4(17)), "truncated outer UDP"},
		{"VXLAN flags", set(vx4(), 42, 0), "invalid VXLAN header"},
		{"GENEVE version", set(gen4(), 42, 0x41), "unsupported GENEVE version/flags"},
		{"GENEVE options", set(gen4(), 42, 63), "truncated GENEVE options"},
		{"GENEVE critical", set(gen4(), 52, 0x81), "unsupported GENEVE option"},
		{"GENEVE option length", set(gen4(), 53, 1), "invalid GENEVE option length"},
		{"GTP type", set(gtpu(), 43, 0xfe), "expected GTPv1-U G-PDU"},
		{"GTP sequence", set(gtpu(), 42, 0x32), "GTP-U sequence/N-PDU numbering unsupported without per-packet sequencing"},
		{"GTP optional", frame(eth(0x0800), ipv4(4), ipv4(17), gtpPort, gtp(0x34), []byte{0, 0}), "truncated GTP optional fields"},
		{"GTP extension missing", cut(set(set(gtpu(), 42, 0x34), 53, 0x85), 54), "truncated GTP extension"},
		{"GTP extension overrun", set(set(gtpu(), 42, 0x34), 53, 0x85), "invalid GTP extension length"},
		{"GTP extension zero", set(set(set(gtpu(), 42, 0x34), 53, 0x85), 54, 0), "invalid GTP extension length"},
		{"GENEVE TEB truncated", frame(eth(0x0800), ipv4(17), []byte{0, 0, 0x17, 0xc1, 0, 0, 0, 0}, []byte{0, 0, 0x65, 0x58, 0, 0, 0, 0}, make([]byte, 10)), "truncated inner Ethernet"},
		{"GTP inner version", set(gtpu(), 50, 0x55), "unknown inner IP version"},
		{"GTP extension chain", frame(eth(0x0800), ipv4(17), gtpPort, gtp(0x34), gtpChain, inner), "GTP extension chain exceeds 8"},
		{"UDP port", set(vx4(), 36, 0x27, 0x0f), "unsupported outer UDP port 9999"},
		{"GRE truncated", frame(eth(0x0800), ipv4(4), ipv4(47)), "truncated GRE"},
		{"GRE checksum", set(tcpOtherTunnel("gre"), 34, 0xa0), "GRE supports only version 0 with optional key; checksum/routing/sequence unsupported"},
		{"GRE key truncated", frame(eth(0x0800), ipv4(4), ipv4(47), []byte{0x20, 0, 8, 0}), "truncated GRE fields"},
		{"GRE TEB truncated", frame(eth(0x0800), ipv4(4), ipv4(47), []byte{0, 0, 0x65, 0x58}, make([]byte, 10)), "truncated inner Ethernet"},
		{"IP protocol", set(vx4(), 23, 99), "unsupported encapsulation IP protocol 99"},
		{"IPv4 routing header", set(vx4(), 23, 43), "unsupported encapsulation IP protocol 43"},
		{"inner offsets", meta(vx4(), func(e *guest.TCPEncapsulation) { e.InnerL4Offset++ }), "inner offsets disagree with parsed TCP"},
		{"no tunnel", plain, "encapsulation metadata requires a tunnel or MPLS"},
		{"patch limits", gtp3, "encapsulation exceeds patch limits"},
		{"length constant", meta(vx4(), func(e *guest.TCPEncapsulation) { e.Lengths[0].Constant++ }), "length patches disagree with parsed headers (expected [{Offset:16 Kind:ipv4 Constant:70} {Offset:38 Kind:udp Constant:50}])"},
		{"length missing", meta(vx4(), func(e *guest.TCPEncapsulation) { e.Lengths = e.Lengths[:1] }), "length patches disagree with parsed headers (expected [{Offset:16 Kind:ipv4 Constant:70} {Offset:38 Kind:udp Constant:50}])"},
		{"IPv4 checksum missing", meta(vx4(), func(e *guest.TCPEncapsulation) { e.IPv4Checksums = nil }), "IPv4 checksum list is incomplete"},
		{"IPv4 checksum offset", meta(vx4(), func(e *guest.TCPEncapsulation) { e.IPv4Checksums = []uint16{15} }), "IPv4 checksum offsets disagree"},
		{"UDP checksum missing", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPChecksums = nil }), "UDP checksum list is incomplete"},
		{"UDP checksum offset", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPChecksums[0].Offset++ }), udpSpec},
		{"UDP checksum IP offset", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPChecksums[0].IPOffset++ }), udpSpec},
		{"UDP checksum mode", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPChecksums[0].Mode = "full" }), udpSpec},
		{"UDP checksum IPv6 zero", tcpTestTunnel("vxlan", true, false, "zero"), udpSpec},
		{"entropy offset", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPSourcePort.Offset++ }), entropy},
		{"entropy base", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPSourcePort.Base = 0 }), entropy},
		{"entropy count", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPSourcePort.Count = 0 }), entropy},
		{"entropy range", meta(vx4(), func(e *guest.TCPEncapsulation) { e.UDPSourcePort.Base++ }), entropy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parseTCPEncapsulation(tc.v.Base, tc.v.TCPFlow.Encapsulation)
			if p != nil || err == nil || err.Error() != tc.want {
				t.Fatalf("got %+v, %v; want %q", p, err, tc.want)
			}
		})
	}
}

func TestMixedTunnelNeighborPass(t *testing.T) {
	objs := loadMixedTestObjects(t, coreelf.MixedProgramFeatures{Lengths: 8, OuterIPs: 4, UDPs: 4, LCO: true})
	if err := objs.MixedCfgMap.Put(uint32(0), coreelf.BpfMixedCfg{Receive: 1}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vxlan", "geneve"} {
		for _, nd := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/nd=%v", name, nd), func(t *testing.T) {
				v := tcpTestTunnel(name, false, nd, "zero")
				l3 := int(v.TCPFlow.Encapsulation.InnerL3Offset)
				frame := append([]byte(nil), v.Base.Data[:l3]...)
				if nd {
					frame = append(frame, v.Base.Data[l3:l3+40]...)
					frame[l3+6] = 58
					frame = append(frame, make([]byte, 24)...)
					frame[l3+40] = 135
					binary.BigEndian.PutUint16(frame[l3+4:], 24)
				} else {
					binary.BigEndian.PutUint16(frame[l3-2:], 0x0806)
					frame = append(frame, make([]byte, 28)...)
					copy(frame[l3:], []byte{0, 1, 8, 0, 6, 4, 0, 1})
				}
				binary.BigEndian.PutUint16(frame[16:], uint16(len(frame)-14))
				binary.BigEndian.PutUint16(frame[38:], uint16(len(frame)-34))
				action, _, err := objs.XdpRxMixed.Test(frame)
				if err != nil || action != 2 {
					t.Fatalf("neighbor action=%d err=%v", action, err)
				}
			})
		}
	}
	stats := make([]coreelf.BpfDatarec, ebpf.MustPossibleCPU())
	if err := objs.RxStatsMap.Lookup(uint32(0), &stats); err != nil {
		t.Fatal(err)
	}
	for _, s := range stats {
		if s.Packets != 0 {
			t.Fatal("neighbor traffic counted as UDP")
		}
	}
}

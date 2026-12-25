package xdperf

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
)

// TestTCPMapsCapacityBounds pins the capacity checks of initTCPMaps at the
// compiled-in map sizes the shared test objects use: tcp_src_ip_map holds 63
// source IP overrides (entry 0 is reserved), tcp_flow_map 65536 flows, and
// every worker CPU must be below the possible CPU count.
func TestTCPMapsCapacityBounds(t *testing.T) {
	numCPU := ebpf.MustPossibleCPU()
	// Source IPs 192.0.10.0 and up: bytes 28-29 of tcpTestBase's 192.0.2.1.
	srcIPs := func(n uint64) []guest.VariableParams {
		return []guest.VariableParams{{ByteStart: 28, ByteSize: 2, ByteRange: guest.TemplateRange{Start: 0x0a00, End: 0x0a00 + n - 1}, PatternType: guest.ValuePatternTypeSequential}}
	}
	flows := func(n int) []guest.TCPFlow {
		out := make([]guest.TCPFlow, n)
		for i := range out {
			out[i] = guest.TCPFlow{Bytes: "10"}
		}
		return out
	}
	unlimited := uint32(0)
	for _, tc := range []struct {
		name     string
		portBase uint16
		flow     guest.TCPFlowVariant
		ips      uint64
		cpus     []int
		wantErr  string
		check    func(t *testing.T, objs *coreelf.BpfObjects)
	}{
		{
			name: "63 source IPs fit", flow: guest.TCPFlowVariant{Flows: flows(63)}, ips: 63, cpus: []int{0},
			check: func(t *testing.T, objs *coreelf.BpfObjects) {
				var ip coreelf.BpfTcpSrcIp
				if err := objs.TcpSrcIpMap.Lookup(uint32(63), &ip); err != nil || ip.Addr != ipTo4Words(net.IPv4(192, 0, 10, 62).To4()) {
					t.Fatalf("tcp_src_ip_map[63] = %+v, %v", ip, err)
				}
			},
		},
		{name: "64 source IPs", flow: guest.TCPFlowVariant{Flows: flows(64)}, ips: 64, cpus: []int{0}, wantErr: "TCP source IPs (64) exceed tcp_src_ip_map capacity (63)"},
		{
			// 2 source IPs x 32768 ports (32768..65535) = 65536 flows.
			name: "65536 flows fit", portBase: 32768, flow: guest.TCPFlowVariant{Flows: flows(1), Connections: &unlimited}, ips: 2, cpus: []int{0},
			check: func(t *testing.T, objs *coreelf.BpfObjects) {
				// The last flow is IP 2 (ordinal 1), port offset 32767.
				var f coreelf.BpfTcpFlow
				if err := objs.TcpFlowMap.Lookup(uint32(65535), &f); err != nil || f.SrcPort != 65535 || f.ConnectionId != 65535 || f.SrcIpId != 2 {
					t.Fatalf("tcp_flow_map[65535] = %+v, %v", f, err)
				}
			},
		},
		// 3 source IPs x 21846 ports (43690..65535) = 65538 flows.
		{name: "65538 flows", portBase: 43690, flow: guest.TCPFlowVariant{Flows: flows(1), Connections: &unlimited}, ips: 3, cpus: []int{0}, wantErr: "TCP flows (65538) exceed tcp_flow_map capacity (65536)"},
		{
			name: "last possible CPU", flow: guest.TCPFlowVariant{Flows: flows(3)}, cpus: []int{numCPU - 1},
			check: func(t *testing.T, objs *coreelf.BpfObjects) {
				states := make([]coreelf.BpfTcpCpuState, numCPU)
				if err := objs.TcpCpuStateMap.Lookup(uint32(0), &states); err != nil || states[numCPU-1] != (coreelf.BpfTcpCpuState{First: 0, Stride: 1, Count: 3}) {
					t.Fatalf("tcp_cpu_state_map[cpu %d] = %+v, %v", numCPU-1, states[numCPU-1], err)
				}
			},
		},
		{name: "CPU past the possible CPUs", flow: guest.TCPFlowVariant{Flows: flows(3)}, cpus: []int{0, numCPU}, wantErr: "worker cpu " + strconv.Itoa(numCPU) + " out of range"},
		{name: "negative CPU", flow: guest.TCPFlowVariant{Flows: flows(3)}, cpus: []int{-1}, wantErr: "worker cpu -1 out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := tcpTestBase(false, 0)
			v := guest.PacketVariant{Kind: "tcp_flow", Weight: 1, Base: base, TCPFlow: &tc.flow}
			if tc.ips != 0 {
				v.Params = srcIPs(tc.ips)
			}
			r := &guest.GeneratorProcessResponse{TemplateType: guest.GeneratorTemplateTypeVariable, VariablePacketTemplate: guest.PacketVariantSet{
				Pattern: guest.VariantSelectionModeMixed, TCPPortBase: tc.portBase, Variants: []guest.PacketVariant{v},
			}}
			cfg := mixedConfig()
			if tc.flow.Connections != nil {
				cfg.Count, cfg.Duration = 0, time.Second
			}
			spec, err := coreelf.LoadBpf()
			if err != nil {
				t.Fatal(err)
			}
			x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: tc.cpus, Logger: zap.NewNop()}
			if err := x.prepareMixed(r); err != nil {
				t.Fatal(err)
			}
			x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
			target, err := parseTCPBase(base)
			if err != nil {
				t.Fatal(err)
			}
			target.mss = 1024
			err = x.initTCPMaps(target, base.Data)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("initTCPMaps error %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, x.bpfobjs)
		})
	}
}

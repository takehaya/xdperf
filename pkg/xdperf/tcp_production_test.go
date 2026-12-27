package xdperf

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func tcpGridVariant(ips uint64, attempts uint32) guest.PacketVariant {
	v := repeatingTCPVariant(attempts, "128", "256")
	v.Base = tcpTestBase(false, 0)
	v.TCPFlow.Destination = ""
	v.Params = []guest.VariableParams{{
		ByteStart: 26, ByteSize: 4, PatternType: guest.ValuePatternTypeSequential,
		ByteRange: guest.TemplateRange{Start: 0xc6336400, End: 0xc6336400 + ips - 1},
	}}
	return v
}

func tcpMapEntries(x *Xdperf) (flows, slots, src, rx uint32) {
	s := x.baseMapSizes()
	return s["tcp_flow_map"], s["tcp_slot_map"], s["tcp_src_ip_map"], s["tcp_rx_ip_map"]
}

// Exercise both sides of the point where a finite group switches from
// one port per attempt to a grid.
func TestTCPMapSizesCoverPlan(t *testing.T) {
	cfg := mixedConfig()
	cfg.Count, cfg.Duration = 0, time.Second
	for _, base := range []uint16{1, 10000, 57344, 65521, 65533} {
		for _, ips := range []uint64{1, 2, 17, 255, 256} {
			for _, attempts := range []uint32{0, 1, 2, 3, 7, 8, 8193, 65536, 2097153} {
				resp := mixedResponse()
				set := &resp.VariablePacketTemplate
				set.TCPPortBase = base
				fixed := repeatingTCPVariant(1, "64")
				fixed.TCPFlow.Connections = nil
				set.Variants = []guest.PacketVariant{tcpGridVariant(ips, attempts), fixed, tcpGridVariant(17, 0)}
				x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
				if err := x.prepareMixed(resp); err != nil {
					t.Fatalf("base=%d ips=%d attempts=%d: %v", base, ips, attempts, err)
				}
				port, needSrc, needRX := uint32(base), uint32(1), uint32(0)
				for _, g := range x.mixed.groups {
					if uint32(g.portFirst) != port || port+g.portCount > 65536 {
						t.Fatalf("base=%d ips=%d attempts=%d: expected port %d, got %d + %d", base, ips, attempts, port, g.portFirst, g.portCount)
					}
					port += g.portCount
					if g.gridIPs > 1 {
						needRX += g.gridIPs
						needSrc += g.gridIPs
					} else if len(g.variant.Params) > 0 {
						needSrc += g.slots
					}
				}
				flows, slots, src, rx := tcpMapEntries(x)
				if flows != uint32(x.mixed.connections) || slots != uint32(x.mixed.flows) || src != needSrc || rx != max(1, needRX) {
					t.Fatalf("base=%d ips=%d attempts=%d: flow/slot/src/rx %d/%d/%d/%d need %d/%d/%d/%d",
						base, ips, attempts, flows, slots, src, rx, x.mixed.connections, x.mixed.flows, needSrc, needRX)
				}
			}
		}
	}
}

func productionTCPPlan(t *testing.T) *Xdperf {
	t.Helper()
	resp := mixedResponse()
	resp.VariablePacketTemplate.TCPPortBase = 57344
	resp.VariablePacketTemplate.Variants = []guest.PacketVariant{tcpGridVariant(256, 0)}
	cfg := mixedConfig()
	cfg.Count, cfg.Duration, cfg.TCPFlowReport = 0, time.Second, "flows.csv"
	x := &Xdperf{cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{0}, Logger: zap.NewNop()}
	if err := x.prepareMixed(resp); err != nil {
		t.Fatal(err)
	}
	if x.mixed.connections != 1<<21 || !x.mixed.features.Grid2DRX || !x.mixed.features.FlowReport {
		t.Fatalf("unexpected plan: %d flows, features %+v", x.mixed.connections, x.mixed.features)
	}
	return x
}

func TestTCPProductionPlan(t *testing.T) {
	x := productionTCPPlan(t)
	flows, slots, src, rx := tcpMapEntries(x)
	if flows != 1<<21 || slots != 2 || src != 257 || rx != 256 {
		t.Fatalf("flow/slot/src/rx = %d/%d/%d/%d", flows, slots, src, rx)
	}
}

// An OOM kill can't be handled like ENOMEM. A parent cgroup may be the
// limiting one even when the leaf has memory.max=max.
func requireTCPMapMemory(t *testing.T) {
	t.Helper()
	const need uint64 = tcpMapHeadroomMiB << 20
	var as unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_AS, &as); err == nil && as.Cur < need {
		t.Skipf("2M flows need %d MiB headroom, address space limited to %d bytes", tcpMapHeadroomMiB, as.Cur)
	}
	info, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Skipf("cannot check memory for 2M flows: %v", err)
	}
	var kb uint64
	_, available, ok := strings.Cut(string(info), "MemAvailable:")
	if _, err := fmt.Sscan(available, &kb); !ok || err != nil || kb < need/1024 {
		t.Skipf("2M flows need %d MiB headroom, MemAvailable = %d KiB", tcpMapHeadroomMiB, kb)
	}
	groups, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skipf("cannot check cgroup memory for 2M flows: %v", err)
	}
	for _, line := range strings.Split(string(groups), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			continue
		}
		root, limit, usage := "/sys/fs/cgroup", "memory.max", "memory.current"
		if fields[1] == "memory" {
			root, limit, usage = root+"/memory", "memory.limit_in_bytes", "memory.usage_in_bytes"
		} else if fields[1] != "" {
			continue
		}
		for dir := filepath.Join(root, filepath.Clean("/"+fields[2])); ; dir = filepath.Dir(dir) {
			data, err := os.ReadFile(filepath.Join(dir, limit))
			if err != nil && !os.IsNotExist(err) {
				t.Skipf("cannot check %s in %s: %v", limit, dir, err)
			}
			if err == nil && strings.TrimSpace(string(data)) != "max" {
				maxBytes, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
				cur, readErr := os.ReadFile(filepath.Join(dir, usage))
				used, parseErr := strconv.ParseUint(strings.TrimSpace(string(cur)), 10, 64)
				if err != nil || readErr != nil || parseErr != nil || maxBytes < used+need {
					t.Skipf("2M flows need %d MiB free in %s (limit %d, used %d bytes)", tcpMapHeadroomMiB, dir, maxBytes, used)
				}
			}
			if dir == root {
				break
			}
		}
	}
}

func checkTCPMapLoad(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if errors.Is(err, unix.ENOMEM) || strings.Contains(strings.ToLower(err.Error()), "memlock") || strings.Contains(err.Error(), "remove memory limit") {
		t.Skipf("insufficient memory or memlock for 2M flows: %v", err)
	}
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		t.Fatalf("verify production TCP programs: %+v", ve)
	}
	t.Fatal(err)
}

func TestTCPProductionMapsBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load production TCP maps")
	}
	requireTCPMapMemory(t)
	x := productionTCPPlan(t)
	checkTCPMapLoad(t, x.loadBaseObjects())
	defer x.bpfobjs.Close()
	checkTCPMapLoad(t, coreelf.LoadMixedProgramsWithFeatures(x.bpfobjs, x.bpfSpec, x.mixed.features))
	m := &x.bpfobjs.BpfMaps
	for table, want := range map[*ebpf.Map]uint32{
		m.TcpFlowMap: 1 << 21, m.TcpSlotMap: 2, m.TcpSrcIpMap: 257, m.TcpRxIpMap: 256,
		m.TcpFlowRb: 16 << 20, m.DiffMap: 1, m.TcpSrvFlowMap: 1,
		m.TcpTemplateMap: 1, m.TcpPayloadMap: 1, m.TcpGroupCpuMap: 1,
		m.MixedGroupMap: 1, m.MixedClosedMap: 1,
	} {
		if table.MaxEntries() != want {
			t.Fatalf("%s has %d entries, want %d", table, table.MaxEntries(), want)
		}
	}
	logTCPMapMemory(t, m)
	target, frame, err := x.tcpRunTarget()
	if err != nil {
		t.Fatal(err)
	}
	checkTCPMapLoad(t, x.initTCPMaps(target, frame))
	checkTCPMapLoad(t, x.initMixedMaps())
	// Check the far corner after the batch update, including the reverse lookup.
	last := lookupExtensionFlow(t, x, (1<<21)-1)
	if last.SrcPort != 65535 || last.SrcIpId != 256 || last.ConnectionId != (1<<21)-1 || last.BytesTarget != 256 {
		t.Fatalf("last flow: %+v", last)
	}
	var ip coreelf.BpfTcpSrcIp
	if err := m.TcpSrcIpMap.Lookup(last.SrcIpId, &ip); err != nil || ip.Addr != ipTo4Words(net.IPv4(198, 51, 100, 255).To4()) {
		t.Fatalf("last source IP: %+v, %v", ip, err)
	}
	var base uint32
	if err := m.TcpRxIpMap.Lookup(coreelf.BpfTcpRxIpKey{DstAddr: ip.Addr}, &base); err != nil || base != 255*8192 {
		t.Fatalf("last RX base: %d, %v", base, err)
	}
}

func logTCPMapMemory(t *testing.T, m *coreelf.BpfMaps) {
	t.Helper()
	var total uint64
	maps := reflect.ValueOf(*m)
	for i := range maps.NumField() {
		table := maps.Field(i).Interface().(*ebpf.Map)
		info, err := table.Info()
		if err != nil {
			t.Fatal(err)
		}
		name := maps.Type().Field(i).Tag.Get("ebpf")
		n, ok := info.Memlock()
		if !ok {
			// Older kernels can omit memlock from fdinfo.
			t.Logf("%s: kernel memory unavailable, excluded from total", name)
			continue
		}
		total += n
		t.Logf("%s: %d entries, %d bytes", name, info.MaxEntries, n)
	}
	t.Logf("flow array payload: %d bytes, ring capacity: %d bytes", uint64(m.TcpFlowMap.MaxEntries())*uint64(m.TcpFlowMap.ValueSize()), m.TcpFlowRb.MaxEntries())
	t.Logf("kernel-reported memory for named maps: %d bytes (%.2f MiB)", total, float64(total)/(1<<20))
}

func TestTCPRandomMapSizes(t *testing.T) {
	for _, end := range []uint64{1, 2} {
		resp := mixedResponse()
		v := tcpGridVariant(1, 0)
		v.Params = []guest.VariableParams{{
			ByteStart: 29, ByteSize: 1, PatternType: guest.ValuePatternTypeMixed,
			ByteRange: guest.TemplateRange{Start: 1, End: end},
		}}
		resp.VariablePacketTemplate.TCPPortBase = 0
		resp.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
		cfg := mixedConfig()
		cfg.Count, cfg.Duration = 0, time.Second
		x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
		if err := x.prepareMixed(resp); err != nil {
			t.Fatal(err)
		}
		// Each sampled address can use every port from 10000 through 65535.
		// A random sample need not visit both ends of the range.
		ips := max(1, len(x.mixed.groups[0].gridSrcIPs))
		flows, _, _, rx := tcpMapEntries(x)
		if ips > int(end) || flows != uint32(ips)*55536 || rx != uint32(ips) {
			t.Errorf("range 1..%d, sampled %d IPs: got %d flows and %d RX entries, want %d and %d", end, ips, flows, rx, ips*55536, ips)
		}
	}
}

func TestMixedMapSizes(t *testing.T) {
	for _, tt := range []struct {
		name                                string
		variants                            []guest.PacketVariant
		flows, slots, groups, workers, ring uint32
	}{
		{"packet only", mixedResponse().VariablePacketTemplate.Variants[:1], 1, 1, 1, 1, 65536},
		{"one shot", mixedResponse().VariablePacketTemplate.Variants, 4, 1, 1, 2, 65536},
		{"finite grid", []guest.PacketVariant{tcpGridVariant(4, 60001)}, 60004, 2, 1, 2, 65536},
		{"reusing", []guest.PacketVariant{tcpGridVariant(4, 0), repeatingTCPVariant(3, "1")}, 4*(25536-3) + 3, 3, 2, 2, 16 << 20},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := mixedResponse()
			resp.VariablePacketTemplate.Variants = tt.variants
			x := &Xdperf{cfg: mixedConfig(), cpus: []int{2, 7}, Logger: zap.NewNop()}
			x.cfg.TCPFlowReport = "flows.csv"
			if err := x.prepareMixed(resp); err != nil {
				t.Fatal(err)
			}
			sizes := x.baseMapSizes()
			for name, want := range map[string]uint32{
				"tcp_flow_map": tt.flows, "tcp_slot_map": tt.slots, "tcp_flow_rb": tt.ring,
				"mixed_group_map": tt.groups, "tcp_group_cpu_map": tt.groups,
				"tcp_template_map": tt.groups, "tcp_payload_map": tt.groups, "mixed_closed_map": tt.workers,
			} {
				if sizes[name] != want {
					t.Errorf("%s = %d, want %d", name, sizes[name], want)
				}
			}
		})
	}
}

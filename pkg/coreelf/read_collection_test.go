package coreelf

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// smallSizes keeps every large compiled-in map small, so that a test load
// allocates little.
func smallSizes() map[string]uint32 {
	return map[string]uint32{
		"diff_map":         1,
		"tcp_srv_flow_map": 1,
		"tcp_flow_map":     1,
		"tcp_slot_map":     1,
		"tcp_src_ip_map":   1,
		"tcp_rx_ip_map":    1,
	}
}

func TestReadCollectionConstantErrors(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	wrongType := spec.Variables["swap_resp"].Set("x")
	if wrongType == nil {
		t.Fatal("setting swap_resp to a string succeeded")
	}
	for name, tt := range map[string]struct {
		constants map[string]any
		want      string
	}{
		"unknown constant": {map[string]any{"no_such_constant": uint32(1)}, "constant no_such_constant not found in spec"},
		"wrong type":       {map[string]any{"swap_resp": "x"}, wrongType.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			for _, debug := range []bool{false, true} {
				objs, spec, err := ReadBaseCollectionWithSizes(tt.constants, smallSizes(), debug)
				if err == nil || err.Error() != tt.want {
					t.Fatalf("debug %v: error = %v, want %q", debug, err, tt.want)
				}
				if objs != nil || spec != nil {
					t.Fatalf("debug %v: got objects or a spec with the error", debug)
				}
			}
		})
	}
}

// A ring buffer must have a power-of-two size, so the kernel refuses this
// map before any program is verified.
func TestReadCollectionLoadError(t *testing.T) {
	sizes := smallSizes()
	sizes["tcp_flow_rb"] = 65537
	var msgs []string
	for _, debug := range []bool{false, true} {
		objs, spec, err := ReadBaseCollectionWithSizes(defaultConsts(), sizes, debug)
		if err == nil {
			objs.Close()
			t.Fatalf("debug %v: loaded a ring buffer of 65537 bytes", debug)
		}
		if objs != nil || spec != nil {
			t.Fatalf("debug %v: got objects or a spec with the error", debug)
		}
		if !strings.HasPrefix(err.Error(), "fail to load bpf objects: ") || !errors.Is(err, unix.EINVAL) {
			t.Fatalf("debug %v: error = %v, want a wrapped EINVAL", debug, err)
		}
		msgs = append(msgs, err.Error())
	}
	if msgs[0] != msgs[1] {
		t.Errorf("errors differ with --debug: %q and %q", msgs[0], msgs[1])
	}
}

func TestReadBaseCollectionSizesAndTailCalls(t *testing.T) {
	compiled, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	sizes := smallSizes()
	sizes["diff_map"] = 7
	sizes["tcp_flow_map"] = 0 // keeps the compiled-in size
	sizes["tcp_slot_map"] = 3
	sizes["tcp_flow_rb"] = 1 << 17
	sizes["no_such_map"] = 9
	objs, spec, err := ReadBaseCollectionWithSizes(map[string]any{"swap_resp": uint32(1)}, sizes)
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()

	for _, m := range []struct {
		name string
		m    *ebpf.Map
		want uint32
	}{
		{"diff_map", objs.DiffMap, 7},
		{"tcp_flow_map", objs.TcpFlowMap, compiled.Maps["tcp_flow_map"].MaxEntries},
		{"tcp_slot_map", objs.TcpSlotMap, 3},
		{"tcp_flow_rb", objs.TcpFlowRb, 1 << 17},
		{"tcp_srv_flow_map", objs.TcpSrvFlowMap, 1},
		{"xdp_progs", objs.XdpProgs, compiled.Maps["xdp_progs"].MaxEntries},
	} {
		if got := m.m.MaxEntries(); got != m.want {
			t.Errorf("%s has %d entries, want %d", m.name, got, m.want)
		}
		if got := spec.Maps[m.name].MaxEntries; got != m.want {
			t.Errorf("returned spec: %s has %d entries, want %d", m.name, got, m.want)
		}
	}
	if _, ok := spec.Maps["no_such_map"]; ok {
		t.Error("an unknown name added a map to the spec")
	}

	var swap uint32
	if err := objs.SwapResp.Get(&swap); err != nil || swap != 1 {
		t.Errorf("swap_resp = %d (%v), want 1", swap, err)
	}
	for name, v := range map[string]*ebpf.Variable{
		"max_base_packets": objs.MaxBasePackets, "max_checksum_entries": objs.MaxChecksumEntries,
		"max_diffs_per_packet": objs.MaxDiffsPerPacket, "max_packet_size": objs.MaxPacketSize,
		"min_packet_size": objs.MinPacketSize,
	} {
		var got, want uint32
		if v == nil {
			t.Errorf("variable %s is not assigned", name)
			continue
		}
		if err := v.Get(&got); err != nil {
			t.Fatal(err)
		}
		if err := compiled.Variables[name].Get(&want); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}

	for name, p := range map[string]*ebpf.Program{
		"xdp_pass_dummy": objs.XdpPassDummy, "xdp_rx": objs.XdpRx, "xdp_tx": objs.XdpTx,
	} {
		if p == nil {
			t.Errorf("program %s is not loaded", name)
		}
	}
	for name, p := range map[string]*ebpf.Program{
		"xdp_tx_mixed": objs.XdpTxMixed, "xdp_rx_mixed": objs.XdpRxMixed, "xdp_rx_tcp_server": objs.XdpRxTcpServer,
		"xdp_tx_paced": objs.XdpTxPaced, "xdp_tx_tcp_mixed": objs.XdpTxTcpMixed, "xdp_rx_tcp_mixed": objs.XdpRxTcpMixed,
	} {
		if p != nil {
			t.Errorf("program %s is loaded by the base collection", name)
		}
	}

	for i, p := range []*ebpf.Program{objs.XdpTxChecksum, objs.XdpTxCsumDiff, objs.XdpTxCsumRecalc} {
		info, err := p.Info()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := info.ID()
		var got uint32
		if err := objs.XdpProgs.Lookup(uint32(i), &got); err != nil {
			t.Fatalf("xdp_progs[%d]: %v", i, err)
		}
		if ebpf.ProgramID(got) != want {
			t.Errorf("xdp_progs[%d] holds program %d, want %s (%d)", i, got, info.Name, want)
		}
	}
	var none uint32
	for i := range objs.MixedProgs.MaxEntries() {
		if err := objs.MixedProgs.Lookup(i, &none); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Errorf("mixed_progs[%d] is set in the base collection (%v)", i, err)
		}
	}
	if err := objs.PaceProgs.Lookup(uint32(0), &none); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("pace_progs[0] is set in the base collection (%v)", err)
	}
}

// Simulate a transient first failure without asking the kernel for a 1 GiB log.
func TestLoadWithDebugRetry(t *testing.T) {
	for _, base := range []*ebpf.CollectionOptions{nil, {MapReplacements: map[string]*ebpf.Map{"shared": {}}}} {
		var assigned bool
		calls := 0
		load := func(target any, opts *ebpf.CollectionOptions) error {
			calls++
			if calls == 1 {
				if opts != base {
					t.Fatal("first attempt changed load options")
				}
				return unix.ENOMEM
			}
			if opts == nil || opts.Programs.LogLevel != ebpf.LogLevelInstruction {
				t.Fatal("retry missing verifier log")
			}
			if base != nil && opts.MapReplacements["shared"] != base.MapReplacements["shared"] {
				t.Fatal("retry lost the shared map")
			}
			*target.(*bool) = true
			return nil
		}
		if err := loadWithDebugRetry(load, &assigned, base, true); err != nil || !assigned || calls != 2 {
			t.Errorf("successful retry: assigned=%t calls=%d err=%v", assigned, calls, err)
		}
	}
}

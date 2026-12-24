package plugin

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/xdperf/pkg/guest"
)

// processResult is what plugin_process exposes to the host: its return code
// (variant count, or a negative error code), the response it sent, and the
// warning/error lines it logged.
type processResult struct {
	rc       int32
	resp     *guest.GeneratorProcessResponse
	problems []string
}

// loadProcessPlugin loads a built Go plugin from out/bin and returns a
// function that runs plugin_process with a JSON config. It skips when the
// plugin has not been built (run `make build-plugins` first).
func loadProcessPlugin(t *testing.T, name string) func(cfg map[string]any) processResult {
	t.Helper()
	const pluginDir = "../../out/bin"
	if _, err := os.Stat(pluginDir + "/" + name + ".wasm"); err != nil {
		t.Skipf("plugin not built (run make build-plugins): %v", err)
	}
	ctx := context.Background()
	core, logs := observer.New(zapcore.WarnLevel)
	m, err := NewManager(pluginDir, "", "go", WithLogger(zap.New(core)))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close(ctx) })
	if err := m.LoadPlugin(ctx, name); err != nil {
		t.Fatalf("LoadPlugin: %v", err)
	}
	wp, err := m.GetPlugin(name)
	if err != nil {
		t.Fatalf("GetPlugin: %v", err)
	}

	return func(cfg map[string]any) processResult {
		t.Helper()
		full := map[string]any{
			"is_arp_resolve":  false,
			"dst_mac":         "aa:bb:cc:dd:ee:ff",
			"device_mac_addr": []byte{0x02, 0, 0, 0, 0, 0x01},
			"device_name":     "lo",
		}
		for k, v := range cfg {
			full[k] = v
		}
		in, err := json.Marshal(full)
		if err != nil {
			t.Fatalf("marshal config: %v", err)
		}
		logs.TakeAll()
		ch := make(chan []byte, 1)
		res, err := wp.ProcessFunctionCall(ctx, wp.functions.process,
			&GeneratorStack{GeneratorProcessRequest: in, ProcessResponseChan: ch}, 0, 0, 0, 0)
		if err != nil {
			t.Fatalf("plugin_process trapped: %v", err)
		}
		out := processResult{rc: int32(uint32(res[0]))}
		select {
		case b := <-ch:
			out.resp, err = decodeGeneratorResponse(b)
			if err != nil {
				t.Fatalf("decode response: %v", err)
			}
		default:
		}
		for _, e := range logs.TakeAll() {
			out.problems = append(out.problems, e.ContextMap()["msg"].(string))
		}
		return out
	}
}

type processCase struct {
	name string
	cfg  map[string]any
	// wantRC is the return code; a positive value is the number of variants.
	wantRC int32
	// wantLog is a prefix of the last warning/error line, if any.
	wantLog string
}

func runProcessCases(t *testing.T, plugin string, base map[string]any, cases []processCase) {
	run := loadProcessPlugin(t, plugin)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]any{}
			for k, v := range base {
				cfg[k] = v
			}
			for k, v := range tc.cfg {
				cfg[k] = v
			}
			got := run(cfg)
			if got.rc != tc.wantRC {
				t.Fatalf("rc = %d, want %d (logs %q)", got.rc, tc.wantRC, got.problems)
			}
			if tc.wantRC > 0 {
				if got.resp == nil || len(got.resp.VariablePacketTemplate.Variants) != int(tc.wantRC) {
					t.Fatalf("response variants do not match rc %d: %+v", tc.wantRC, got.resp)
				}
			} else if got.resp != nil {
				t.Fatalf("error rc %d but a response was sent", got.rc)
			}
			if tc.wantLog == "" {
				if len(got.problems) != 0 {
					t.Fatalf("unexpected warnings/errors: %q", got.problems)
				}
				return
			}
			if len(got.problems) == 0 || !strings.HasPrefix(got.problems[len(got.problems)-1], tc.wantLog) {
				t.Fatalf("logs = %q, want last starting with %q", got.problems, tc.wantLog)
			}
		})
	}
}

// Return codes: -6 config error, -5 parse/build error, -4 neighbor lookup
// failure, otherwise the number of variants sent.
func TestGTPv1UPluginProcessResult(t *testing.T) {
	runProcessCases(t, "gtpv1u.go", nil, []processCase{
		{"defaults", map[string]any{}, 3, ""},
		{"empty imix", map[string]any{"imix_sizes": []int{}}, -6, "imix_sizes must not be empty"},
		{"qfi above 6 bits", map[string]any{"qfi_end": 64}, -6, "qfi_start/qfi_end must be in 0-63"},
		{"teid end below start", map[string]any{"teid_start": 5, "teid_end": 4}, -6, "teid_end must be >= teid_start"},
		{"qfi end below start", map[string]any{"qfi_start": 9, "qfi_end": 8}, -6, "qfi_end must be >= qfi_start"},
		{"qfi end below start without psc", map[string]any{"enable_psc": false, "qfi_start": 9, "qfi_end": 8}, 3, ""},
		{"negative weight", map[string]any{"imix_weights": []int{1, -1, 1}}, -6, "imix_weights must not be negative"},
		{"unknown pdu type", map[string]any{"pdu_type": "xx"}, -6, "pdu_type must be 'dl' or 'ul'"},
		{"unknown inner proto", map[string]any{"inner_proto": "tcp"}, -6, "inner_proto must be 'udp' or 'icmp'"},
		{"bad dst mac", map[string]any{"dst_mac": "zz"}, -5, "failed to parse destination MAC address"},
		{"neighbor lookup without device", map[string]any{"is_arp_resolve": true, "device_name": ""}, -4, "failed to lookup neighbor"},
		{"one size below minimum", map[string]any{"imix_sizes": []int{10, 256}, "imix_weights": []int{1, 1}}, 1, "skipping imix size below minimum GTP-U frame length"},
		{"all sizes below minimum", map[string]any{"imix_sizes": []int{10, 20}}, -6, "no valid imix sizes"},
		{"unparsable outer ip", map[string]any{"src_ip": "bogus"}, -5, "failed to build GTP-U packet"},
	})
}

func TestSRv6PluginProcessResult(t *testing.T) {
	segs := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "2001:db8:100::1"
		}
		return out
	}
	// segments is always set: the struct-tag default reaches the plugin with
	// its JSON quotes and is rejected as not an IPv6 address.
	base := map[string]any{"segments": []string{"2001:db8:100::1"}}
	runProcessCases(t, "srv6.go", base, []processCase{
		{"defaults", map[string]any{}, 3, ""},
		{"empty imix", map[string]any{"imix_sizes": []int{}}, -6, "imix_sizes must not be empty"},
		{"unknown mode", map[string]any{"mode": "bogus"}, -6, "mode must be"},
		{"mode is case-insensitive", map[string]any{"mode": "IPV6"}, 3, ""},
		{"no segments", map[string]any{"segments": []string{}}, -6, "segments must contain at least one IPv6 address"},
		{"too many segments", map[string]any{"segments": segs(128)}, -6, "segments must not exceed 127 entries"},
		{"ipv4 segment", map[string]any{"segments": []string{"10.0.0.1"}}, -6, "segment is not an IPv6 address: 10.0.0.1"},
		{"flow label above 20 bits", map[string]any{"flow_label_end": 0x100000}, -6, "flow_label_start/flow_label_end must be in 0-1048575"},
		{"flow label end below start", map[string]any{"flow_label_start": 5, "flow_label_end": 4}, -6, "flow_label_end must be >= flow_label_start"},
		{"srh tag end below start", map[string]any{"srh_tag_start": 5, "srh_tag_end": 4}, -6, "srh_tag_end must be >= srh_tag_start"},
		{"negative weight", map[string]any{"imix_weights": []int{-1}}, -6, "imix_weights must not be negative"},
		{"bad inner src mac", map[string]any{"inner_src_mac": "zz"}, -5, "failed to parse inner source MAC address"},
		{"bad inner dst mac", map[string]any{"inner_dst_mac": "zz"}, -5, "failed to parse inner destination MAC address"},
		{"bad dst mac", map[string]any{"dst_mac": "zz"}, -5, "failed to parse destination MAC address"},
		{"neighbor lookup without device", map[string]any{"is_arp_resolve": true, "device_name": ""}, -4, "failed to lookup neighbor"},
		{"one size below minimum", map[string]any{"imix_sizes": []int{10, 256}}, 1, "skipping imix size below minimum SRv6 frame length"},
		{"all sizes below minimum", map[string]any{"imix_sizes": []int{10}}, -6, "no valid imix sizes"},
		{"unparsable outer ip", map[string]any{"src_ip": "bogus"}, -5, "failed to build SRv6 packet"},
	})
}

func TestVXLANPluginProcessResult(t *testing.T) {
	runProcessCases(t, "vxlan.go", nil, []processCase{
		{"defaults", map[string]any{}, 3, ""},
		{"empty imix", map[string]any{"imix_sizes": []int{}}, -6, "imix_sizes must not be empty"},
		{"vni above 24 bits", map[string]any{"vni_end": 0x1000000}, -6, "vni_start/vni_end must be in 0-16777215"},
		{"vni end below start", map[string]any{"vni_start": 5, "vni_end": 4}, -6, "vni_end must be >= vni_start"},
		{"negative weight", map[string]any{"imix_weights": []int{-1}}, -6, "imix_weights must not be negative"},
		{"unknown inner mode", map[string]any{"inner_mode": "x"}, -6, "inner_mode must be 'ip' or 'l2only'"},
		{"inner mode is case-insensitive", map[string]any{"inner_mode": "L2ONLY"}, 3, ""},
		{"bad inner src mac", map[string]any{"inner_src_mac": "zz"}, -5, "failed to parse inner source MAC address"},
		{"bad inner dst mac", map[string]any{"inner_dst_mac": "zz"}, -5, "failed to parse inner destination MAC address"},
		{"bad dst mac", map[string]any{"dst_mac": "zz"}, -5, "failed to parse destination MAC address"},
		{"neighbor lookup without device", map[string]any{"is_arp_resolve": true, "device_name": ""}, -4, "failed to lookup neighbor"},
		{"one size below minimum", map[string]any{"imix_sizes": []int{10, 256}}, 1, "skipping imix size below minimum VXLAN frame length"},
		{"all sizes below minimum", map[string]any{"imix_sizes": []int{10}}, -6, "no valid imix sizes"},
		{"unparsable outer ip", map[string]any{"src_ip": "bogus"}, -5, "failed to build VXLAN packet"},
	})
}

// TestPluginProcessSweeps pins, per sweep option, the variable params of the
// first variant: their order, byte size and range.
func TestPluginProcessSweeps(t *testing.T) {
	type sweep struct{ size, start, end uint64 }
	params := func(r processResult) []sweep {
		var out []sweep
		for _, p := range r.resp.VariablePacketTemplate.Variants[0].Params {
			out = append(out, sweep{uint64(p.ByteSize), p.ByteRange.Start, p.ByteRange.End})
		}
		return out
	}
	check := func(t *testing.T, run func(map[string]any) processResult, cfg map[string]any, want []sweep) {
		t.Helper()
		r := run(cfg)
		if r.rc <= 0 {
			t.Fatalf("rc = %d (logs %q)", r.rc, r.problems)
		}
		got := params(r)
		if len(got) != len(want) {
			t.Fatalf("params = %+v, want %+v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("params = %+v, want %+v", got, want)
			}
		}
	}

	t.Run("gtpv1u", func(t *testing.T) {
		run := loadProcessPlugin(t, "gtpv1u.go")
		// TEID, then QFI with the RQI bit (downlink only), then inner port.
		check(t, run, map[string]any{"teid_start": 1, "teid_end": 9, "qfi_start": 1, "qfi_end": 5, "rqi": true, "vary_inner_port": true, "inner_src_port": 1000},
			[]sweep{{4, 1, 9}, {1, 0x41, 0x45}, {2, 1000, 65535}})
		check(t, run, map[string]any{"qfi_start": 1, "qfi_end": 5, "rqi": true, "pdu_type": "UL"}, []sweep{{1, 1, 5}})
		check(t, run, map[string]any{"enable_psc": false, "qfi_start": 1, "qfi_end": 5}, nil)
		check(t, run, map[string]any{"inner_proto": "icmp", "vary_inner_port": true}, nil)
		r := run(map[string]any{"imix_sizes": []int{128, 256, 512}, "imix_weights": []int{4}})
		var weights []uint32
		for _, v := range r.resp.VariablePacketTemplate.Variants {
			weights = append(weights, v.Weight)
		}
		if len(weights) != 3 || weights[0] != 4 || weights[1] != 1 || weights[2] != 1 {
			t.Fatalf("weights = %v, want [4 1 1] (missing weights default to 1)", weights)
		}
	})

	t.Run("srv6", func(t *testing.T) {
		srv6 := loadProcessPlugin(t, "srv6.go")
		run := func(cfg map[string]any) processResult {
			cfg["segments"] = []string{"2001:db8:100::1"}
			return srv6(cfg)
		}
		// Flow label word carries version 6 and the traffic class.
		check(t, run, map[string]any{"traffic_class": 1, "flow_label_start": 2, "flow_label_end": 3, "srh_tag_start": 4, "srh_tag_end": 5,
			"vary_inner_src_port": true, "vary_inner_dst_port": true, "inner_src_port": 10, "inner_dst_port": 20,
			"vary_inner_ip": true, "inner_src_ip": "10.0.0.7"},
			[]sweep{{4, 6<<28 | 1<<20 | 2, 6<<28 | 1<<20 | 3}, {2, 4, 5}, {2, 10, 65535}, {2, 20, 65535}, {4, 0x0a000007, 0xFFFFFFFF}})
		check(t, run, map[string]any{"mode": "ipv6", "vary_inner_ip": true, "inner_src_ip6": "fd00::1:2"}, []sweep{{2, 2, 0xFFFF}})
		check(t, run, map[string]any{}, nil)
	})

	t.Run("vxlan", func(t *testing.T) {
		run := loadProcessPlugin(t, "vxlan.go")
		check(t, run, map[string]any{"vni_start": 1, "vni_end": 2, "vary_inner_port": true, "inner_src_port": 7,
			"vary_inner_ip": true, "inner_src_ip": "10.0.0.7", "vary_outer_port": true, "src_port": 9},
			[]sweep{{4, 1, 2}, {2, 7, 65535}, {4, 0x0a000007, 0xFFFFFFFF}, {2, 9, 65535}})
		// l2only has no inner L3/L4, so the inner sweeps are dropped.
		check(t, run, map[string]any{"inner_mode": "l2only", "vary_inner_port": true, "vary_inner_ip": true}, nil)
	})
}

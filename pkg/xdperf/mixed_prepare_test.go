package xdperf

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestPrepareMixedErrors pins the exact text of every error a user can get
// from a mixed plan, and which error wins when an input breaks two rules.
func TestPrepareMixedErrors(t *testing.T) {
	tcp := func(r *guest.GeneratorProcessResponse) *guest.TCPFlowVariant {
		return r.VariablePacketTemplate.Variants[1].TCPFlow
	}
	// tcpTestBase sends to 192.0.2.2:5201, like mixedResponse's destination.
	withBase := func(r *guest.GeneratorProcessResponse) {
		r.VariablePacketTemplate.Variants[1].Base = tcpTestBase(false, 0)
	}
	srcIPParam := func(start, end uint64) []guest.VariableParams {
		return []guest.VariableParams{{ByteStart: 26, ByteSize: 4, ByteRange: guest.TemplateRange{Start: start, End: end}, PatternType: guest.ValuePatternTypeSequential}}
	}
	for _, tt := range []struct {
		name string
		cfg  func(*Config)
		resp func(*guest.GeneratorProcessResponse)
		want string
	}{
		{name: "packet variant with tcp_flow", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[0].TCPFlow = &guest.TCPFlowVariant{}
		}, want: "packet variant cannot contain tcp_flow"},
		{name: "unknown kind", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[0].Kind = "typo"
		}, want: `unknown variant kind "typo"`},
		{name: "kind before pattern", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[0].Kind = "typo"
			r.VariablePacketTemplate.Pattern = guest.VariantSelectionModeSequential
		}, want: `unknown variant kind "typo"`},
		{name: "sequential pattern", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Pattern = guest.VariantSelectionModeSequential
		}, want: "mixed TCP variants require pattern=mixed and at most 16 variants"},
		{name: "17 variants", resp: func(r *guest.GeneratorProcessResponse) {
			for i := 0; i < 15; i++ {
				r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants, r.VariablePacketTemplate.Variants[0])
			}
		}, want: "mixed TCP variants require pattern=mixed and at most 16 variants"},
		{name: "rx device", cfg: func(c *Config) { c.RxDevice = "veth1" }, want: "mixed variants do not support --rx-device or --swap-resp"},
		{name: "swap resp", cfg: func(c *Config) { c.SwapResp = true }, want: "mixed variants do not support --rx-device or --swap-resp"},
		{name: "zero weight", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[1].Weight = 0
		}, want: "mixed variant 1 requires positive weight"},
		{name: "weight sum", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[0].Weight = math.MaxUint32
		}, want: "mixed weight sum exceeds uint32"},
		{name: "no tcp body", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[1].TCPFlow = nil
		}, want: "TCP variant 1 requires flows and cannot contain checksums"},
		{name: "no flows", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Flows = nil },
			want: "TCP variant 1 requires flows and cannot contain checksums"},
		{name: "checksums", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[1].Checksums = []guest.ChecksumSpec{{}}
		}, want: "TCP variant 1 requires flows and cannot contain checksums"},
		{name: "cps without connections", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).CPS = 10 },
			want: "cps must be <= 1000000000, requires connections, and cannot be used with --pps"},
		{name: "cps above limit", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).CPS = 1000000001
			tcp(r).Connections = u32p(2)
		}, want: "cps must be <= 1000000000, requires connections, and cannot be used with --pps"},
		{name: "cps with pps", cfg: func(c *Config) { c.PPS = 1000 }, resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).CPS = 10
			tcp(r).Connections = u32p(2)
		}, want: "cps must be <= 1000000000, requires connections, and cannot be used with --pps"},
		{name: "reuse delay below minimum", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).PortReuseDelayMillis = 999
			tcp(r).Connections = u32p(2)
		}, want: "port_reuse_delay_ms requires connections and must be >= 1000 (0 = 60000)"},
		{name: "reuse delay without connections", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).PortReuseDelayMillis = 5000 },
			want: "port_reuse_delay_ms requires connections and must be >= 1000 (0 = 60000)"},
		{name: "connections 0 with a derived count", cfg: func(c *Config) { c.CountFromDuration = true }, resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Connections = u32p(0)
		}, want: "connections=0 requires --duration, --count, or --infinite"},
		{name: "params without base", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[1].Params = srcIPParam(0xc0000201, 0xc0000202)
		}, want: "TCP variant 1: TCP variable_params require base_packet"},
		{name: "close value", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Close = "both" },
			want: "TCP variant 1: close must be client or server"},
		{name: "until fin with response bytes", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).ResponseUntilFin = true
			tcp(r).Flows[2].ResponseBytes = "10"
		}, want: "TCP variant 1: flow 2: response_until_fin sends one request and ends the response at the peer FIN; leave response_bytes and rounds unset"},
		{name: "rounds without response", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Flows[0].Rounds = u32p(2) },
			want: "TCP variant 1: flow 0: rounds requires response_bytes"},
		{name: "response bytes sign", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Flows[0].ResponseBytes = "+5" },
			want: `TCP variant 1: flow 0 response_bytes: expected a uint64 decimal string, got "+5"`},
		{name: "response bytes zero", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Flows[0].ResponseBytes = "0" },
			want: "TCP variant 1: flow 0: response_bytes must be above 0"},
		{name: "download rounds", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Flows[1] = guest.TCPFlow{Bytes: "0", ResponseBytes: "100", Rounds: u32p(3)}
		}, want: "TCP variant 1: flow 1: a download (bytes 0) has one response; rounds must be 1"},
		{name: "rounds 0 untimed", cfg: func(c *Config) { c.Count = 0 }, resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Flows[0] = guest.TCPFlow{Bytes: "10", ResponseBytes: "100", Rounds: u32p(0)}
		}, want: "TCP variant 1: flow 0: rounds 0 runs until --duration, --count, or --infinite"},
		{name: "rounds 0 close server", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Close = "server"
			tcp(r).Flows[0] = guest.TCPFlow{Bytes: "10", ResponseBytes: "100", Rounds: u32p(0)}
		}, want: "TCP variant 1: flow 0: rounds 0 has no last round, so close server would always count the peer FIN as early"},
		{name: "rounds 0 connections", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Connections = u32p(2)
			tcp(r).Flows[0] = guest.TCPFlow{Bytes: "10", ResponseBytes: "100", Rounds: u32p(0)}
		}, want: "TCP variant 1: flow 0: rounds 0 never closes, so it cannot be used with connections"},
		{name: "close without rounds", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Close = "client" },
			want: "TCP variant 1: close and response_timeout_ms require response_bytes or response_until_fin"},
		{name: "timeout without rounds", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).ResponseTimeoutMillis = 5 },
			want: "TCP variant 1: close and response_timeout_ms require response_bytes or response_until_fin"},
		{name: "payload pattern", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).PayloadPattern = make([]byte, 257) },
			want: "TCP payload_pattern exceeds 256 bytes"},
		{name: "encapsulation without base", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Encapsulation = &guest.TCPEncapsulation{} },
			want: "encapsulation requires base_packet"},
		{name: "encapsulation length", resp: func(r *guest.GeneratorProcessResponse) {
			v := tcpTestTunnel("vxlan", false, false, "lco")
			v.Base.Length++
			r.VariablePacketTemplate.Variants[1] = v
		}, want: "TCP variant 1: encapsulated TCP base length must match data and be 54..256"},
		{name: "base length", resp: func(r *guest.GeneratorProcessResponse) { r.VariablePacketTemplate.Variants[1].Base.Length = 64 },
			want: "TCP variant 1: TCP base_packet length must equal data length and include Ethernet"},
		{name: "destination address disagrees", resp: func(r *guest.GeneratorProcessResponse) {
			withBase(r)
			tcp(r).Destination = "192.0.2.3:5201"
		}, want: "TCP variant 1 destination disagrees with base_packet"},
		{name: "destination port disagrees", resp: func(r *guest.GeneratorProcessResponse) {
			withBase(r)
			tcp(r).Destination = "192.0.2.2:80"
		}, want: "TCP variant 1 destination disagrees with base_packet"},
		{name: "syn option", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).SynOptions = []byte{2, 4, 5, 0xb4} },
			want: "TCP option kind 2 is engine-owned or unsupported"},
		{name: "data options with timestamps", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Timestamps = true
			tcp(r).DataOptions = bytes.Repeat([]byte{1}, 32)
		}, want: "TCP options including timestamps exceed 40 bytes"},
		{name: "syn options before data options", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).SynOptions = []byte{2, 4, 5, 0xb4}
			tcp(r).DataOptions = []byte{3, 3, 7}
		}, want: "TCP option kind 2 is engine-owned or unsupported"},
		{name: "hostname", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Destination = "localhost:80" },
			want: "TCP variant 1 requires an IP literal and port 1..65535"},
		{name: "port 0", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Destination = "192.0.2.2:0" },
			want: "TCP variant 1 requires an IP literal and port 1..65535"},
		{name: "port 65536", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Destination = "192.0.2.2:65536" },
			want: "TCP variant 1 requires an IP literal and port 1..65535"},
		{name: "no destination", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Destination = "" },
			want: "TCP variant 1 requires an IP literal and port 1..65535"},
		{name: "options before destination", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Destination = "localhost:80"
			tcp(r).DataOptions = []byte{2, 4, 5, 0xb4}
		}, want: "TCP option kind 2 is engine-owned or unsupported"},
		{name: "65537 flows", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Flows = make([]guest.TCPFlow, 65537)
			for i := range tcp(r).Flows {
				tcp(r).Flows[i].Bytes = "1"
			}
		}, want: "TCP flows exceed source port capacity"},
		{name: "window", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).WindowSegs = 65536 },
			want: "TCP variant 1 window_segs must be in 1..65535 (0 = default)"},
		{name: "mss", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).MSS = 63 },
			want: "TCP variant 1 mss must be 0 (default) or 64..65535"},
		{name: "ip id", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).IPID = "random" },
			want: "TCP variant 1 ip_id must be flow or shared"},
		{name: "window before ip id", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).WindowSegs = 65536
			tcp(r).IPID = "random"
		}, want: "TCP variant 1 window_segs must be in 1..65535 (0 = default)"},
		{name: "bytes empty", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Flows[0].Bytes = "" },
			want: "TCP variant 1 bytes: expected a uint64 decimal string"},
		{name: "bytes sign", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Flows[0].Bytes = "-1" },
			want: `TCP variant 1 bytes: expected a uint64 decimal string, got "-1"`},
		{name: "bytes overflow", resp: func(r *guest.GeneratorProcessResponse) { tcp(r).Flows[0].Bytes = "18446744073709551616" },
			want: `TCP variant 1 bytes: strconv.ParseUint: parsing "18446744073709551616": value out of range`},
		{name: "unlimited with connections", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Connections = u32p(2)
			tcp(r).Flows[3].Bytes = "0"
		}, want: "connections cannot be used with unlimited bytes (0)"},
		{name: "unlimited untimed", cfg: func(c *Config) { c.Count = 0 }, resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).Flows[0].Bytes = "0"
		}, want: "unlimited TCP flow requires --count, --duration, or --infinite"},
		{name: "port capacity", resp: func(r *guest.GeneratorProcessResponse) { r.VariablePacketTemplate.TCPPortBase = 65533 },
			want: "TCP flows exceed source port capacity"},
		{name: "no port left for a repeating group", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.TCPPortBase = 65532
			v := r.VariablePacketTemplate.Variants[1]
			v.TCPFlow = &guest.TCPFlowVariant{Destination: "192.0.2.2:5201", Connections: u32p(3), Flows: []guest.TCPFlow{{Bytes: "1"}}}
			r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants, v)
		}, want: "TCP flows exceed source port capacity"},
		// Each variant is checked in full, weight first, before the next one,
		// and every variant before the port partition.
		{name: "TCP error before a later zero weight", resp: func(r *guest.GeneratorProcessResponse) {
			tcp(r).WindowSegs = 65536
			r.VariablePacketTemplate.Variants = append(r.VariablePacketTemplate.Variants, guest.PacketVariant{Weight: 0, Base: guest.BasePacket{Data: make([]byte, 64), Length: 64}})
		}, want: "TCP variant 1 window_segs must be in 1..65535 (0 = default)"},
		{name: "zero weight before a later TCP error", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.Variants[0].Weight = 0
			tcp(r).WindowSegs = 65536
		}, want: "mixed variant 0 requires positive weight"},
		{name: "TCP error before port capacity", resp: func(r *guest.GeneratorProcessResponse) {
			r.VariablePacketTemplate.TCPPortBase = 65533
			tcp(r).WindowSegs = 65536
		}, want: "TCP variant 1 window_segs must be in 1..65535 (0 = default)"},
		// The packet occupies variant 0, so variant 1 is TCP group 0.
		{name: "2D source IP range", cfg: func(c *Config) { c.Duration = time.Second }, resp: func(r *guest.GeneratorProcessResponse) {
			withBase(r)
			tcp(r).Connections = u32p(0)
			r.VariablePacketTemplate.Variants[1].Params = srcIPParam(0xc0000201, 0xc0000201+299)
		}, want: "TCP group 0: 2D source IP range (300) exceeds maximum 256 source IPs per group"},
		{name: "2D source IP not unicast", cfg: func(c *Config) { c.Duration = time.Second }, resp: func(r *guest.GeneratorProcessResponse) {
			withBase(r)
			tcp(r).Connections = u32p(0)
			r.VariablePacketTemplate.Variants[1].Params = []guest.VariableParams{{ByteStart: 26, ByteSize: 1, ByteRange: guest.TemplateRange{Start: 223, End: 224}, PatternType: guest.ValuePatternTypeSequential}}
		}, want: "TCP group 0: TCP base requires unicast IP addresses and a nonzero destination port"},
		{name: "count above int64", cfg: func(c *Config) { c.Count = math.MaxInt64 + 1 },
			want: "mixed --count must be <= 9223372036854775807"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mixedConfig()
			if tt.cfg != nil {
				tt.cfg(&cfg)
			}
			r := mixedResponse()
			if tt.resp != nil {
				tt.resp(r)
			}
			x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
			err := x.prepareMixed(r)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("got error %v, want %q", err, tt.want)
			}
			if !reflect.DeepEqual(x.cfg, cfg) || x.mixed != nil || x.tcpVariantBytes != nil || x.tcpExchange != nil {
				t.Fatalf("error left state behind: cfg=%+v mixed=%+v bytes=%v exchange=%v", x.cfg, x.mixed, x.tcpVariantBytes, x.tcpExchange)
			}
		})
	}
}

func TestFillGridPortsInsufficientBudget(t *testing.T) {
	grids := []mixedGrid{{}, {ips: make([]net.IP, 2), wantPorts: 1}}
	err := fillGridPorts(grids, 1, 1)
	const want = "TCP group 1: insufficient flow budget for 2 source IPs"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

// Sets without TCP flows are left to the packet generator, even when they
// break the rules of a mixed set.
func TestPrepareMixedWithoutTCP(t *testing.T) {
	packet := guest.PacketVariant{Weight: 0, Base: guest.BasePacket{Data: make([]byte, 64), Length: 64}}
	for name, r := range map[string]*guest.GeneratorProcessResponse{
		"raw": {TemplateType: guest.GeneratorTemplateTypeRaw, VariablePacketTemplate: mixedResponse().VariablePacketTemplate},
		"packet only": {TemplateType: guest.GeneratorTemplateTypeVariable, VariablePacketTemplate: guest.PacketVariantSet{
			Pattern:  guest.VariantSelectionModeSequential,
			Variants: []guest.PacketVariant{packet, {Kind: "packet", Weight: 1, Base: packet.Base}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := mixedConfig()
			cfg.RxDevice = "veth1"
			x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
			if err := x.prepareMixed(r); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(x.cfg, cfg) || x.mixed != nil || x.tcpVariantBytes != nil || x.tcpExchange != nil {
				t.Fatalf("set without TCP changed state: mixed=%+v", x.mixed)
			}
		})
	}
}

func repeatingTCPVariant(connections uint32, bytes ...string) guest.PacketVariant {
	f := &guest.TCPFlowVariant{Destination: "192.0.2.2:5201", Connections: &connections}
	for _, b := range bytes {
		f.Flows = append(f.Flows, guest.TCPFlow{Bytes: b})
	}
	return guest.PacketVariant{Kind: "tcp_flow", Weight: 1, TCPFlow: f}
}

// Seven ports split 4 + 3 between two groups that repeat until the end of the
// run, and each group keeps only as many slots as it has ports.
func TestPrepareMixedPortRemainder(t *testing.T) {
	r := mixedResponse()
	r.VariablePacketTemplate.TCPPortBase = 65529
	r.VariablePacketTemplate.Variants = []guest.PacketVariant{
		repeatingTCPVariant(0, "11", "12", "13", "14", "15"),
		repeatingTCPVariant(0, "21", "22", "23", "24", "25"),
	}
	cfg := mixedConfig()
	cfg.Count = 0
	cfg.Duration = time.Second
	x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
	if err := x.prepareMixed(r); err != nil {
		t.Fatal(err)
	}
	type layout struct {
		portFirst                       uint16
		portCount, flowFirst, flowCount uint32
		slotFirst, slots                uint32
		flowBytes                       []uint64
		reuse                           bool
	}
	var got []layout
	for _, g := range x.mixed.groups {
		got = append(got, layout{g.portFirst, g.portCount, g.flowFirst, g.flowCount, g.slotFirst, g.slots, g.flowBytes, g.reuse})
		if g.first != g.slotFirst || g.count != g.slots || len(g.exchange) != len(g.flowBytes) || g.gridIPs != 1 || g.gridPorts != g.portCount {
			t.Fatalf("group: %+v", g)
		}
	}
	want := []layout{
		{65529, 4, 0, 4, 0, 4, []uint64{11, 12, 13, 14}, true},
		{65533, 3, 4, 3, 4, 3, []uint64{21, 22, 23}, true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("layout:\n got %+v\nwant %+v", got, want)
	}
	if want := []uint64{11, 12, 13, 14, 21, 22, 23}; !reflect.DeepEqual(x.tcpVariantBytes, want) || len(x.tcpExchange) != len(want) {
		t.Fatalf("targets %v exchange %v", x.tcpVariantBytes, x.tcpExchange)
	}
	p := x.mixed
	if p.flows != 7 || p.connections != 7 || !p.repeat || !p.reuse || p.attempts != 0 || p.portBase != 65529 || p.portReuseDelay != time.Minute || p.totalWeight != 2 || p.packetWeight != 0 || p.destination != "192.0.2.2:5201" {
		t.Fatalf("plan: %+v", p)
	}
}

// A repeating group whose connections fit its ports stays 1D, and it warns
// when its source IP range has more addresses than its slots can use.
func TestPrepareMixed1DSourceIPWarning(t *testing.T) {
	for _, tt := range []struct {
		name    string
		end     uint64
		pattern guest.ValuePatternType
		warn    bool
	}{
		{"8 sequential IPs for 4 slots", 0xc0000208, guest.ValuePatternTypeSequential, true},
		{"random IPs", 0xc0000208, guest.ValuePatternTypeMixed, true},
		{"4 sequential IPs for 4 slots", 0xc0000204, guest.ValuePatternTypeSequential, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := repeatingTCPVariant(2, "1", "2", "3", "4")
			v.Base = tcpTestBase(false, 0)
			v.TCPFlow.Destination = ""
			v.Params = []guest.VariableParams{{ByteStart: 26, ByteSize: 4, ByteRange: guest.TemplateRange{Start: 0xc0000201, End: tt.end}, PatternType: tt.pattern}}
			r := mixedResponse()
			r.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
			core, logs := observer.New(zap.InfoLevel)
			x := &Xdperf{cfg: mixedConfig(), Logger: zap.New(core)}
			if err := x.prepareMixed(r); err != nil {
				t.Fatal(err)
			}
			g := x.mixed.groups[0]
			if g.gridIPs != 1 || g.portCount != 2 || g.flowCount != 2 || g.slots != 4 || g.reuse || x.mixed.connections != 2 || x.mixed.flows != 4 {
				t.Fatalf("group: %+v", g)
			}
			var want []observer.LoggedEntry
			if tt.warn {
				want = []observer.LoggedEntry{{
					Entry:   zapcore.Entry{Level: zap.WarnLevel, Message: "repeating TCP group stays in 1D mode because connections <= allocated ports; only the first slots source IPs are used"},
					Context: []zap.Field{zap.Int("group", 0), zap.Uint64("connections", 2), zap.Int("allocated_ports", 2), zap.Int("slots", 4)},
				}}
			}
			checkLogs(t, logs, want)
		})
	}
}

func checkLogs(t *testing.T, logs *observer.ObservedLogs, want []observer.LoggedEntry) {
	t.Helper()
	got := logs.AllUntimed()
	if len(got) != len(want) {
		t.Fatalf("got %d log entries, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Level != want[i].Level || got[i].Message != want[i].Message || !reflect.DeepEqual(got[i].Context, want[i].Context) {
			t.Fatalf("log %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

// TestPrepareMixedGrids pins how repeating groups with source-IP params
// become 2D grids and share the flow budget of 2097152 flows.
func TestPrepareMixedGrids(t *testing.T) {
	grid := func(start, count uint64, connections uint32) guest.PacketVariant {
		v := repeatingTCPVariant(connections, "1024")
		v.Base = tcpTestBase(false, 0)
		v.TCPFlow.Destination = ""
		v.Params = []guest.VariableParams{{ByteStart: 26, ByteSize: 4, ByteRange: guest.TemplateRange{Start: start, End: start + count - 1}, PatternType: guest.ValuePatternTypeSequential}}
		return v
	}
	oneD := func(flows int) guest.PacketVariant {
		v := guest.PacketVariant{Kind: "tcp_flow", Weight: 1, TCPFlow: &guest.TCPFlowVariant{Destination: "192.0.2.2:5201", Flows: make([]guest.TCPFlow, flows)}}
		for i := range v.TCPFlow.Flows {
			v.TCPFlow.Flows[i].Bytes = strconv.Itoa(i + 1)
		}
		return v
	}
	info := func(group int, ips, ports, flows uint32) observer.LoggedEntry {
		return observer.LoggedEntry{Entry: zapcore.Entry{Level: zap.InfoLevel, Message: "TCP 2D source-IP grid configured"},
			Context: []zap.Field{zap.Int("group", group), zap.Uint32("grid_ips", ips), zap.Uint32("grid_ports", ports), zap.Uint32("flows", flows)}}
	}
	type layout struct {
		portFirst                     uint16
		portCount, gridIPs, gridPorts uint32
		flowFirst, flowCount          uint32
		slotFirst, slots              uint32
		reuse                         bool
	}
	for _, tt := range []struct {
		name        string
		portBase    uint16
		variants    []guest.PacketVariant
		want        []layout
		connections int
		grid2D      bool
		logs        []observer.LoggedEntry
	}{
		// Two 2D groups share the flow budget left by a 1D group. Both ask for
		// more than half of it, so the first gets half and the second gets the
		// rest, capped at what it asked for. With port base 1 there are 65535
		// ports:
		//
		//	1D group C reserves 3968 ports and flows; A and B split the other
		//	61567 ports into 30784 and 30783. The flow budget left is
		//	2097152 - 3968 = 2093184, half of it is 1046592.
		//	A: 256 IPs x 30784 ports > 1046592, so A gets 1046592 / 256 = 4088
		//	ports per IP (1046528 flows). B: 34 IPs x 30783 = 1046622 > 1046592;
		//	the rest is 2093184 - 1046528 = 1046656 = 34 x 30784, capped at
		//	30783 ports per IP.
		{
			name:     "second grid capped at its demand",
			portBase: 1,
			variants: []guest.PacketVariant{grid(0xc0000201, 256, 0), grid(0xc0000401, 34, 0), oneD(3968)},
			want: []layout{
				{1, 4088, 256, 4088, 0, 1046528, 0, 1, true},
				{4089, 30783, 34, 30783, 1046528, 1046622, 1, 1, true},
				{34872, 3968, 1, 3968, 2093150, 3968, 2, 3968, false},
			},
			connections: 2097118,
			grid2D:      true,
			logs: []observer.LoggedEntry{
				info(0, 256, 4088, 1046528),
				{Entry: zapcore.Entry{Level: zap.WarnLevel, Message: "TCP 2D ports per source IP reduced to fit global flow cap"},
					Context: []zap.Field{zap.Int("group", 0), zap.Uint32("requested_ports", 30784), zap.Uint32("allocated_ports", 4088), zap.Int("max_flows", maxTCPFlows)}},
				info(1, 34, 30783, 1046622),
			},
		},
		// A grid whose demand equals the fair share settles in that pass, and
		// the larger grid before it settles in the next pass at its full
		// demand. With port base 1 there are 65535 ports:
		//
		//	1D group C reserves 1 port and flow; A and B split the other 65534
		//	ports into 32767 each. A wants ceil(1048576 / 256) = 4096 ports per
		//	IP (1048576 flows), B ceil(1048575 / 33) = 31775 (1048575 flows).
		//	The flow budget left is 2097152 - 1 = 2097151, half of it is
		//	1048575. B's demand equals that share, so B settles; the rest,
		//	1048576, is A's demand, so A settles in the second pass. Each group
		//	gets as many flows as connections, so neither reuses ports.
		{
			name:     "grid demand equal to the share",
			portBase: 1,
			variants: []guest.PacketVariant{grid(0xc0000201, 256, 1048576), grid(0xc0000401, 33, 1048575), oneD(1)},
			want: []layout{
				{1, 4096, 256, 4096, 0, 1048576, 0, 1, false},
				{4097, 31775, 33, 31775, 1048576, 1048575, 1, 1, false},
				{35872, 1, 1, 1, 2097151, 1, 2, 1, false},
			},
			connections: 2097152,
			grid2D:      true,
			logs:        []observer.LoggedEntry{info(0, 256, 4096, 1048576), info(1, 33, 31775, 1048575)},
		},
		// One source address gives no grid: the group stays 1D on all 8 ports
		// above port base 65528 and reuses them until the end of the run.
		{
			name:        "one source IP stays 1D",
			portBase:    65528,
			variants:    []guest.PacketVariant{grid(0xc0000201, 1, 0)},
			want:        []layout{{65528, 8, 1, 8, 0, 8, 0, 1, true}},
			connections: 8,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := mixedResponse()
			r.VariablePacketTemplate.TCPPortBase = tt.portBase
			r.VariablePacketTemplate.Variants = tt.variants
			cfg := mixedConfig()
			cfg.Count = 0
			cfg.Duration = time.Second
			cfg.TCPFlowReport = "flows.csv"
			core, logs := observer.New(zap.InfoLevel)
			x := &Xdperf{cfg: cfg, Logger: zap.New(core)}
			if err := x.prepareMixed(r); err != nil {
				t.Fatal(err)
			}
			var got []layout
			for _, g := range x.mixed.groups {
				got = append(got, layout{g.portFirst, g.portCount, g.gridIPs, g.gridPorts, g.flowFirst, g.flowCount, g.slotFirst, g.slots, g.reuse})
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("layout:\n got %+v\nwant %+v", got, tt.want)
			}
			slots, reuse := 0, false
			for i, g := range x.mixed.groups {
				slots += int(tt.want[i].slots)
				reuse = reuse || tt.want[i].reuse
				if g.gridIPs == 1 {
					if g.gridSrcIPs != nil {
						t.Fatalf("group %d: 1D group has grid source IPs", i)
					}
					continue
				}
				// The grid holds the param's addresses in order from its start.
				start := uint32(tt.variants[i].Params[0].ByteRange.Start)
				if len(g.gridSrcIPs) != int(g.gridIPs) {
					t.Fatalf("group %d: %d grid source IPs", i, len(g.gridSrcIPs))
				}
				for k, ip := range g.gridSrcIPs {
					if want := net.IP(binary.BigEndian.AppendUint32(nil, start+uint32(k))); !ip.Equal(want) {
						t.Fatalf("group %d source IP %d: %v, want %v", i, k, ip, want)
					}
				}
			}
			p := x.mixed
			if p.connections != tt.connections || p.flows != slots || p.reuse != reuse || p.features.FlowReport != reuse || p.features.Grid2DRX != tt.grid2D || !p.repeat {
				t.Fatalf("plan: %+v", p)
			}
			checkLogs(t, logs, tt.logs)
		})
	}
}

// A variant may hold 65536 flows. Port base 40000 leaves 25536 ports, so a
// group that repeats until the end of the run keeps 25536 slots.
func TestPrepareMixed65536Flows(t *testing.T) {
	v := repeatingTCPVariant(0)
	v.TCPFlow.Flows = make([]guest.TCPFlow, 65536)
	for i := range v.TCPFlow.Flows {
		v.TCPFlow.Flows[i].Bytes = "1"
	}
	r := mixedResponse()
	r.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
	cfg := mixedConfig()
	cfg.Count = 0
	cfg.Duration = time.Second
	x := &Xdperf{cfg: cfg, Logger: zap.NewNop()}
	if err := x.prepareMixed(r); err != nil {
		t.Fatal(err)
	}
	g := x.mixed.groups[0]
	if g.portFirst != 40000 || g.portCount != 25536 || g.flowCount != 25536 || g.slots != 25536 || !g.reuse || len(g.exchange) != 25536 {
		t.Fatalf("group: portFirst %d portCount %d flowCount %d slots %d reuse %v", g.portFirst, g.portCount, g.flowCount, g.slots, g.reuse)
	}
	if x.mixed.flows != 25536 || x.mixed.connections != 25536 || len(x.tcpVariantBytes) != 25536 || x.tcpVariantBytes[25535] != 1 {
		t.Fatalf("plan: flows %d connections %d targets %d", x.mixed.flows, x.mixed.connections, len(x.tcpVariantBytes))
	}
}

func TestMixedPortHandOff(t *testing.T) {
	warning := func(group int, connections uint64, tuples uint32, reuse uint64, idle, free int) observer.LoggedEntry {
		return observer.LoggedEntry{
			Entry: zapcore.Entry{Level: zap.WarnLevel, Message: "TCP flow cap leaves ports idle. Reusing a source IP and port pair requires waiting for port_reuse_delay_ms"},
			Context: []zap.Field{
				zap.Int("group", group), zap.Uint64("connections", connections),
				zap.Uint32("unique_tuples", tuples), zap.Uint64("reuse_attempts", reuse),
				zap.Int("idle_ports", idle), zap.Int("free_flows", free), zap.Int("max_flows", 2097152),
			},
		}
	}
	for _, tt := range []struct {
		name     string
		base     uint16
		variants []guest.PacketVariant
		ports    []uint32
		flows    []uint32
		idle     uint32
		warnings []observer.LoggedEntry
	}{
		// 100000 connections need 25000 ports across four addresses.
		{
			name: "finite grid", base: 10000,
			variants: []guest.PacketVariant{tcpGridVariant(4, 100000), repeatingTCPVariant(0, "1")},
			ports:    []uint32{25000, 30536}, flows: []uint32{100000, 30536},
		},
		// Of 20 ports, the grid needs ceil(9/4) = 3. Split the 17 left
		// between two repeating groups, giving the first the odd port.
		{
			name: "odd remainder", base: 65516,
			variants: []guest.PacketVariant{repeatingTCPVariant(0, "1"), tcpGridVariant(4, 9), repeatingTCPVariant(0, "1")},
			ports:    []uint32{9, 3, 8}, flows: []uint32{9, 12, 8},
		},
		{
			name: "finite recipient", base: 65516,
			variants: []guest.PacketVariant{tcpGridVariant(4, 9), repeatingTCPVariant(7, "1"), repeatingTCPVariant(0, "1")},
			ports:    []uint32{3, 7, 10}, flows: []uint32{12, 7, 10},
		},
		{
			name: "another grid", base: 65516,
			variants: []guest.PacketVariant{tcpGridVariant(4, 12), tcpGridVariant(2, 0)},
			ports:    []uint32{3, 17}, flows: []uint32{12, 34},
		},
		// The finite recipient only needs 30000 of the 55536 ports.
		{
			name: "flow cap and finite recipient", base: 10000,
			variants: []guest.PacketVariant{tcpGridVariant(256, 0), repeatingTCPVariant(30000, "1")},
			ports:    []uint32{8074, 30000}, flows: []uint32{2066944, 30000}, idle: 17462,
		},
		// The tcp_stream example splits 55536 ports in half. The first grid
		// keeps 4 * 27768 flows. The second fits (2097152 - 111072) / 256
		// whole ports, leaving 32 flows and 55536 - 27768 - 7758 idle ports.
		{
			name: "flow cap leaves ports idle", base: 10000,
			variants: []guest.PacketVariant{tcpGridVariant(4, 200000), tcpGridVariant(256, 0)},
			ports:    []uint32{27768, 7758}, flows: []uint32{111072, 1986048}, idle: 20010,
			warnings: []observer.LoggedEntry{warning(0, 200000, 111072, 88928, 20010, 32)},
		},
		{
			name: "1D takes all freed ports", base: 10000,
			variants: []guest.PacketVariant{tcpGridVariant(4, 200000), tcpGridVariant(256, 0), repeatingTCPVariant(0, "1")},
			ports:    []uint32{18512, 7788, 29236}, flows: []uint32{74048, 1993728, 29236},
		},
		{
			name: "both grids reuse tuples", base: 10000,
			variants: []guest.PacketVariant{tcpGridVariant(64, 1200000), tcpGridVariant(256, 3600000)},
			ports:    []uint32{16384, 4096}, flows: []uint32{1048576, 1048576}, idle: 35056,
			warnings: []observer.LoggedEntry{
				warning(0, 1200000, 1048576, 151424, 35056, 0),
				warning(1, 3600000, 1048576, 2551424, 35056, 0),
			},
		},
		{
			name: "finite grid needs no reuse", base: 10000,
			variants: []guest.PacketVariant{tcpGridVariant(4, 100000), tcpGridVariant(256, 0)},
			ports:    []uint32{25000, 7801}, flows: []uint32{100000, 1997056}, idle: 22735,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := mixedResponse()
			resp.VariablePacketTemplate.TCPPortBase = tt.base
			resp.VariablePacketTemplate.Variants = tt.variants
			core, logs := observer.New(zap.WarnLevel)
			x := &Xdperf{cfg: mixedConfig(), Logger: zap.New(core)}
			if err := x.prepareMixed(resp); err != nil {
				t.Fatal(err)
			}
			checkLogs(t, logs.FilterFieldKey("idle_ports"), tt.warnings)
			port, flow := uint32(tt.base), uint32(0)
			for i, g := range x.mixed.groups {
				if uint32(g.portFirst) != port || g.portCount != tt.ports[i] || g.flowFirst != flow {
					t.Fatalf("group %d starts at port %d, flow %d with %d ports, want %d, %d, %d", i, g.portFirst, g.flowFirst, g.portCount, port, flow, tt.ports[i])
				}
				if g.flowCount != tt.flows[i] {
					t.Fatalf("group %d: got %d flows, want %d", i, g.flowCount, tt.flows[i])
				}
				port += tt.ports[i]
				flow += tt.flows[i]
			}
			if got := 65536 - port; got != tt.idle {
				t.Fatalf("got %d idle ports, want %d", got, tt.idle)
			}
			if flow > 2097152 || port > 65536 || int(flow) != x.mixed.connections {
				t.Fatalf("end port %d, flows %d, plan %d", port, flow, x.mixed.connections)
			}
		})
	}
}

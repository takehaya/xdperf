package xdperf

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// Validate reports the first failed check in a fixed order, and every text is
// shown to the user. Each case breaks its own check and, where the fields
// allow it, later ones as well, so the expected text also pins which check
// runs first.
func TestConfigValidateErrorTexts(t *testing.T) {
	numCPU, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	sender := func() Config {
		return Config{Device: "eth0", Sender: true, PluginName: "p.go", Parallelism: 1}
	}
	server := func() Config {
		return Config{
			Device: "eth0", TCPServer: true, Receiver: true, TCPListen: ":5201",
			TCPMaxConns: 1024, TCPAckEvery: 2, TCPRTO: 200 * time.Millisecond,
		}
	}
	const (
		pollUse   = "--tcp-poll-interval is for sending TCP flow variants"
		pollRange = "--tcp-poll-interval must be at least 250µs per TX worker and at most 10ms"
	)
	type validateCase struct {
		name   string
		base   func() Config
		mutate func(*Config)
		want   string // "" = valid
	}
	cases := []validateCase{
		{"sender ok", sender, func(*Config) {}, ""},
		{"server ok", server, func(*Config) {}, ""},
		{"receive only ok", func() Config { return Config{Device: "eth0", Receiver: true} }, func(*Config) {}, ""},

		{"no device beats everything", sender, func(c *Config) {
			c.Device, c.Sender, c.RxDevice, c.XDPMode, c.OTLPEndpoint, c.PluginName = "", false, "eth1", "bogus", "h:1", ""
		}, "device is required"},
		{"rx-device without send", sender, func(c *Config) { c.Sender, c.RxDevice, c.XDPMode = false, "eth1", "bogus" },
			"--rx-device is only valid in client mode; use --device in server mode"},
		{"rx-device with send", sender, func(c *Config) { c.RxDevice = "eth1" }, ""},
		{"xdp mode before otlp", sender, func(c *Config) { c.XDPMode, c.OTLPEndpoint = "bogus", "h:1" },
			`invalid --xdp-mode "bogus" (must be auto, native, or generic)`},
		{"xdp mode in server mode", server, func(c *Config) { c.XDPMode = "offload" },
			`invalid --xdp-mode "offload" (must be auto, native, or generic)`},
		{"xdp mode native", sender, func(c *Config) { c.XDPMode = "native" }, ""},

		{"otlp interval zero", sender, func(c *Config) {
			c.OTLPEndpoint, c.OTLPAttributes, c.TCPFlowReport = "h:1", "bad", "f.csv"
			c.Sender = false
		},
			"--otlp-interval must be positive"},
		{"otlp interval negative", server, func(c *Config) { c.OTLPEndpoint, c.OTLPInterval = "h:1", -time.Second },
			"--otlp-interval must be positive"},
		{"otlp attributes", sender, func(c *Config) { c.OTLPEndpoint, c.OTLPInterval, c.OTLPAttributes = "h:1", time.Nanosecond, "a=1,bad" },
			`invalid --otlp-attributes: invalid attribute "bad": expected key=value`},
		{"otlp ok", sender, func(c *Config) { c.OTLPEndpoint, c.OTLPInterval, c.OTLPAttributes = "h:1", time.Nanosecond, "a=1" }, ""},
		{"otlp flags ignored without endpoint", sender, func(c *Config) { c.OTLPInterval, c.OTLPAttributes = -1, "bad" }, ""},

		{"flow report in server mode", server, func(c *Config) { c.TCPFlowReport, c.TCPPollInterval = "f.csv", time.Millisecond },
			"--tcp-flow-report requires TCP flow variants"},
		{"flow report without plugin", sender, func(c *Config) { c.TCPFlowReport, c.PluginName, c.TCPPollInterval = "f.csv", "", 1 },
			"--tcp-flow-report requires TCP flow variants"},
		{"flow report without send", func() Config { return Config{Device: "eth0", Receiver: true, PluginName: "p.go"} },
			func(c *Config) { c.TCPFlowReport = "f.csv" }, "--tcp-flow-report requires TCP flow variants"},
		{"flow report ok", sender, func(c *Config) { c.TCPFlowReport = "f.csv" }, ""},

		{"poll interval without send", sender, func(c *Config) { c.Sender, c.TCPPollInterval = false, time.Millisecond }, pollUse},
		{"poll interval without plugin", sender, func(c *Config) { c.PluginName, c.TCPPollInterval = "", 1 }, pollUse},
		{"poll interval with tcp-server", sender, func(c *Config) { c.TCPServer, c.TCPPollInterval, c.SwapResp = true, time.Millisecond, true }, pollUse},
		{"poll interval below minimum", sender, func(c *Config) { c.TCPPollInterval, c.Parallelism = tcpMinPollInterval-1, 0 }, pollRange},
		{"poll interval negative", sender, func(c *Config) { c.TCPPollInterval = -time.Millisecond }, pollRange},
		{"poll interval above maximum", sender, func(c *Config) { c.TCPPollInterval = tcpMaxPollInterval + 1 }, pollRange},
		{"poll interval at minimum", sender, func(c *Config) { c.TCPPollInterval = tcpMinPollInterval }, ""},
		{"poll interval at maximum", sender, func(c *Config) { c.TCPPollInterval = tcpMaxPollInterval }, ""},

		{"tcp-server checks before sender checks", server, func(c *Config) { c.SwapResp, c.Parallelism, c.Duration = true, 0, -1 },
			"--tcp-server cannot be combined with --swap-resp"},
		{"tcp-server with send set", server, func(c *Config) { c.Sender = true }, ""},
		{"tcp-server duration", server, func(c *Config) { c.Duration = -1 }, "duration must be non-negative"},
		{"close without respond", server, func(c *Config) { c.TCPCloseAfter = 1 }, "--tcp-close-after requires --tcp-respond"},
		{"file without respond", server, func(c *Config) { c.TCPRespondFile = "resp.bin" }, "--tcp-respond-file requires --tcp-respond"},
		{"response options", server, func(c *Config) {
			c.TCPRespond, c.TCPCloseAfter, c.TCPRespondFile = "64:256", 1, "resp.bin"
		}, ""},
		{"receive only skips sender checks", func() Config { return Config{Device: "eth0", Receiver: true} },
			func(c *Config) { c.Parallelism, c.Duration, c.Infinite, c.Count = -1, -1, true, 1 }, ""},

		{"plugin name with neither mode", func() Config { return Config{Device: "eth0"} }, func(c *Config) { c.Parallelism = 0 },
			"plugin name is required"},
		{"plugin name with send and receive", sender, func(c *Config) { c.Receiver, c.PluginName, c.Parallelism = true, "", 0 },
			"plugin name is required"},
		{"parallelism zero", sender, func(c *Config) { c.Parallelism, c.Duration = 0, -1 }, "parallelism must be positive"},
		{"parallelism negative", sender, func(c *Config) { c.Parallelism = -1 }, "parallelism must be positive"},
		{"parallelism above CPUs", sender, func(c *Config) { c.Parallelism, c.Duration = numCPU+1, -1 },
			fmt.Sprintf("parallelism (%d) exceeds available CPU cores (%d)", numCPU+1, numCPU)},
		{"parallelism at CPUs", sender, func(c *Config) { c.Parallelism = numCPU }, ""},
		{"duration negative", sender, func(c *Config) { c.Duration, c.Infinite, c.Sender = -1, true, false }, "duration must be non-negative"},
		{"infinite without send", func() Config { return Config{Device: "eth0", PluginName: "p", Parallelism: 1} },
			func(c *Config) { c.Infinite, c.Duration = true, time.Second }, "--infinite requires --send to be specified"},
		{"infinite with duration", sender, func(c *Config) { c.Infinite, c.Duration, c.Count, c.PluginName = true, time.Second, 1, "p" },
			"--infinite cannot be used with --duration"},
		{"infinite with count", sender, func(c *Config) { c.Infinite, c.Count = true, 5 }, ""},
		{"count and duration", sender, func(c *Config) { c.Count, c.Duration, c.PluginName = 1, time.Second, "p" },
			"cannot specify both --count and --duration"},
		{"duration only", sender, func(c *Config) { c.Duration = time.Second }, ""},
		{"plugin name without language", sender, func(c *Config) { c.PluginName = "p"; c.Count, c.Parallelism = 1, min(2, numCPU) },
			"invalid plugin name format, must be <name>.<lang>"},
		{"plugin name with two dots", sender, func(c *Config) { c.PluginName = "a.b.c" }, "invalid plugin name format, must be <name>.<lang>"},
		{"plugin name with language set", sender, func(c *Config) { c.PluginName, c.PluginLanguage = "p", "go" }, ""},
		{"count zero", sender, func(c *Config) { c.Parallelism = numCPU }, ""},
	}
	if numCPU >= 2 {
		cases = append(cases,
			validateCase{"count below parallelism", sender, func(c *Config) { c.Count, c.Parallelism = 1, 2 }, "count must be greater than or equal to parallelism"},
			validateCase{"count at parallelism", sender, func(c *Config) { c.Count, c.Parallelism = 2, 2 }, ""},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.base()
			tc.mutate(&c)
			before := c
			err := c.Validate()
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("Validate() = %q, want %q", got, tc.want)
			}
			wantWrap := tc.name == "otlp attributes"
			if gotWrap := errors.Unwrap(err) != nil; gotWrap != wantWrap {
				t.Fatalf("errors.Unwrap(%v) != nil is %v, want %v", err, gotWrap, wantWrap)
			}
			if !reflect.DeepEqual(c, before) {
				t.Fatalf("Validate changed the config:\n got %+v\nwant %+v", c, before)
			}
		})
	}
}

func TestConfigValidateResponderOnly(t *testing.T) {
	for _, tc := range []struct {
		flag string
		cfg  Config
	}{
		{"tcp-mss", Config{TCPMSS: 1448}},
		{"tcp-rto", Config{TCPRTO: 200 * time.Millisecond}},
		{"tcp-vlan-id", Config{TCPVlanID: 110}},
		{"tcp-vlan-pcp", Config{TCPVlanPCP: 3}},
		{"tcp-vlan-proto", Config{TCPVlanProto: "802.1q"}},
		{"tcp-tunnel", Config{TCPTunnel: true}},
		{"tcp-respond", Config{TCPRespond: "64:256"}},
		{"tcp-close-after", Config{TCPCloseAfter: 1}},
		{"tcp-respond-file", Config{TCPRespondFile: "resp.bin"}},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			for _, sender := range []bool{true, false} {
				c := tc.cfg
				c.Device, c.Sender, c.Receiver = "eth0", sender, !sender
				c.PluginName, c.Parallelism = "tcpflow.go", 1
				want := "--" + tc.flag + " requires --tcp-server"
				if err := c.Validate(); err == nil || err.Error() != want {
					t.Errorf("sender=%t: Validate() = %v, want %q", sender, err, want)
				}
			}
		})
	}
}

// Among reachable config errors, --otlp-attributes and --tcp-listen wrap
// their cause (the only other %w in Validate wraps ebpf.PossibleCPU).
func TestConfigValidateWrappedErrors(t *testing.T) {
	c := Config{Device: "eth0", Receiver: true, OTLPEndpoint: "h:1", OTLPInterval: time.Second, OTLPAttributes: "=v"}
	err := c.Validate()
	if err == nil || errors.Unwrap(err) == nil {
		t.Fatalf("Validate() = %v, want a wrapped error", err)
	}
	if got, want := errors.Unwrap(err).Error(), `invalid attribute "=v": expected key=value`; got != want {
		t.Fatalf("otlp-attributes cause = %q, want %q", got, want)
	}
	c = Config{Device: "eth0", TCPServer: true, Receiver: true, TCPListen: "x"}
	err = c.Validate()
	if err == nil || errors.Unwrap(err) == nil {
		t.Fatalf("tcp-server: Validate() = %v, want a wrapped --tcp-listen error", err)
	}
	if got, want := errors.Unwrap(err).Error(), "address x: missing port in address"; got != want {
		t.Fatalf("tcp-listen cause = %q, want %q", got, want)
	}
}

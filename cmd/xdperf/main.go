package main

import (
	"context"
	"fmt"
	"log"
	"math/bits"
	"os"
	"time"

	"github.com/kelseyhightower/envconfig"
	"github.com/takehaya/xdperf/pkg/probe"
	"github.com/takehaya/xdperf/pkg/xdperf"
	"github.com/urfave/cli"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
	builtBy = "unknown"
)

func main() {
	app := newApp(version)
	if err := app.Run(os.Args); err != nil {
		log.Fatalf("%+v", err)
	}
}

func newApp(version string) *cli.App {
	app := cli.NewApp()
	app.Name = "Xdperf"
	app.Version = fmt.Sprintf("%s, %s, %s, %s", version, commit, date, builtBy)

	app.Usage = "high performance XDP based network traffic generator tool"

	app.EnableBashCompletion = true

	// Common flags for the main run command
	runFlags := []cli.Flag{
		cli.StringFlag{
			Name:   "plugin, p",
			EnvVar: "XDPERF_PLUGIN",
			Value:  "simpleudp.tinygo",
			Usage:  "wasm pkt gen plugin file name",
		},
		cli.StringFlag{
			Name:   "plugin-language, L",
			EnvVar: "XDPERF_PLUGIN_LANGUAGE",
			Usage:  "wasm plugin language (go or tinygo etc...)",
		},
		cli.StringFlag{
			Name:   "plugin-path, P",
			EnvVar: "XDPERF_PLUGIN_PATH",
			Value:  "/usr/local/share/xdperf/plugins",
			Usage:  "plugin path, default is /usr/local/share/xdperf/plugins",
		},
		cli.StringFlag{
			Name:   "plugin-config, cfg",
			EnvVar: "XDPERF_PLUGIN_CONFIG",
			Usage:  "plugin configuration (JSON format)",
		},
		cli.StringFlag{
			Name:   "plugin-config-path, cfgpath",
			EnvVar: "XDPERF_PLUGIN_CONFIG_PATH",
			Usage:  "plugin configuration file path (JSON format)",
		},
		cli.BoolTFlag{
			Name:   "send, s",
			EnvVar: "XDPERF_SEND",
			Usage:  "run as send mode",
		},
		cli.BoolFlag{
			Name:   "recv, r",
			EnvVar: "XDPERF_RECV",
			Usage:  "run as receive mode",
		},
		cli.BoolFlag{
			Name:   "swap-resp, swap",
			EnvVar: "XDPERF_SWAP_RESP",
			Usage:  "swap response packets (for echo server)",
		},
		cli.StringFlag{
			Name:     "device, d",
			EnvVar:   "XDPERF_DEVICE",
			Required: true,
			Usage:    "network device name to send packets",
		},
		cli.StringFlag{
			Name:   "rx-device",
			EnvVar: "XDPERF_RX_DEVICE",
			Usage: "device to attach the receive/count XDP program in client mode " +
				"(implies --recv); defaults to --device",
		},
		cli.IntFlag{
			Name:   "parallelism, l",
			EnvVar: "XDPERF_PARALLELISM",
			Value:  1,
			Usage:  "number of parallel packet sending threads",
		},
		cli.StringFlag{
			Name:   "count, c",
			EnvVar: "XDPERF_COUNT",
			Usage: "TX worker frame limit (e.g., 100k, 1m); mixed TCP may finish earlier. " +
				"With --infinite, sets the packet pool size when packet variants are present (rejected for TCP-only sets). " +
				"Finite TCP-only sets may omit count and duration.",
		},
		cli.DurationFlag{
			Name:   "duration, t",
			EnvVar: "XDPERF_DURATION",
			Usage:  "duration to send traffic (e.g., 10s, 1m); with packet variants, --duration requires --pps",
		},
		cli.IntFlag{
			Name:   "debugmode, D",
			EnvVar: "XDPERF_DEBUGMODE",
			Value:  0,
			Usage:  "debug output (0: off, 1 or more: debug logs, and the verifier log if the base programs or the TCP responder fail to load)",
		},
		cli.StringFlag{
			Name:   "pps",
			EnvVar: "XDPERF_PPS",
			Usage:  "target packets per second (e.g., 100k, 1m). Empty for max speed",
		},
		cli.StringFlag{
			Name:   "summary-json",
			EnvVar: "XDPERF_SUMMARY_JSON",
			Usage:  "write final statistics as one JSON object to this file",
		},
		cli.BoolFlag{
			Name:   "show-nic-stats",
			EnvVar: "XDPERF_SHOW_NIC_STATS",
			Usage:  "show NIC-level statistics (may include other traffic on the same interface)",
		},
		cli.BoolFlag{
			Name:   "infinite",
			EnvVar: "XDPERF_INFINITE",
			Usage:  "enable infinite mode: send until interrupted (or all TCP flows complete), at maximum speed unless the plugin sets a schedule (drains TCP flows cleanly). Requires --send",
		},
		cli.IntFlag{
			Name:   "batch-size",
			EnvVar: "XDPERF_BATCH_SIZE",
			Value:  256,
			Usage:  "syscall batch size tuning (frames per bpf_prog_run in infinite/max-speed mode; 1 to disable batching, 256 is the kernel maximum; TCP runs with a cps target in every variant default to 8 on veth)",
		},
		cli.StringFlag{
			Name:   "wasm-cache-dir",
			EnvVar: "XDPERF_WASM_CACHE_DIR",
			Usage:  "directory for WASM compilation cache (default: ~/.cache/xdperf/wasm/)",
		},
		cli.StringFlag{
			Name:   "cpu-mode",
			EnvVar: "XDPERF_CPU_MODE",
			Value:  "auto",
			Usage:  "NUMA-aware CPU selection: auto, local, balanced, node:<N>, or CPU list (e.g., 0,2,4,6)",
		},
		cli.StringFlag{
			Name:   "xdp-mode",
			EnvVar: "XDPERF_XDP_MODE",
			Value:  "auto",
			Usage:  "XDP attach mode: auto (fall back to generic when native fails), native, or generic",
		},
		cli.StringFlag{
			Name:   "otlp-endpoint",
			EnvVar: "XDPERF_OTLP_ENDPOINT",
			Usage:  "OTLP gRPC endpoint (host:port, e.g., localhost:4317) to export metrics. Empty to disable",
		},
		cli.DurationFlag{
			Name:   "otlp-interval",
			EnvVar: "XDPERF_OTLP_INTERVAL",
			Value:  10 * time.Second,
			Usage:  "OTLP metrics export interval",
		},
		cli.BoolFlag{
			Name:   "otlp-insecure",
			EnvVar: "XDPERF_OTLP_INSECURE",
			Usage:  "use insecure (plaintext) gRPC connection for OTLP export",
		},
		cli.IntFlag{
			Name:   "tcp-mss",
			EnvVar: "XDPERF_TCP_MSS",
			Usage:  "TCP responder: payload bytes per segment (0 = MTU-sized default)",
		},
		cli.DurationFlag{
			Name:   "tcp-rto",
			EnvVar: "XDPERF_TCP_RTO",
			Value:  200 * time.Millisecond,
			Usage:  "TCP responder: retransmission timeout (also controls stale-flow retention)",
		},
		cli.IntFlag{
			Name:   "tcp-vlan-id",
			EnvVar: "XDPERF_TCP_VLAN_ID",
			Usage:  "TCP responder: match this outer VLAN ID on receive and restore it on replies to untagged frames (0: untagged only, or any VID with --tcp-tunnel)",
		},
		cli.IntFlag{
			Name:   "tcp-vlan-pcp",
			EnvVar: "XDPERF_TCP_VLAN_PCP",
			Usage:  "TCP responder: PCP for reply tags even to untagged frames (veth/rx offload; requires --tcp-vlan-id; 0..7)",
		},
		cli.StringFlag{
			Name:   "tcp-vlan-proto",
			EnvVar: "XDPERF_TCP_VLAN_PROTO",
			Value:  "802.1q",
			Usage:  "TCP responder: protocol for a stripped outer VLAN tag restored on replies (802.1q or 802.1ad)",
		},
		cli.StringFlag{
			Name:   "tcp-flow-report",
			EnvVar: "XDPERF_TCP_FLOW_REPORT",
			Usage:  "TCP stream or mixed variants: write each TCP flow's ledger (frames sent/received, data segments, retransmissions) to this CSV file (stream during port reuse, otherwise write at shutdown)",
		},
		cli.DurationFlag{
			Name:   "tcp-poll-interval",
			EnvVar: "XDPERF_TCP_POLL_INTERVAL",
			Usage:  "TCP flows with a cps target: sleep this long between TX runs to save CPU; every step of a connection may wait this long (250us per worker..10ms, 0 = poll continuously)",
		},
		cli.BoolFlag{
			Name:   "tcp-server",
			EnvVar: "XDPERF_TCP_SERVER",
			Usage:  "TCP responder mode: answer SYN/data/FIN on --tcp-listen from XDP (no kernel socket, data discarded). Implies --recv",
		},
		cli.StringFlag{
			Name:   "tcp-listen",
			EnvVar: "XDPERF_TCP_LISTEN",
			Value:  ":5201",
			Usage:  "TCP responder destination (inner with --tcp-tunnel) [ip]:<port|lo-hi>[,<port|lo-hi>...] (no ip = any IPv4, [::]:... = any IPv6)",
		},
		cli.IntFlag{
			Name:   "tcp-max-conns",
			EnvVar: "XDPERF_TCP_MAX_CONNS",
			Value:  262144,
			Usage:  "TCP responder flow table size (LRU)",
		},
		cli.DurationFlag{
			Name:   "tcp-sweep-after",
			EnvVar: "XDPERF_TCP_SWEEP_AFTER",
			Usage:  "TCP responder: retire half-open / half-closed flows idle this long (0 = max(65*tcp-rto, 2s))",
		},
		cli.IntFlag{
			Name:   "tcp-ack-every",
			EnvVar: "XDPERF_TCP_ACK_EVERY",
			Value:  1,
			Usage:  "TCP responder: ACK every N in-order data segments (PSH/FIN/out-of-order are always acked)",
		},
		cli.BoolFlag{
			Name:   "tcp-tunnel",
			EnvVar: "XDPERF_TCP_TUNNEL",
			Usage:  "TCP responder: accept and reply inside symmetric outer tunnels (QinQ, VXLAN, GENEVE, GTP-U, GRE v0 with optional symmetric key, IPIP/SIT, single-label MPLS)",
		},
		cli.StringFlag{
			Name:   "tcp-respond",
			EnvVar: "XDPERF_TCP_RESPOND",
			Usage:  "TCP responder: single-segment response mode Q:R (send R bytes after every Q request bytes, 1 <= R <= min(effective_mss-12, 2048))",
		},
		cli.IntFlag{
			Name:   "tcp-close-after",
			EnvVar: "XDPERF_TCP_CLOSE_AFTER",
			Usage:  "TCP responder: piggyback FIN on the N-th response (requires --tcp-respond)",
		},
		cli.StringFlag{
			Name:   "tcp-respond-file",
			EnvVar: "XDPERF_TCP_RESPOND_FILE",
			Usage:  "TCP responder: file containing exact R bytes to send as the response payload (requires --tcp-respond)",
		},
		cli.StringFlag{
			Name:   "otlp-attributes",
			EnvVar: "XDPERF_OTLP_ATTRIBUTES",
			Usage:  "additional OTLP resource attributes (key=value,key=value)",
		},
	}

	app.Commands = []cli.Command{
		{
			Name:    "run",
			Aliases: []string{"r"},
			Usage:   "Run the traffic generator (send or receive mode)",
			Flags:   runFlags,
			Action:  run,
		},
		{
			Name:    "probe",
			Aliases: []string{"p"},
			Usage:   "Probe XDP capabilities of a network device",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:     "device, d",
					EnvVar:   "XDPERF_DEVICE",
					Required: true,
					Usage:    "network device name to probe",
				},
				cli.BoolFlag{
					Name:   "json, j",
					EnvVar: "XDPERF_JSON",
					Usage:  "output results in JSON format",
				},
			},
			Action: probe.RunProbe,
		},
		checkCommand(),
	}

	return app
}

func parseTCPResponderOptions(ctx *cli.Context, c *xdperf.Config) error {
	if !c.TCPServer {
		// Check explicit flags before copying defaults such as the 200ms RTO.
		return c.CheckTCPResponderOnlyFlags(ctx.IsSet)
	}
	c.TCPMSS = ctx.Int("tcp-mss")
	c.TCPRTO = ctx.Duration("tcp-rto")
	c.TCPVlanID = ctx.Int("tcp-vlan-id")
	c.TCPVlanPCP = ctx.Int("tcp-vlan-pcp")
	c.TCPVlanProto = ctx.String("tcp-vlan-proto")
	if c.TCPVlanProto == "" {
		return fmt.Errorf("--tcp-vlan-proto must be 802.1q or 802.1ad")
	}
	c.TCPTunnel = ctx.Bool("tcp-tunnel")
	c.TCPRespond = ctx.String("tcp-respond")
	c.TCPCloseAfter = ctx.Int("tcp-close-after")
	c.TCPRespondFile = ctx.String("tcp-respond-file")
	return nil
}

func ParseArgs(ctx *cli.Context) (xdperf.Config, error) {
	var c xdperf.Config
	// Keep the existing logger-only environment settings. CLI flags resolve
	// their own environment variables so defaults cannot overwrite them.
	err := envconfig.Process("xdperf_loggerconfig", &c.LoggerConfig)
	if err != nil {
		return xdperf.Config{}, fmt.Errorf("config parsing failed: %w", err)
	}
	c.PluginName = ctx.String("plugin")
	c.PluginPath = ctx.String("plugin-path")
	c.PluginConfig = ctx.String("plugin-config")
	c.PluginConfigPath = ctx.String("plugin-config-path")
	c.Sender = ctx.Bool("send")
	c.Receiver = ctx.Bool("recv")
	c.Device = ctx.String("device")
	c.RxDevice = ctx.String("rx-device")
	c.Parallelism = ctx.Int("parallelism")
	c.Duration = ctx.Duration("duration")
	c.DebugMode = ctx.Int("debugmode")
	c.PluginLanguage = ctx.String("plugin-language")
	c.SwapResp = ctx.Bool("swap-resp")
	c.ShowNICStats = ctx.Bool("show-nic-stats")
	c.SummaryJSON = ctx.String("summary-json")
	c.Infinite = ctx.Bool("infinite")
	c.BatchSize = uint32(ctx.Int("batch-size"))
	c.BatchSizeSet = ctx.IsSet("batch-size")
	c.WasmCacheDir = ctx.String("wasm-cache-dir")
	c.CPUMode = ctx.String("cpu-mode")
	c.XDPMode = ctx.String("xdp-mode")
	c.OTLPEndpoint = ctx.String("otlp-endpoint")
	c.OTLPInterval = ctx.Duration("otlp-interval")
	c.OTLPInsecure = ctx.Bool("otlp-insecure")
	c.OTLPAttributes = ctx.String("otlp-attributes")
	c.Version = version
	c.TCPFlowReport = ctx.String("tcp-flow-report")
	c.TCPPollInterval = ctx.Duration("tcp-poll-interval")
	c.TCPServer = ctx.Bool("tcp-server")
	c.TCPListen = ctx.String("tcp-listen")
	c.TCPMaxConns = ctx.Int("tcp-max-conns")
	c.TCPAckEvery = ctx.Int("tcp-ack-every")
	c.TCPSweepAfter = ctx.Duration("tcp-sweep-after")

	// Parse count
	countStr := ctx.String("count")
	count, err := xdperf.ParseCount(countStr)
	if err != nil {
		return xdperf.Config{}, fmt.Errorf("invalid count value: %w", err)
	}
	c.Count = count

	// Parse PPS
	ppsStr := ctx.String("pps")
	pps, err := xdperf.ParsePPS(ppsStr)
	if err != nil {
		return xdperf.Config{}, fmt.Errorf("invalid PPS value: %w", err)
	}
	c.PPS = pps

	if c.DebugMode > 0 {
		// set verbose logging
		c.LoggerConfig.Verbose = 1
	}

	if err := parseTCPResponderOptions(ctx, &c); err != nil {
		return xdperf.Config{}, err
	}

	// Derive computed fields (e.g. PluginLanguage) before validating.
	c.Normalize()

	// Validate config
	if err := c.Validate(); err != nil {
		return xdperf.Config{}, fmt.Errorf("config validation failed: %w", err)
	}

	// Calculate the packet budget; TCP repetition ignores it once the plugin is known.
	// The responder does not use Count.
	tcpMode := c.TCPServer
	if c.Sender && !tcpMode && c.Duration > 0 && c.PPS > 0 {
		// Divide the full 128-bit product to floor the budget exactly, including
		// sub-second durations. Div64 requires hi < divisor for a uint64 result.
		hi, lo := bits.Mul64(c.PPS, uint64(c.Duration))
		c.CountFromDuration = true
		if hi >= uint64(time.Second) {
			c.DurationCountError = fmt.Errorf("calculated count exceeds uint64 range")
		} else {
			c.Count, _ = bits.Div64(hi, lo, uint64(time.Second))
			if c.Count == 0 {
				c.DurationCountError = fmt.Errorf("calculated count must be greater than zero; increase --pps or --duration")
			}
		}
	}

	// Explicit counts are checked by Config, once the plugin has returned
	// for infinite runs. Only a duration can introduce a new count here.
	if c.CountFromDuration && c.Count > 0 && c.Count < uint64(c.Parallelism) {
		c.DurationCountError = fmt.Errorf("calculated count (%d) must be greater than or equal to parallelism (%d)", c.Count, c.Parallelism)
	}

	// plugin config load
	if c.PluginConfig == "" && c.PluginConfigPath != "" {
		configData, err := os.ReadFile(c.PluginConfigPath)
		if err != nil {
			return xdperf.Config{}, fmt.Errorf("failed to read plugin config file: %w", err)
		}
		c.PluginConfig = string(configData)
	}
	return c, nil
}

func run(ctx *cli.Context) error {
	c, err := ParseArgs(ctx)
	if err != nil {
		return fmt.Errorf("argument parsing failed: %w", err)
	}
	xdp, err := xdperf.NewXdperf(c)
	if err != nil {
		return fmt.Errorf("xdperf initialization failed: %w", err)
	}
	defer xdp.Close()

	if c.Receiver && !c.Sender {
		err = xdp.StartServer(context.Background())
		if err != nil {
			return fmt.Errorf("xdperf server start failed: %w", err)
		}
		return nil
	}

	err = xdp.StartClient(context.Background())
	if err != nil {
		return fmt.Errorf("xdperf client start failed: %w", err)
	}
	return nil
}

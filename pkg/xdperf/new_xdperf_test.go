package xdperf

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"github.com/takehaya/xdperf/pkg/logger"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

const builtPlugins = "../../out/bin"

// vethPair creates an up veth pair named name and name+"p".
func vethPair(t *testing.T, name string) (dev, peer *net.Interface) {
	t.Helper()
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	var ends [2]*net.Interface
	for i, n := range []string{name, name + "p"} {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		if ends[i], err = net.InterfaceByName(n); err != nil {
			t.Fatal(err)
		}
	}
	return ends[0], ends[1]
}

// needCPUs skips the test unless this process may run on every CPU in cpus.
func needCPUs(t *testing.T, cpus ...int) {
	t.Helper()
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Fatal(err)
	}
	for _, cpu := range cpus {
		if !set.IsSet(cpu) {
			t.Skipf("needs CPU %d, which this process cannot use", cpu)
		}
	}
}

// bpfFDs counts the BPF maps, programs and links this process holds open.
func bpfFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && strings.HasPrefix(target, "anon_inode:") && strings.Contains(target, "bpf") {
			n++
		}
	}
	return n
}

type logLine map[string]any

// newXdperfLogged runs NewXdperf with JSON logs written to a file in place
// of stderr until the test ends, and returns a reader of that file.
func newXdperfLogged(t *testing.T, cfg Config) (*Xdperf, func() []logLine, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stderr.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	cfg.LoggerConfig = logger.Config{JSON: true}
	stderr := os.Stderr
	t.Cleanup(func() { os.Stderr = stderr })
	os.Stderr = f
	xd, err := NewXdperf(cfg)
	return xd, func() []logLine { return readLogLines(t, path) }, err
}

func readLogLines(t *testing.T, path string) []logLine {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []logLine
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		var l logLine
		if json.Unmarshal(s.Bytes(), &l) == nil {
			lines = append(lines, l)
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// messages lists the msg of each line. A plugin's own log line carries the
// plugin's text in its second msg key, which is the one decoded.
func messages(lines []logLine) []string {
	msgs := make([]string, len(lines))
	for i, l := range lines {
		msgs[i], _ = l["msg"].(string)
	}
	return msgs
}

// checkInOrder reports each wanted message that is missing or out of order.
func checkInOrder(t *testing.T, lines []logLine, want ...string) {
	t.Helper()
	msgs := messages(lines)
	at := 0
	for _, w := range want {
		i := slices.Index(msgs[at:], w)
		if i < 0 {
			t.Errorf("log %q missing or out of order in %q", w, msgs)
			return
		}
		at += i + 1
	}
}

func findLog(t *testing.T, lines []logLine, msg string) logLine {
	t.Helper()
	for _, l := range lines {
		if l["msg"] == msg {
			return l
		}
	}
	t.Fatalf("no log %q", msg)
	return nil
}

func checkFields(t *testing.T, l logLine, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if got := fmt.Sprint(l[k]); got != fmt.Sprint(v) {
			t.Errorf("log %q: %s = %s, want %v", l["msg"], k, got, v)
		}
	}
}

func checkMapSizes(t *testing.T, xd *Xdperf, want map[string]uint32) {
	t.Helper()
	maps := map[string]*ebpf.Map{
		"diff_map": xd.bpfobjs.DiffMap, "tcp_srv_flow_map": xd.bpfobjs.TcpSrvFlowMap,
		"tcp_flow_map": xd.bpfobjs.TcpFlowMap, "tcp_slot_map": xd.bpfobjs.TcpSlotMap,
		"tcp_src_ip_map": xd.bpfobjs.TcpSrcIpMap, "tcp_rx_ip_map": xd.bpfobjs.TcpRxIpMap,
		"tcp_flow_rb": xd.bpfobjs.TcpFlowRb,
	}
	for name, n := range want {
		if got := maps[name].MaxEntries(); got != n {
			t.Errorf("%s has %d entries, want %d", name, got, n)
		}
		if got := xd.bpfSpec.Maps[name].MaxEntries; got != n {
			t.Errorf("spec: %s has %d entries, want %d", name, got, n)
		}
	}
}

func swapResp(t *testing.T, xd *Xdperf) uint32 {
	t.Helper()
	var v uint32
	if err := xd.bpfobjs.SwapResp.Get(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func needPlugin(t *testing.T, name string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(builtPlugins, name+".wasm")); err != nil {
		t.Skipf("%s.wasm not built (run make build-plugins): %v", name, err)
	}
}

func vxlanPluginConfig() string {
	return `{"src_mac":"02:00:00:00:00:01","dst_mac":"02:00:00:00:00:02","src_ip":"10.0.0.1","dst_ip":"10.0.0.2",` +
		`"inner_src_ip":"172.16.0.1","inner_dst_ip":"172.16.0.2","inner_flows":4}`
}

// A failed load still returns the caller's list with the manager's close
// appended. This needs no root and no built plugin.
func TestStartPluginFailedLoadKeepsClose(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	in := []CancelFunc{func(context.Context) error { calls++; return nil }}
	pm, out, err := startPlugin(Config{PluginPath: dir, PluginName: "missing", WasmCacheDir: filepath.Join(dir, "wasm")}, zap.NewNop(), in)
	if pm != nil {
		t.Error("got a plugin manager with the error")
	}
	if want := fmt.Sprintf("failed load plugin: failed to read plugin file: open %s/missing.wasm: no such file or directory", dir); err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
	if len(out) != len(in)+1 {
		t.Fatalf("cleanup list has %d entries, want %d with the manager's close", len(out), len(in)+1)
	}
	for i, fn := range out {
		if err := fn(context.Background()); err != nil {
			t.Errorf("cleanup %d: %v", i, err)
		}
	}
	if calls != 1 {
		t.Errorf("the caller's cleanup ran %d times, want 1", calls)
	}
}

// Each case returns before the BPF objects are loaded.
func TestNewXdperfErrorsBeforeLoad(t *testing.T) {
	dev, _ := vethPair(t, fmt.Sprintf("xdpn%d", os.Getpid()))
	emptyDir := t.TempDir()
	for _, tt := range []struct {
		name     string
		cfg      Config
		plugin   string
		want     string
		wantLogs []string
		noLogs   []string
	}{
		{name: "no device", cfg: Config{}, want: "device is required"},
		{
			name: "missing device", cfg: Config{Device: "xdpnx0"},
			want: "failed get device xdpnx0: route ip+net: no such network interface",
		},
		{
			name: "loopback sender", plugin: "vxlan.c",
			cfg:  Config{Sender: true, Device: "lo", Count: 10, Parallelism: 1, PluginPath: builtPlugins, PluginName: "vxlan.c", PluginLanguage: "c", PluginConfig: vxlanPluginConfig()},
			want: "device lo does not support native XDP / ndo_xdp_xmit required for live-frame TX",
		},
		{
			name:   "plugin file missing",
			cfg:    Config{Sender: true, Device: dev.Name, PluginPath: emptyDir, PluginName: "simpleudp.go", PluginLanguage: "go"},
			want:   fmt.Sprintf("failed load plugin: failed to read plugin file: open %s/simpleudp.go.wasm: no such file or directory", emptyDir),
			noLogs: []string{"xdperf wasm plugin loader initialized"},
		},
		{
			// The plugin loads and initializes; callPlugin then rejects the config.
			name:   "plugin config not an object",
			cfg:    Config{Sender: true, Device: dev.Name, PluginPath: builtPlugins, PluginName: "vxlan.c", PluginLanguage: "c", PluginConfig: "[1]"},
			plugin: "vxlan.c",
			want:   "failed to unmarshal plugin config: json: cannot unmarshal array into Go value of type map[string]interface {}",
			wantLogs: []string{
				"xdperf wasm plugin loader initialized", "testing simple plugin communication", "vxlan.c plugin initialized",
				"plugin initialized successfully", "failed to unmarshal plugin config",
			},
			noLogs: []string{"calculated diff_map size"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.plugin != "" {
				needPlugin(t, tt.plugin)
			}
			tt.cfg.WasmCacheDir = filepath.Join(t.TempDir(), "wasm")
			before := bpfFDs(t)
			xd, logs, err := newXdperfLogged(t, tt.cfg)
			if xd != nil {
				xd.Close()
				t.Fatal("got an Xdperf with the error")
			}
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			lines := logs()
			checkInOrder(t, lines, tt.wantLogs...)
			for _, m := range tt.noLogs {
				if slices.Contains(messages(lines), m) {
					t.Errorf("unexpected log %q", m)
				}
			}
			if after := bpfFDs(t); after != before {
				t.Errorf("BPF file descriptors: %d before, %d after the error", before, after)
			}
		})
	}
}

func TestNewXdperfReceiver(t *testing.T) {
	needCPUs(t, 0, 1)
	dev, peer := vethPair(t, fmt.Sprintf("xdpn%d", os.Getpid()))
	before := bpfFDs(t)
	// Only streaming reports need the large ring buffer; TCPServer sizes
	// the responder's flow table and loads its program; swap_resp needs both
	// Receiver and SwapResp. The CPU list overrides Parallelism.
	xd, logs, err := newXdperfLogged(t, Config{
		Receiver: true, SwapResp: true, TCPServer: true, TCPMaxConns: 64, TCPFlowReport: "flows.csv",
		Device: dev.Name, RxDevice: peer.Name, Parallelism: 1, CPUMode: "0,1",
	})
	if err != nil {
		t.Fatal(err)
	}
	closeXd := sync.OnceFunc(xd.Close)
	t.Cleanup(closeXd)
	checkMapSizes(t, xd, map[string]uint32{
		"diff_map": 1, "tcp_srv_flow_map": 64, "tcp_flow_map": 1, "tcp_slot_map": 1,
		"tcp_src_ip_map": 1, "tcp_rx_ip_map": 1, "tcp_flow_rb": 65536,
	})
	if v := swapResp(t, xd); v != 1 {
		t.Errorf("swap_resp = %d, want 1", v)
	}
	if xd.bpfobjs.XdpRxTcpServer == nil {
		t.Error("xdp_rx_tcp_server is not loaded")
	}
	if xd.PluginManager != nil || xd.pluginResponse != nil {
		t.Error("a receiver started a plugin")
	}
	if xd.Device.Name != dev.Name || xd.RxDevice.Name != peer.Name {
		t.Errorf("devices = %s, %s, want %s, %s", xd.Device.Name, xd.RxDevice.Name, dev.Name, peer.Name)
	}
	if !slices.Equal(xd.cpus, []int{0, 1}) || xd.cfg.Parallelism != 2 {
		t.Errorf("cpus = %v, parallelism %d, want [0 1] and 2", xd.cpus, xd.cfg.Parallelism)
	}
	lines := logs()
	checkInOrder(t, lines, "calculated diff_map size", "xdperf xdp code loader initialized", "CPU selection")
	checkFields(t, findLog(t, lines, "calculated diff_map size"), map[string]any{"diff_map_size": 1, "max_diff_entries": coreelf.MaxDiffEntries})
	checkFields(t, findLog(t, lines, "CPU selection"), map[string]any{"mode": "0,1", "selected_cpus": "[0 1]", "parallelism": 2})
	closeXd()
	if after := bpfFDs(t); after != before {
		t.Errorf("BPF file descriptors: %d before, %d after Close", before, after)
	}
}

func TestNewXdperfSender(t *testing.T) {
	needPlugin(t, "vxlan.c")
	dev, _ := vethPair(t, fmt.Sprintf("xdpn%d", os.Getpid()))
	cache := filepath.Join(t.TempDir(), "wasm")
	before := bpfFDs(t)
	xd, logs, err := newXdperfLogged(t, Config{
		Sender: true, SwapResp: true, TCPMaxConns: 64, TCPFlowReport: "flows.csv",
		Device: dev.Name, Count: 1000, Parallelism: 1,
		PluginPath: builtPlugins, PluginName: "vxlan.c", PluginLanguage: "c",
		PluginConfig: vxlanPluginConfig(), WasmCacheDir: cache,
	})
	if err != nil {
		t.Fatal(err)
	}
	closeXd := sync.OnceFunc(xd.Close)
	t.Cleanup(closeXd)
	// One worker gets all 1000 packets, plus the spare entry.
	checkMapSizes(t, xd, map[string]uint32{
		"diff_map": 1001, "tcp_srv_flow_map": 1, "tcp_flow_map": 1, "tcp_slot_map": 1,
		"tcp_src_ip_map": 1, "tcp_rx_ip_map": 1, "tcp_flow_rb": 65536,
	})
	if v := swapResp(t, xd); v != 0 {
		t.Errorf("swap_resp = %d without Receiver, want 0", v)
	}
	if xd.bpfobjs.XdpRxTcpServer != nil {
		t.Error("xdp_rx_tcp_server is loaded without TCPServer")
	}
	if xd.PluginManager == nil || xd.pluginResponse == nil || xd.pluginResponse.TemplateType != guest.GeneratorTemplateTypeVariable {
		t.Errorf("plugin manager %v, response %+v", xd.PluginManager, xd.pluginResponse)
	}
	if xd.RxDevice.Index != dev.Index || !slices.Equal(xd.cpus, []int{0}) || xd.cfg.Parallelism != 1 {
		t.Errorf("rx device %s, cpus %v, parallelism %d", xd.RxDevice.Name, xd.cpus, xd.cfg.Parallelism)
	}
	if entries, err := os.ReadDir(cache); err != nil || len(entries) == 0 {
		t.Errorf("WASM cache %s is empty (%v)", cache, err)
	}
	lines := logs()
	checkInOrder(t, lines,
		"xdperf wasm plugin loader initialized", "testing simple plugin communication", "after GenerateTemplate success",
		"calculated diff_map size", "xdperf xdp code loader initialized", "CPU selection")
	checkFields(t, findLog(t, lines, "calculated diff_map size"), map[string]any{"diff_map_size": 1001, "max_diff_entries": coreelf.MaxDiffEntries})
	checkFields(t, findLog(t, lines, "CPU selection"), map[string]any{"mode": "", "selected_cpus": "[0]", "parallelism": 1})
	closeXd()
	if after := bpfFDs(t); after != before {
		t.Errorf("BPF file descriptors: %d before, %d after Close", before, after)
	}
}

func TestNewXdperfErrorAfterLoad(t *testing.T) {
	dev, _ := vethPair(t, fmt.Sprintf("xdpn%d", os.Getpid()))
	before := bpfFDs(t)
	xd, logs, err := newXdperfLogged(t, Config{Receiver: true, Device: dev.Name, RxDevice: "xdpnx1", Parallelism: 1})
	if xd != nil {
		xd.Close()
		t.Fatal("got an Xdperf with the error")
	}
	if want := "failed get rx device xdpnx1: route ip+net: no such network interface"; err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
	checkInOrder(t, logs(), "calculated diff_map size", "xdperf xdp code loader initialized")
	if after := bpfFDs(t); after != before {
		t.Errorf("BPF file descriptors: %d before, %d after the error", before, after)
	}
}

// Loopback cannot send live frames. Invalid bounds must fail even before
// that probe, which may itself require BPF privileges.
func TestNewXdperfInfiniteBeforeProbe(t *testing.T) {
	needPlugin(t, "vxlan.c")
	cfg := Config{
		Sender: true, Device: "lo", Infinite: true, Parallelism: 1,
		PluginPath: builtPlugins, PluginName: "vxlan.c", PluginLanguage: "c",
		PluginConfig: vxlanPluginConfig(), WasmCacheDir: t.TempDir(),
	}
	xd, logs, err := newXdperfLogged(t, cfg)
	if xd != nil {
		xd.Close()
		t.Fatal("unexpected client")
	}
	if err == nil || err.Error() != "--infinite requires --count to be specified (used as packet pool size)" {
		t.Fatalf("got %v", err)
	}
	lines := logs()
	checkInOrder(t, lines, "after GenerateTemplate success")
	if slices.Contains(messages(lines), "calculated diff_map size") {
		t.Fatal("reached BPF loading with invalid bounds")
	}
}

package xdperf

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/takehaya/xdperf/pkg/probe"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// noSuchLink is a device name that does not exist, so resolveTCPListen skips
// the listen-address check and its results depend on the flags only.
const noSuchLink = "xdpf-nolink0"

type resolvedListen struct {
	l    *tcpListen
	err  string
	logs []observer.LoggedEntry
}

func resolveListenForTest(t *testing.T, dev string, mtu int, cfg Config) resolvedListen {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	x := &Xdperf{cfg: cfg, Device: &net.Interface{Name: dev, MTU: mtu}, Logger: zap.New(core)}
	l, err := x.resolveTCPListen()
	r := resolvedListen{l: l, logs: logs.AllUntimed()}
	if err != nil {
		r.err = err.Error()
		if l != nil {
			t.Fatalf("error %v with a non-nil result %+v", err, l)
		}
	}
	return r
}

func listenPorts(ports ...int) [2048]uint32 {
	var b [2048]uint32
	for _, p := range ports {
		b[p>>5] |= 1 << (p & 31)
	}
	return b
}

func mssWarnEntry(mss, mtu int) observer.LoggedEntry {
	return observer.LoggedEntry{
		Entry: zapcore.Entry{
			Level:   zapcore.WarnLevel,
			Message: "advertised MSS exceeds what the device MTU can receive",
		},
		Context: []zapcore.Field{
			zap.Int("mss", mss),
			zap.Int("mtu", mtu),
		},
	}
}

func addrWarnEntry(ip, dev string) observer.LoggedEntry {
	return observer.LoggedEntry{
		Entry: zapcore.Entry{
			Level:   zapcore.WarnLevel,
			Message: "listen address is not configured on the device; ARP/NDP for it will go unanswered",
		},
		Context: []zapcore.Field{
			zap.String("ip", ip),
			zap.String("device", dev),
		},
	}
}

func TestResolveTCPListenMSSAndAddress(t *testing.T) {
	v4 := net.IPv4(192, 0, 2, 1).To4()
	any4 := net.IPv4zero.To4()
	v6 := net.ParseIP("2001:db8::1")
	any6 := net.IPv6unspecified
	cases := []struct {
		name  string
		mtu   int
		cfg   Config
		want  *tcpListen
		err   string
		warns []observer.LoggedEntry
	}{
		{"v4 default", 1500, Config{TCPListen: "192.0.2.1:80"},
			&tcpListen{ipVersion: 4, ip: v4, ports: listenPorts(80), portCount: 1, spec: "192.0.2.1:80", mss: 1448}, "", nil},
		{"v4 any default", 1500, Config{TCPListen: ":80,443,1000-1003"},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80, 443, 1000, 1001, 1002, 1003), portCount: 6, spec: ":80,443,1000-1003", mss: 1448}, "", nil},
		{"v6 default", 1500, Config{TCPListen: "[2001:db8::1]:80"},
			&tcpListen{ipVersion: 6, ip: v6, ports: listenPorts(80), portCount: 1, spec: "[2001:db8::1]:80", mss: 1428}, "", nil},
		{"v6 any default", 1500, Config{TCPListen: "[::]:80"},
			&tcpListen{ipVersion: 6, ip: any6, any: true, ports: listenPorts(80), portCount: 1, spec: "[::]:80", mss: 1428}, "", nil},
		{"v4-mapped v6 is v4", 1500, Config{TCPListen: "[::ffff:192.0.2.1]:80"},
			&tcpListen{ipVersion: 4, ip: v4, ports: listenPorts(80), portCount: 1, spec: "[::ffff:192.0.2.1]:80", mss: 1448}, "", nil},
		{"v4 default with VLAN", 1500, Config{TCPListen: "192.0.2.1:80", TCPVlanID: 5},
			&tcpListen{ipVersion: 4, ip: v4, ports: listenPorts(80), portCount: 1, spec: "192.0.2.1:80", mss: 1444}, "", nil},
		{"v6 default with VLAN", 1500, Config{TCPListen: "[::]:80", TCPVlanID: 4094},
			&tcpListen{ipVersion: 6, ip: any6, any: true, ports: listenPorts(80), portCount: 1, spec: "[::]:80", mss: 1424}, "", nil},
		{"v4 default at the MTU limit", 1488, Config{TCPListen: ":80"},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1448}, "", nil},
		{"v4 default capped by MTU", 1487, Config{TCPListen: ":80"},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1447}, "", nil},
		{"v6 default capped by MTU", 1400, Config{TCPListen: "[::]:80"},
			&tcpListen{ipVersion: 6, ip: any6, any: true, ports: listenPorts(80), portCount: 1, spec: "[::]:80", mss: 1340}, "", nil},
		{"VLAN default capped by MTU", 1400, Config{TCPListen: ":80", TCPVlanID: 5},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1360}, "", nil},
		{"v4 default smallest MTU", 41, Config{TCPListen: ":80"},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1}, "", nil},
		{"v4 default MTU too small", 40, Config{TCPListen: ":80"}, nil, "device MTU 40 too small for TCP", nil},
		{"v6 default MTU too small", 60, Config{TCPListen: "[::]:80"}, nil, "device MTU 60 too small for TCP", nil},
		{"v6 default smallest MTU", 61, Config{TCPListen: "[::]:80"},
			&tcpListen{ipVersion: 6, ip: any6, any: true, ports: listenPorts(80), portCount: 1, spec: "[::]:80", mss: 1}, "", nil},
		{"explicit MSS", 1500, Config{TCPListen: ":80", TCPMSS: 1000, TCPVlanID: 5},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1000}, "", nil},
		{"explicit MSS at the MTU limit", 1500, Config{TCPListen: ":80", TCPMSS: 1460},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1460}, "", nil},
		{"explicit MSS over the MTU limit warns", 1500, Config{TCPListen: ":80", TCPMSS: 1461},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1461}, "",
			[]observer.LoggedEntry{mssWarnEntry(1461, 1500)}},
		{"explicit v6 MSS over the MTU limit warns", 1500, Config{TCPListen: "[::]:80", TCPMSS: 1441},
			&tcpListen{ipVersion: 6, ip: any6, any: true, ports: listenPorts(80), portCount: 1, spec: "[::]:80", mss: 1441}, "",
			[]observer.LoggedEntry{mssWarnEntry(1441, 1500)}},
		{"explicit MSS on a tiny MTU warns and passes", 40, Config{TCPListen: ":80", TCPMSS: 64},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 64}, "",
			[]observer.LoggedEntry{mssWarnEntry(64, 40)}},
		// unreachable: Validate rejects --tcp-mss outside 0 or 64..65535; pins resolveTCPListen as it is.
		{"explicit MSS truncated to 16 bits", 70000, Config{TCPListen: ":80", TCPMSS: 65537},
			&tcpListen{ipVersion: 4, ip: any4, any: true, ports: listenPorts(80), portCount: 1, spec: ":80", mss: 1}, "", nil},
		{"negative MSS", 1500, Config{TCPListen: ":80", TCPMSS: -1}, nil, "device MTU 1500 too small for TCP", nil},
		{"bad listen spec", 1500, Config{TCPListen: "80"}, nil, "address 80: missing port in address", nil},
		{"port zero", 1500, Config{TCPListen: ":0"}, nil, `port must be in 1..65535: "0"`, nil},
		{"spec error before MTU error", 0, Config{TCPListen: "x:80"}, nil, `not an IP address: "x"`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := resolveListenForTest(t, noSuchLink, tc.mtu, tc.cfg)
			if r.err != tc.err {
				t.Fatalf("error = %q, want %q", r.err, tc.err)
			}
			if !reflect.DeepEqual(r.l, tc.want) {
				t.Fatalf("result = %+v\nwant %+v", r.l, tc.want)
			}
			if len(r.logs) != len(tc.warns) || (len(tc.warns) > 0 && !reflect.DeepEqual(r.logs, tc.warns)) {
				t.Fatalf("logs = %+v, want %+v", r.logs, tc.warns)
			}
		})
	}
}

func TestTCPListenTunnelMSSWarning(t *testing.T) {
	r := resolveListenForTest(t, noSuchLink, 1500, Config{TCPListen: ":80", TCPMSS: 1500, TCPTunnel: true})
	if r.err != "" || len(r.logs) != 1 || !strings.Contains(r.logs[0].Message, "clamp") {
		t.Fatalf("resolve: %s, want a tunnel MSS clamp warning, got %+v", r.err, r.logs)
	}
}

// The listen address should be on the device, or with --tcp-vlan-id on a
// VLAN sub-interface of it, so that the kernel answers ARP/NDP for it.
// Otherwise resolveTCPListen warns and still succeeds.
func TestResolveTCPListenAddressWarning(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create links in a network namespace")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	defer func() {
		if err := netns.Set(original); err != nil {
			t.Fatal(err)
		}
	}()
	setupListenTopology(t)

	// An inner address can belong to a tenant on a different link.
	tunnel := resolveListenForTest(t, "tl0", 1500, Config{TCPListen: "192.0.2.9:80", TCPTunnel: true})
	if tunnel.err != "" || len(tunnel.logs) != 1 || !strings.Contains(tunnel.logs[0].Message, "inner") {
		t.Fatalf("resolve: %s, want an inner address warning, got %+v", tunnel.err, tunnel.logs)
	}

	cases := []struct {
		dev     string
		listen  string
		vlan    int
		mtu     int // 0 defaults to 1500
		mss     int
		warnMSS bool
		warnIP  string
		wantErr string
	}{
		{dev: "tl0", listen: "192.0.2.1:80"},
		{dev: "tl0", listen: "192.0.2.1:80", vlan: 7},
		{dev: "tl0", listen: "192.0.2.9:80", warnIP: "192.0.2.9"},
		{dev: "tl0", listen: "[2001:db8::1]:80"},
		{dev: "tl0", listen: "[2001:db8::9]:80", warnIP: "2001:db8::9"},
		{dev: "tl0", listen: "[::ffff:192.0.2.1]:80"},
		{dev: "tl0", listen: "198.51.100.1:80", warnIP: "198.51.100.1"}, // on the VLAN, but no --tcp-vlan-id
		{dev: "tl0", listen: "198.51.100.1:80", vlan: 7},                // 802.1Q VLAN 7 of tl0
		{dev: "tl0", listen: "203.0.113.1:80", vlan: 7},                 // 802.1ad VLAN 7 of tl0
		{dev: "tl0", listen: "[2001:db8:7::1]:80", vlan: 7},
		{dev: "tl0", listen: "198.18.0.1:80", vlan: 7, warnIP: "198.18.0.1"}, // VLAN 8 of tl0
		{dev: "tl0", listen: "198.18.0.1:80", vlan: 8},
		{dev: "tl0", listen: "198.18.2.1:80", vlan: 7, warnIP: "198.18.2.1"}, // VLAN 7 of other0
		{dev: "tl0", listen: "198.18.1.1:80", vlan: 7, warnIP: "198.18.1.1"}, // other0 itself
		{dev: "other0", listen: "198.18.2.1:80", vlan: 7},
		{dev: "other0", listen: "198.51.100.1:80", vlan: 7, warnIP: "198.51.100.1"},
		{dev: "tl0", listen: ":80"},              // any address: not checked
		{dev: "tl0", listen: "[::]:80", vlan: 7}, // any address: not checked
		{dev: noSuchLink, listen: "192.0.2.9:80", vlan: 7},
		{dev: "tl0", listen: "192.0.2.9:80", mss: 1461, warnMSS: true, warnIP: "192.0.2.9"},
		{dev: "tl0", listen: "192.0.2.9:80", mtu: 40, wantErr: "device MTU 40 too small for TCP"},
	}
	// No subtests: netlink calls must stay on this thread, in the namespace.
	for _, tc := range cases {
		mtu := tc.mtu
		if mtu == 0 {
			mtu = 1500
		}
		name := fmt.Sprintf("%s/%s/vlan%d/mtu%d/mss%d", tc.dev, tc.listen, tc.vlan, mtu, tc.mss)
		r := resolveListenForTest(t, tc.dev, mtu, Config{TCPListen: tc.listen, TCPVlanID: tc.vlan, TCPMSS: tc.mss})
		if r.err != tc.wantErr {
			t.Fatalf("%s: error = %q, want %q", name, r.err, tc.wantErr)
		}
		var want []observer.LoggedEntry
		if tc.warnMSS {
			want = append(want, mssWarnEntry(tc.mss, mtu))
		}
		if tc.warnIP != "" {
			want = append(want, addrWarnEntry(tc.warnIP, tc.dev))
		}
		if len(r.logs) != len(want) || (len(want) > 0 && !reflect.DeepEqual(r.logs, want)) {
			t.Errorf("%s: logs = %+v, want %+v", name, r.logs, want)
		}
	}
}

// setupListenTopology creates, in the current network namespace:
//
//	tl0          192.0.2.1/24, 2001:db8::1/64
//	tl0.7  (1Q)  198.51.100.1/24, 2001:db8:7::1/64
//	tl0.7a (1ad) 203.0.113.1/24
//	tl0.8  (1Q)  198.18.0.1/24
//	other0       198.18.1.1/24
//	other0.7     198.18.2.1/24
func setupListenTopology(t *testing.T) {
	t.Helper()
	add := func(l netlink.Link, addrs ...string) {
		t.Helper()
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatalf("add %s: %v", l.Attrs().Name, err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		for _, s := range addrs {
			a, err := netlink.ParseAddr(s)
			if err != nil {
				t.Fatal(err)
			}
			a.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(l, a); err != nil {
				t.Fatalf("addr %s on %s: %v", s, l.Attrs().Name, err)
			}
		}
	}
	tl0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tl0"}}
	add(tl0, "192.0.2.1/24", "2001:db8::1/64")
	other0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "other0"}}
	add(other0, "198.18.1.1/24")
	vlan := func(name string, parent netlink.Link, id int, proto netlink.VlanProtocol) *netlink.Vlan {
		return &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: parent.Attrs().Index}, VlanId: id, VlanProtocol: proto}
	}
	add(vlan("tl0.7", tl0, 7, netlink.VLAN_PROTOCOL_8021Q), "198.51.100.1/24", "2001:db8:7::1/64")
	add(vlan("tl0.7a", tl0, 7, netlink.VLAN_PROTOCOL_8021AD), "203.0.113.1/24")
	add(vlan("tl0.8", tl0, 8, netlink.VLAN_PROTOCOL_8021Q), "198.18.0.1/24")
	add(vlan("other0.7", other0, 7, netlink.VLAN_PROTOCOL_8021Q), "198.18.2.1/24")
}

func TestResolveTCPServerRespond(t *testing.T) {
	dir := t.TempDir()
	validPayload := []byte("HTTP/1.0 200 OK\r\nContent-Length: 18\r\n\r\nhello from xdperf\n")
	validFile := filepath.Join(dir, "valid.bin")
	if err := os.WriteFile(validFile, validPayload, 0600); err != nil {
		t.Fatal(err)
	}
	shortFile := filepath.Join(dir, "short.bin")
	if err := os.WriteFile(shortFile, validPayload[:len(validPayload)-1], 0600); err != nil {
		t.Fatal(err)
	}
	longFile := filepath.Join(dir, "long.bin")
	if err := os.WriteFile(longFile, append(append([]byte(nil), validPayload...), '!'), 0600); err != nil {
		t.Fatal(err)
	}
	missingFile := filepath.Join(dir, "missing.bin")

	cases := []struct {
		name        string
		mtu         int
		cfg         Config
		wantErrSub  string
		wantQ       uint32
		wantR       uint16
		wantClose   uint32
		wantPayload []byte
	}{
		{
			name:       "R exceeds MSS",
			mtu:        1500,
			cfg:        Config{TCPListen: ":5201", TCPRespond: "64:1449"},
			wantErrSub: "exceeds effective MSS 1448",
		},
		{
			name:       "R too large with Timestamps on default MSS",
			mtu:        1500,
			cfg:        Config{TCPListen: ":5201", TCPRespond: "64:1440"},
			wantErrSub: "Timestamps",
		},
		{
			name:       "R too large with Timestamps on explicit MSS",
			mtu:        1500,
			cfg:        Config{TCPListen: ":5201", TCPMSS: 1460, TCPRespond: "64:1450"},
			wantErrSub: "Timestamps",
		},
		{
			name:       "R too large with Timestamps when explicit MSS exceeds MTU",
			mtu:        1500,
			cfg:        Config{TCPListen: ":5201", TCPMSS: 2000, TCPRespond: "64:1450"},
			wantErrSub: "Timestamps",
		},
		{
			name:      "R fits default MSS minus 12B Timestamps",
			mtu:       1500,
			cfg:       Config{TCPListen: ":5201", TCPRespond: "64:1436"},
			wantQ:     64,
			wantR:     1436,
			wantClose: 0,
		},
		{
			name:       "v6 R too large with Timestamps",
			mtu:        1500,
			cfg:        Config{TCPListen: "[::]:5201", TCPRespond: "64:1420"},
			wantErrSub: "Timestamps",
		},
		{
			name:      "v6 R fits default MSS minus 12B Timestamps",
			mtu:       1500,
			cfg:       Config{TCPListen: "[::]:5201", TCPRespond: "64:1416"},
			wantQ:     64,
			wantR:     1416,
			wantClose: 0,
		},
		{
			name:      "R=2048 fits jumbo MTU with Timestamps",
			mtu:       9000,
			cfg:       Config{TCPListen: ":5201", TCPMSS: 2060, TCPRespond: "1K:2048", TCPCloseAfter: 3},
			wantQ:     1000,
			wantR:     2048,
			wantClose: 3,
		},
		{
			name:       "missing file",
			mtu:        1500,
			cfg:        Config{TCPListen: ":5201", TCPRespond: fmt.Sprintf("64:%d", len(validPayload)), TCPRespondFile: missingFile},
			wantErrSub: "stat --tcp-respond-file",
		},
		{
			name:       "file shorter than R",
			mtu:        1500,
			cfg:        Config{TCPListen: ":5201", TCPRespond: fmt.Sprintf("64:%d", len(validPayload)), TCPRespondFile: shortFile},
			wantErrSub: "want exact R=",
		},
		{
			name:       "file longer than R",
			mtu:        1500,
			cfg:        Config{TCPListen: ":5201", TCPRespond: fmt.Sprintf("64:%d", len(validPayload)), TCPRespondFile: longFile},
			wantErrSub: "want exact R=",
		},
		{
			name:        "valid file",
			mtu:         1500,
			cfg:         Config{TCPListen: ":5201", TCPRespond: fmt.Sprintf("64:%d", len(validPayload)), TCPCloseAfter: 1, TCPRespondFile: validFile},
			wantQ:       64,
			wantR:       uint16(len(validPayload)),
			wantClose:   1,
			wantPayload: validPayload,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := resolveListenForTest(t, noSuchLink, tc.mtu, tc.cfg)
			if tc.wantErrSub != "" {
				if r.err == "" || !strings.Contains(r.err, tc.wantErrSub) {
					t.Fatalf("error = %q, want substring %q", r.err, tc.wantErrSub)
				}
				return
			}
			if r.err != "" {
				t.Fatalf("unexpected error: %s", r.err)
			}
			if r.l.reqBytes != tc.wantQ || r.l.respBytes != tc.wantR || r.l.closeAfter != tc.wantClose {
				t.Fatalf("got Q=%d R=%d close=%d, want Q=%d R=%d close=%d",
					r.l.reqBytes, r.l.respBytes, r.l.closeAfter, tc.wantQ, tc.wantR, tc.wantClose)
			}
			if !bytes.Equal(r.l.respPayload, tc.wantPayload) {
				t.Fatalf("payload = %q, want %q", r.l.respPayload, tc.wantPayload)
			}
		})
	}
}

func TestResolveTCPServerRespondFileChecks(t *testing.T) {
	dir := t.TempDir()
	const rLen = 16
	spec := fmt.Sprintf("64:%d", rLen)
	validBytes := []byte("0123456789abcdef")

	validFile := filepath.Join(dir, "valid.bin")
	if err := os.WriteFile(validFile, validBytes, 0600); err != nil {
		t.Fatal(err)
	}
	symValid := filepath.Join(dir, "sym-valid.bin")
	if err := os.Symlink(validFile, symValid); err != nil {
		t.Fatal(err)
	}
	missingFile := filepath.Join(dir, "no-such-file.bin")
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0700); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(dir, "pipe.fifo")
	if err := unix.Mkfifo(fifoPath, 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("missing_file_fails_stat", func(t *testing.T) {
		r := resolveListenForTest(t, noSuchLink, 1500, Config{TCPListen: ":5201", TCPRespond: spec, TCPRespondFile: missingFile})
		if !strings.Contains(r.err, "stat --tcp-respond-file") {
			t.Fatalf("error = %q, want stat failure", r.err)
		}
	})

	t.Run("char_device_rejected_as_not_regular", func(t *testing.T) {
		r := resolveListenForTest(t, noSuchLink, 1500, Config{TCPListen: ":5201", TCPRespond: spec, TCPRespondFile: "/dev/null"})
		if !strings.Contains(r.err, "not a regular file") {
			t.Fatalf("error = %q, want not a regular file", r.err)
		}
	})

	t.Run("directory_rejected_as_not_regular", func(t *testing.T) {
		r := resolveListenForTest(t, noSuchLink, 1500, Config{TCPListen: ":5201", TCPRespond: spec, TCPRespondFile: subDir})
		if !strings.Contains(r.err, "not a regular file") {
			t.Fatalf("error = %q, want not a regular file", r.err)
		}
	})

	t.Run("fifo_rejected_without_blocking", func(t *testing.T) {
		done := make(chan resolvedListen, 1)
		t.Cleanup(func() {
			// Unblock any reader that opened the FIFO without os.Stat first.
			if fd, err := unix.Open(fifoPath, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
				_ = unix.Close(fd)
			}
		})
		go func() {
			done <- resolveListenForTest(t, noSuchLink, 1500, Config{TCPListen: ":5201", TCPRespond: spec, TCPRespondFile: fifoPath})
		}()
		select {
		case r := <-done:
			if !strings.Contains(r.err, "not a regular file") {
				t.Fatalf("error = %q, want not a regular file", r.err)
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatal("resolveTCPServerRespond blocked opening FIFO instead of checking os.Stat first")
		}
	})

	t.Run("symlink_to_regular_file_succeeds", func(t *testing.T) {
		r := resolveListenForTest(t, noSuchLink, 1500, Config{TCPListen: ":5201", TCPRespond: spec, TCPRespondFile: symValid})
		if r.err != "" || !bytes.Equal(r.l.respPayload, validBytes) {
			t.Fatalf("err=%q payload=%q", r.err, r.l.respPayload)
		}
	})
}

func TestTCPRespondTailroomWarning(t *testing.T) {
	nic := &netlink.Device{}
	veth := &netlink.Veth{}
	driver := &netlink.Device{}
	driver.Xdp = &netlink.LinkXdp{Attached: true, AttachMode: uint32(probe.XDPAttachModeDriver)}
	skb := &netlink.Device{}
	skb.Xdp = &netlink.LinkXdp{Attached: true, AttachMode: uint32(probe.XDPAttachModeSKB)}
	skbVeth := &netlink.Veth{}
	skbVeth.Xdp = skb.Xdp

	for _, tc := range []struct {
		name      string
		respBytes uint16
		mode      XDPMode
		dev       netlink.Link
		wantPath  string
	}{
		{"disabled", 0, XDPModeGeneric, veth, ""},
		{"below margin", 63, XDPModeGeneric, nic, ""},
		{"at margin", 64, XDPModeNative, veth, ""},
		{"just above margin", 65, XDPModeNative, veth, "veth"},
		{"native NIC", 521, XDPModeNative, nic, ""},
		{"generic NIC", 521, XDPModeGeneric, nic, "generic XDP"},
		{"generic veth", 521, XDPModeGeneric, veth, "veth in generic XDP mode"},
		{"auto veth", 1000, XDPModeAuto, veth, "veth"},
		{"auto veth skb", 521, XDPModeAuto, skbVeth, "veth in generic XDP mode"},
		{"auto driver", 521, XDPModeAuto, driver, ""},
		{"auto generic", 521, XDPModeAuto, skb, "generic XDP"},
		{"auto unknown", 521, XDPModeAuto, nic, ""},
		{"auto lookup failed", 521, XDPModeAuto, nil, ""},
		{"generic retry lookup failed", 521, XDPModeGeneric, nil, "generic XDP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tcpRespondTailroomWarning(tc.respBytes, tc.mode, tc.dev)
			if tc.wantPath == "" {
				if got != "" {
					t.Errorf("unexpected warning: %s", got)
				}
				return
			}
			for _, want := range []string{
				"--tcp-respond on " + tc.wantPath + " may run out of tailroom",
				fmt.Sprintf("the segment that completes the request carries less than %d B of payload", tc.respBytes),
				"Failure is likely when the payload is much smaller than R",
				"build_errors", "no response", "Keep R no larger than the last request segment's payload",
				"native XDP on a physical NIC", "docs/cli.md#tcp-and-mixed-modes",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("warning %q missing %q", got, want)
				}
			}
		})
	}
}

func TestResolveTCPServerRespondTunnelWarning(t *testing.T) {
	// On MTU 1500 with inner IPv4 (20B IP + 20B TCP + 12B TS = 52B), worst-case
	// enabled tunnel overheads are: QinQ 4B, MPLS 8B, IPIP 52B, GTP-U 60B,
	// GRE 78B, VXLAN 78B, GENEVE 142B.
	// Largest R that fits in the worst case = 1500 - 52 - overhead:
	// GENEVE 1306, VXLAN 1370, GRE 1370, GTP-U 1388, IPIP 1396, MPLS 1440, QinQ 1444.
	t.Run("tunnel_disabled_large_r_no_warning", func(t *testing.T) {
		r := resolveListenForTest(t, noSuchLink, 1500, Config{
			TCPListen: ":5201", TCPTunnel: false, TCPRespond: "64:1400",
		})
		if r.err != "" {
			t.Fatalf("unexpected error: %s", r.err)
		}
		if len(r.logs) != 0 {
			t.Fatalf("expected no tunnel warning when --tcp-tunnel is false, got %+v", r.logs)
		}
	})

	t.Run("fits_every_tunnel_kind_no_warning", func(t *testing.T) {
		// 52 + 1306 + 142 == 1500 -> fits all kinds, 0 warnings.
		r := resolveListenForTest(t, noSuchLink, 1500, Config{
			TCPListen: ":5201", TCPTunnel: true, TCPRespond: "64:1306",
		})
		if r.err != "" {
			t.Fatalf("unexpected error: %s", r.err)
		}
		if len(r.logs) != 0 {
			t.Fatalf("expected no warning when R=1306 fits largest tunnel overhead, got %+v", r.logs)
		}
	})

	t.Run("exceeds_geneve_only_warns_worst_case_and_max_r", func(t *testing.T) {
		// 52 + 1350 = 1402 -> 98B headroom (< 142B GENEVE, >= 78B VXLAN).
		r := resolveListenForTest(t, noSuchLink, 1500, Config{
			TCPListen: ":5201", TCPTunnel: true, TCPRespond: "64:1350",
		})
		if r.err != "" {
			t.Fatalf("must warn, not fail: err=%s", r.err)
		}
		if len(r.logs) != 1 || r.logs[0].Level != zapcore.WarnLevel {
			t.Fatalf("logs = %+v, want 1 warning", r.logs)
		}
		if !strings.Contains(r.logs[0].Message, "worst-case") {
			t.Fatalf("warning message %q should state it uses the worst-case overhead", r.logs[0].Message)
		}
		ctxMap := r.logs[0].ContextMap()
		raw := fmt.Sprint(r.logs[0].Message, ctxMap)
		if !strings.Contains(raw, "GENEVE") || strings.Contains(raw, "VXLAN") {
			t.Fatalf("warning %s should name GENEVE and not VXLAN", raw)
		}
		maxByKind, ok := ctxMap["max_resp_bytes_by_kind"].(map[string]int)
		if !ok || len(maxByKind) != 1 || maxByKind["GENEVE"] != 1500-52-142 {
			t.Fatalf("max_resp_bytes_by_kind = %#v, want map[GENEVE:1306]", ctxMap["max_resp_bytes_by_kind"])
		}
	})

	t.Run("exceeds_multiple_tunnels_warns_worst_case_and_max_r_for_each", func(t *testing.T) {
		// 52 + 1400 = 1452 -> 48B headroom: exceeds IPIP(52), GTP-U(60), GRE(78), VXLAN(78), GENEVE(142);
		// fits QinQ(4), MPLS(8).
		r := resolveListenForTest(t, noSuchLink, 1500, Config{
			TCPListen: ":5201", TCPTunnel: true, TCPRespond: "64:1400",
		})
		if r.err != "" {
			t.Fatalf("must warn, not fail: err=%s", r.err)
		}
		if len(r.logs) != 1 || r.logs[0].Level != zapcore.WarnLevel {
			t.Fatalf("logs = %+v, want 1 warning", r.logs)
		}
		if !strings.Contains(r.logs[0].Message, "worst-case") {
			t.Fatalf("warning message %q should state it uses the worst-case overhead", r.logs[0].Message)
		}
		ctxMap := r.logs[0].ContextMap()
		raw := fmt.Sprint(r.logs[0].Message, ctxMap)
		wantMax := map[string]int{
			"GTP-U":  1500 - 52 - 60,  // 1388
			"GRE":    1500 - 52 - 78,  // 1370
			"IPIP":   1500 - 52 - 52,  // 1396
			"VXLAN":  1500 - 52 - 78,  // 1370
			"GENEVE": 1500 - 52 - 142, // 1306
		}
		for wantKind := range wantMax {
			if !strings.Contains(raw, wantKind) {
				t.Errorf("warning %s missing exceeding kind %q", raw, wantKind)
			}
		}
		for _, fitKind := range []string{"QinQ", "MPLS"} {
			if strings.Contains(raw, fitKind) {
				t.Errorf("warning %s named fitting kind %q", raw, fitKind)
			}
		}
		maxByKind, ok := ctxMap["max_resp_bytes_by_kind"].(map[string]int)
		if !ok || len(maxByKind) != len(wantMax) {
			t.Fatalf("max_resp_bytes_by_kind = %#v, want %#v", ctxMap["max_resp_bytes_by_kind"], wantMax)
		}
		for k, wantR := range wantMax {
			if maxByKind[k] != wantR {
				t.Errorf("max_resp_bytes_by_kind[%q] = %d, want %d", k, maxByKind[k], wantR)
			}
		}
	})

	t.Run("ipv6_inner_adjusts_largest_r_by_20b", func(t *testing.T) {
		// Inner IPv6: 40B IP + 20B TCP + 12B TS = 72B. At R=1351:
		// VXLAN max R = 1500 - 72 - 78 = 1350 (< 1351), GENEVE max R = 1500 - 72 - 142 = 1286 (< 1351),
		// GRE max R = 1500 - 72 - 78 = 1350 (< 1351).
		r := resolveListenForTest(t, noSuchLink, 1500, Config{
			TCPListen: "[::]:5201", TCPTunnel: true, TCPRespond: "64:1351",
		})
		if r.err != "" {
			t.Fatalf("must warn, not fail: err=%s", r.err)
		}
		if len(r.logs) != 1 || r.logs[0].Level != zapcore.WarnLevel {
			t.Fatalf("logs = %+v, want 1 warning", r.logs)
		}
		maxByKind, ok := r.logs[0].ContextMap()["max_resp_bytes_by_kind"].(map[string]int)
		if !ok || len(maxByKind) != 3 || maxByKind["GRE"] != 1350 || maxByKind["VXLAN"] != 1350 || maxByKind["GENEVE"] != 1286 {
			t.Fatalf("IPv6 max_resp_bytes_by_kind = %#v, want GRE=1350 VXLAN=1350 GENEVE=1286", r.logs[0].ContextMap()["max_resp_bytes_by_kind"])
		}
	})
}

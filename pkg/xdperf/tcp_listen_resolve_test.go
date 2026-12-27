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
			wantErrSub: "read --tcp-respond-file",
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

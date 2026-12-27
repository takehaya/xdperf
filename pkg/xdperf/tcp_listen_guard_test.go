package xdperf

import (
	"encoding/binary"
	"errors"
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

func mustTestListen(t *testing.T, spec string) *tcpListen {
	t.Helper()
	ip, ports, count, err := ParseTCPListenSpec(spec)
	if err != nil {
		t.Fatalf("ParseTCPListenSpec(%q): %v", spec, err)
	}
	ipVer := uint8(6)
	if ip.To4() != nil {
		ipVer = 4
	}
	return &tcpListen{
		ipVersion: ipVer,
		ip:        ip,
		any:       ip.IsUnspecified(),
		ports:     ports,
		portCount: count,
		spec:      spec,
	}
}

// procHexIP encodes an IPv4 or IPv6 address in the native-endian %08X format
// emitted by /proc/net/tcp and /proc/net/tcp6 on the running architecture.
func procHexIP(ip net.IP, ipv6 bool) string {
	if !ipv6 {
		ip4 := ip.To4()
		return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(ip4))
	}
	ip16 := ip.To16()
	return fmt.Sprintf("%08X%08X%08X%08X",
		binary.NativeEndian.Uint32(ip16[0:4]),
		binary.NativeEndian.Uint32(ip16[4:8]),
		binary.NativeEndian.Uint32(ip16[8:12]),
		binary.NativeEndian.Uint32(ip16[12:16]),
	)
}

func procRow(slot int, ip net.IP, port uint16, state uint8, inode uint64, ipv6 bool) string {
	rem := "00000000:0000"
	if ipv6 {
		rem = "00000000000000000000000000000000:0000"
	}
	return fmt.Sprintf("%4d: %s:%04X %s %02X 00000000:00000000 00:00000000 00000000 0 0 %d 1 0000000000000000 100 0 0 10 0",
		slot, procHexIP(ip, ipv6), port, rem, state, inode)
}

func TestParseProcNetTCPLiteralKernelRows(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("literal /proc/net/tcp{,6} rows were captured on a little-endian Linux host")
	}

	// Literal row copied from /proc/net/tcp on x86_64 Linux: 127.0.0.54:53 LISTEN.
	const literalV4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 3600007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   989        0 28821 1 0000000000000000 100 0 0 10 5\n"
	s4, err := parseProcNetTCP(strings.NewReader(literalV4), false)
	if err != nil {
		t.Fatalf("parseProcNetTCP literal v4: %v", err)
	}
	if len(s4) != 1 || !s4[0].localIP.Equal(net.IPv4(127, 0, 0, 54)) || s4[0].localPort != 53 ||
		s4[0].state != linuxTCPListen || s4[0].inode != 28821 || s4[0].fromTCP6 {
		t.Fatalf("literal v4 parsed = %+v", s4)
	}

	// Literal rows copied from /proc/net/tcp6 on x86_64 Linux:
	//   row 1: [::1]:54753 LISTEN
	//   row 2: [::ffff:127.0.0.1]:41677 ESTABLISHED (dual-stack IPv4-mapped)
	const literalV6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   1: 00000000000000000000000001000000:D5E1 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 76128947 1 0000000000000000 100 0 0 10 0\n" +
		"   2: 0000000000000000FFFF00000100007F:A2CD 0000000000000000FFFF00000100007F:857A 01 00000000:00000000 00:00000000 00000000  1000        0 76114543 1 0000000000000000 20 0 0 10 -1\n"
	s6, err := parseProcNetTCP(strings.NewReader(literalV6), true)
	if err != nil {
		t.Fatalf("parseProcNetTCP literal v6: %v", err)
	}
	if len(s6) != 2 {
		t.Fatalf("got %d literal v6 rows, want 2", len(s6))
	}
	if !s6[0].localIP.Equal(net.IPv6loopback) || s6[0].localIP.To4() != nil || s6[0].localPort != 0xD5E1 ||
		s6[0].state != linuxTCPListen || s6[0].inode != 76128947 || !s6[0].fromTCP6 {
		t.Fatalf("literal v6[0] parsed = %+v", s6[0])
	}
	if s6[1].localIP.To4() == nil || !s6[1].localIP.Equal(net.IPv4(127, 0, 0, 1)) || s6[1].localPort != 0xA2CD ||
		s6[1].state != linuxTCPEstablished || s6[1].inode != 76114543 || !s6[1].fromTCP6 {
		t.Fatalf("literal v6[1] parsed = %+v", s6[1])
	}
}

func TestParseProcNetTCP(t *testing.T) {
	v4Text := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"",
		procRow(0, net.ParseIP("0.0.0.0"), 22, linuxTCPListen, 31129, false),
		procRow(1, net.ParseIP("192.0.2.1"), 22, linuxTCPEstablished, 41001, false),
		procRow(2, net.ParseIP("127.0.0.54"), 53, linuxTCPListen, 28821, false),
	}, "\n")
	s4, err := parseProcNetTCP(strings.NewReader(v4Text), false)
	if err != nil {
		t.Fatalf("parseProcNetTCP v4: %v", err)
	}
	if len(s4) != 3 {
		t.Fatalf("got %d v4 rows, want 3", len(s4))
	}
	if !s4[0].localIP.IsUnspecified() || s4[0].localPort != 22 || s4[0].state != linuxTCPListen || s4[0].inode != 31129 || s4[0].fromTCP6 {
		t.Fatalf("row 0 = %+v", s4[0])
	}
	if !s4[1].localIP.Equal(net.IPv4(192, 0, 2, 1)) || s4[1].localPort != 22 || s4[1].state != linuxTCPEstablished || s4[1].inode != 41001 {
		t.Fatalf("row 1 = %+v", s4[1])
	}
	if !s4[2].localIP.Equal(net.IPv4(127, 0, 0, 54)) || s4[2].localPort != 53 {
		t.Fatalf("row 2 = %+v", s4[2])
	}

	// Dual-stack IPv4-mapped IPv6 address ::ffff:192.0.2.1 in /proc/net/tcp6.
	mappedV4 := net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}
	v6Text := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		procRow(0, net.IPv6unspecified, 22, linuxTCPListen, 9619, true),
		procRow(1, net.ParseIP("2001:db8::1"), 5201, linuxTCPEstablished, 9620, true),
		procRow(2, mappedV4, 8080, linuxTCPEstablished, 9621, true),
	}, "\n")
	s6, err := parseProcNetTCP(strings.NewReader(v6Text), true)
	if err != nil {
		t.Fatalf("parseProcNetTCP v6: %v", err)
	}
	if len(s6) != 3 {
		t.Fatalf("got %d v6 rows, want 3", len(s6))
	}
	if !s6[0].localIP.IsUnspecified() || s6[0].localIP.To4() != nil || !s6[0].fromTCP6 {
		t.Fatalf("v6 unspecified = %+v", s6[0])
	}
	if !s6[1].localIP.Equal(net.ParseIP("2001:db8::1")) || s6[1].localIP.To4() != nil || s6[1].localPort != 5201 {
		t.Fatalf("v6 global = %+v", s6[1])
	}
	if s6[2].localIP.To4() == nil || !s6[2].localIP.Equal(net.IPv4(192, 0, 2, 1)) || s6[2].localPort != 8080 {
		t.Fatalf("v6 v4-mapped = %+v", s6[2])
	}

	for _, bad := range []struct {
		name string
		line string
		ipv6 bool
	}{
		{"short row", "0: 00000000:0016 00000000:0000 0A", false},
		{"no colon in addr", "0: 00000000 00000000:0000 0A 0 0 0 0 0 100", false},
		{"bad port hex", "0: 00000000:ZZZZ 00000000:0000 0A 0 0 0 0 0 100", false},
		{"wrong v4 ip len", "0: 0000:0016 00000000:0000 0A 0 0 0 0 0 100", false},
		{"wrong v6 ip len", "0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 100", true},
		{"bad ip hex", "0: GGGGGGGG:0016 00000000:0000 0A 0 0 0 0 0 100", false},
		{"bad state hex", "0: 00000000:0016 00000000:0000 ZZ 0 0 0 0 0 100", false},
		{"bad inode", "0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 nope", false},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if _, err := parseProcNetTCP(strings.NewReader(bad.line), bad.ipv6); err == nil {
				t.Fatalf("expected error for %q", bad.line)
			}
		})
	}
}

func TestCheckTCPListenHostGuardPure(t *testing.T) {
	devV4 := []net.IP{net.IPv4(192, 0, 2, 1)}
	devV6 := []net.IP{net.ParseIP("2001:db8::1")}
	mappedDevV4 := net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}
	const ephLo, ephHi uint16 = 32768, 60999

	t.Run("clean_namespace_no_error_or_warnings", func(t *testing.T) {
		l := mustTestListen(t, ":5201")
		rep := checkTCPListenHostState(l, devV4, nil, ephLo, ephHi)
		if len(rep.openPorts) != 0 || len(rep.closingPorts) != 0 || len(rep.listenPorts) != 0 || rep.ephemeralOverlap != 0 {
			t.Fatalf("unexpected findings: %+v", rep)
		}
	})

	t.Run("wide_range_blocks_active_ssh_and_suggests_exclusion", func(t *testing.T) {
		l := mustTestListen(t, ":1-65535")
		sockets := []procTCPSocket{
			{localIP: net.IPv4zero, localPort: 22, state: linuxTCPListen, inode: 100},
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPEstablished, inode: 201},
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPEstablished, inode: 202},
			{localIP: net.IPv4(127, 0, 0, 1), localPort: 8765, state: linuxTCPEstablished, inode: 300}, // loopback ignored on eth0
		}
		rep := checkTCPListenHostState(l, devV4, sockets, ephLo, ephHi)
		if !reflect.DeepEqual(rep.openPorts, []uint16{22}) {
			t.Fatalf("openPorts = %v, want [22]", rep.openPorts)
		}
		err := tcpListenHostOpenError(l, "eth0", rep, map[uint64][]string{
			201: {"sshd"},
			202: {"sshd"},
		})
		if err == nil {
			t.Fatal("expected error")
		}
		msg := err.Error()
		for _, want := range []string{
			`--tcp-listen ":1-65535"`,
			"on eth0",
			"22 (sshd)",
			"cut those connections",
			"Exclude the port(s) from --tcp-listen",
			"--tcp-listen :1-21,23-65535",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("error %q missing %q", msg, want)
			}
		}
	})

	t.Run("excluding_active_port_overrides_error_and_keeps_warnings", func(t *testing.T) {
		l := mustTestListen(t, ":1-21,23-65535")
		sockets := []procTCPSocket{
			{localIP: net.IPv4zero, localPort: 22, state: linuxTCPListen, inode: 100},
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPEstablished, inode: 201},
			{localIP: net.IPv4zero, localPort: 80, state: linuxTCPListen, inode: 101},
			{localIP: net.IPv6unspecified, localPort: 80, state: linuxTCPListen, inode: 102, fromTCP6: true},
		}
		rep := checkTCPListenHostState(l, devV4, sockets, ephLo, ephHi)
		if len(rep.openPorts) != 0 {
			t.Fatalf("excluded port 22 still matched: %v", rep.openPorts)
		}
		if !reflect.DeepEqual(rep.listenPorts, []uint16{80}) {
			t.Fatalf("listenPorts = %v, want [80]", rep.listenPorts)
		}
		if rep.ephemeralOverlap != int(ephHi-ephLo+1) {
			t.Fatalf("ephemeralOverlap = %d, want 28232", rep.ephemeralOverlap)
		}
		listenWarn := tcpListenHostListenWarning(l, "eth0", rep.listenPorts)
		for _, want := range []string{"80", "LISTEN", "not the host service", "eth0"} {
			if !strings.Contains(listenWarn, want) {
				t.Errorf("listen warning %q missing %q", listenWarn, want)
			}
		}
		ephWarn := tcpListenEphemeralWarning(l, "eth0", rep.ephemeralOverlap, rep.ephemeralLo, rep.ephemeralHi)
		for _, want := range []string{
			"28232 port(s)", "32768-60999", "outgoing TCP connections", "eth0",
			"Exclude 32768-60999", "dedicated listen address", "net.ipv4.ip_local_reserved_ports",
		} {
			if !strings.Contains(ephWarn, want) {
				t.Errorf("ephemeral warning %q missing %q", ephWarn, want)
			}
		}
	})

	t.Run("live_states_block_closing_states_only_warn_and_time_wait_close_ignore", func(t *testing.T) {
		l := mustTestListen(t, "192.0.2.1:5201")
		liveStates := []uint8{
			linuxTCPEstablished, linuxTCPSynSent, linuxTCPSynRecv,
			linuxTCPCloseWait, linuxTCPNewSynRecv,
		}
		for _, st := range liveStates {
			rep := checkTCPListenHostState(l, nil, []procTCPSocket{
				{localIP: net.IPv4(192, 0, 2, 1), localPort: 5201, state: st, inode: 1},
			}, ephLo, ephHi)
			if !reflect.DeepEqual(rep.openPorts, []uint16{5201}) || len(rep.closingPorts) != 0 {
				t.Errorf("live state %#02x: got %+v, want openPorts=[5201]", st, rep)
			}
		}

		closingStates := []uint8{
			linuxTCPFinWait1, linuxTCPFinWait2, linuxTCPClosing, linuxTCPLastAck,
		}
		for _, st := range closingStates {
			// Unowned (inode 0 after close()) closing sockets only warn.
			rep := checkTCPListenHostState(l, nil, []procTCPSocket{
				{localIP: net.IPv4(192, 0, 2, 1), localPort: 5201, state: st, inode: 0},
			}, ephLo, ephHi)
			if len(rep.openPorts) != 0 || !reflect.DeepEqual(rep.closingPorts, []uint16{5201}) {
				t.Errorf("unowned closing state %#02x should warn without blocking: %+v", st, rep)
			}
			warn := tcpListenHostClosingWarning(l, "eth0", rep.closingPorts)
			for _, want := range []string{"5201", "closing host TCP socket(s)", "192.0.2.1"} {
				if !strings.Contains(warn, want) {
					t.Errorf("closing warning %q missing %q", warn, want)
				}
			}

			// Owned (inode != 0, e.g. half-closed after shutdown(SHUT_WR)) closing sockets block startup.
			repOwned := checkTCPListenHostState(l, nil, []procTCPSocket{
				{localIP: net.IPv4(192, 0, 2, 1), localPort: 5201, state: st, inode: 4242},
			}, ephLo, ephHi)
			if !reflect.DeepEqual(repOwned.openPorts, []uint16{5201}) || len(repOwned.closingPorts) != 0 ||
				!reflect.DeepEqual(repOwned.openPortInodes[5201], []uint64{4242}) {
				t.Errorf("owned closing state %#02x should block startup: %+v", st, repOwned)
			}
			errOwned := tcpListenHostOpenError(l, "eth0", repOwned, map[uint64][]string{4242: {"socat"}})
			if errOwned == nil || !strings.Contains(errOwned.Error(), "5201 (socat)") {
				t.Errorf("owned closing state %#02x error = %v, want 5201 (socat)", st, errOwned)
			}
		}

		for _, st := range []uint8{linuxTCPTimeWait, linuxTCPClose} {
			rep := checkTCPListenHostState(l, nil, []procTCPSocket{
				{localIP: net.IPv4(192, 0, 2, 1), localPort: 5201, state: st, inode: 0},
			}, ephLo, ephHi)
			if len(rep.openPorts) != 0 || len(rep.closingPorts) != 0 || len(rep.listenPorts) != 0 {
				t.Errorf("closed/time-wait state %#02x should neither block nor warn: %+v", st, rep)
			}
		}
	})

	t.Run("dual_stack_v4_mapped_and_ipv6_isolation", func(t *testing.T) {
		sockets := []procTCPSocket{
			// Dual-stack Go listener on [::]:8080 and an accepted IPv4 connection ::ffff:192.0.2.1:8080.
			{localIP: net.IPv6unspecified, localPort: 8080, state: linuxTCPListen, inode: 10, fromTCP6: true},
			{localIP: mappedDevV4, localPort: 8080, state: linuxTCPEstablished, inode: 11, fromTCP6: true},
			// IPv4-only listener on 0.0.0.0:9000.
			{localIP: net.IPv4zero, localPort: 9000, state: linuxTCPListen, inode: 12, fromTCP6: false},
			// Loopback-only listener (e.g. systemd-resolved 127.0.0.54:53).
			{localIP: net.IPv4(127, 0, 0, 54), localPort: 53, state: linuxTCPListen, inode: 13, fromTCP6: false},
			// Pure IPv6 SSH connection on [2001:db8::1]:22.
			{localIP: net.ParseIP("2001:db8::1"), localPort: 22, state: linuxTCPEstablished, inode: 14, fromTCP6: true},
		}

		l4 := mustTestListen(t, ":1-10000")
		rep4 := checkTCPListenHostState(l4, devV4, sockets, ephLo, ephHi)
		if !reflect.DeepEqual(rep4.openPorts, []uint16{8080}) {
			t.Fatalf("v4 openPorts = %v, want [8080]", rep4.openPorts)
		}
		if !reflect.DeepEqual(rep4.listenPorts, []uint16{8080, 9000}) {
			t.Fatalf("v4 listenPorts = %v, want [8080 9000]", rep4.listenPorts)
		}

		l6 := mustTestListen(t, "[::]:1-10000")
		rep6 := checkTCPListenHostState(l6, devV6, sockets, ephLo, ephHi)
		if !reflect.DeepEqual(rep6.openPorts, []uint16{22}) {
			t.Fatalf("v6 openPorts = %v, want [22]", rep6.openPorts)
		}
		if !reflect.DeepEqual(rep6.listenPorts, []uint16{8080}) {
			t.Fatalf("v6 listenPorts = %v, want [8080]", rep6.listenPorts)
		}
		err6 := tcpListenHostOpenError(l6, "eth0", rep6, nil)
		if err6 == nil || !strings.Contains(err6.Error(), "--tcp-listen [::]:1-21,23-10000") {
			t.Fatalf("v6 error = %v, want [::]:1-21,23-10000 exclusion hint", err6)
		}
	})

	t.Run("derived_suggestion_empty_and_too_long_never_print_wrong_example", func(t *testing.T) {
		// Exact remaining spec preserves the user's host spelling (0.0.0.0 vs empty).
		lSpell := mustTestListen(t, "0.0.0.0:80,443,5201")
		repSpell := checkTCPListenHostState(lSpell, devV4, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 443, state: linuxTCPEstablished, inode: 1},
		}, ephLo, ephHi)
		errSpell := tcpListenHostOpenError(lSpell, "eth0", repSpell, nil)
		if errSpell == nil || !strings.Contains(errSpell.Error(), "--tcp-listen 0.0.0.0:80,5201") {
			t.Fatalf("errSpell = %v, want 0.0.0.0:80,5201", errSpell)
		}

		// Single-port spec (:5201 with open connection on 5201): nothing remains.
		// Must NOT print :1-21,23-65535 (which still contains 5201!).
		lSingle := mustTestListen(t, ":5201")
		repSingle := checkTCPListenHostState(lSingle, devV4, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 5201, state: linuxTCPEstablished, inode: 0},
		}, ephLo, ephHi)
		errSingle := tcpListenHostOpenError(lSingle, "eth0", repSingle, nil)
		if errSingle == nil {
			t.Fatal("expected single-port conflict error")
		}
		if strings.Contains(errSingle.Error(), "1-21,23-65535") || strings.Contains(errSingle.Error(), "for example") {
			t.Fatalf("single-port error printed bogus example: %v", errSingle)
		}
		for _, want := range []string{"Removing port(s) 5201", "leaves --tcp-listen empty"} {
			if !strings.Contains(errSingle.Error(), want) {
				t.Errorf("single-port error %q missing %q", errSingle.Error(), want)
			}
		}

		// Fragmented remaining bitmap (>8 ranges): must state it is too long to
		// print and name the conflicting ports instead of printing :1-21,23-65535.
		lAll := mustTestListen(t, ":1-65535")
		var manyOpen []procTCPSocket
		for i := uint16(1); i <= 20; i++ {
			port := i * 10
			manyOpen = append(manyOpen,
				procTCPSocket{localIP: net.IPv4(192, 0, 2, 1), localPort: port, state: linuxTCPEstablished, inode: uint64(i)},
				procTCPSocket{localIP: net.IPv4zero, localPort: port, state: linuxTCPListen, inode: uint64(100 + i)},
			)
		}
		repMany := checkTCPListenHostState(lAll, devV4, manyOpen, ephLo, ephHi)
		errMany := tcpListenHostOpenError(lAll, "eth0", repMany, nil)
		if errMany == nil {
			t.Fatal("expected many-port conflict error")
		}
		if strings.Contains(errMany.Error(), "1-21,23-65535") || strings.Contains(errMany.Error(), "for example") {
			t.Fatalf("many-port error printed bogus fallback example: %v", errMany)
		}
		for _, want := range []string{"and 4 more", "21 ranges (too long to print)", "remove those port(s)"} {
			if !strings.Contains(errMany.Error(), want) {
				t.Errorf("many-port error %q missing %q", errMany.Error(), want)
			}
		}
		warnMany := tcpListenHostListenWarning(lAll, "eth0", repMany.listenPorts)
		if !strings.Contains(warnMany, "and 4 more") {
			t.Fatalf("many-port listen warning = %q", warnMany)
		}
	})

	t.Run("ephemeral_outgoing_conflict_explains_overlap_and_range_exclusion", func(t *testing.T) {
		l := mustTestListen(t, ":1-65535")
		rep := checkTCPListenHostState(l, devV4, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPEstablished, inode: 10},
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 45120, state: linuxTCPEstablished, inode: 20},
		}, ephLo, ephHi)
		err := tcpListenHostOpenError(l, "eth0", rep, map[uint64][]string{
			10: {"sshd"},
			20: {"curl"},
		})
		if err == nil {
			t.Fatal("expected error")
		}
		msg := err.Error()
		for _, want := range []string{
			"22 (sshd), 45120 (curl)",
			"--tcp-listen :1-21,23-32767,61000-65535",
			"Port(s) 45120 are inside the host ephemeral port range 32768-60999 (outgoing host connections)",
			"which --tcp-listen overlaps",
			"exclude 32768-60999 from --tcp-listen",
			"dedicated listen address",
			"net.ipv4.ip_local_reserved_ports",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("ephemeral conflict error %q missing %q", msg, want)
			}
		}
		if strings.Contains(msg, "45119") || strings.Contains(msg, "45121") {
			t.Errorf("ephemeral conflict example kept ephemeral ports: %q", msg)
		}

		// Pasting the printed example must neither fail on a later outgoing
		// ephemeral connection nor overlap ip_local_port_range.
		pasted := mustTestListen(t, ":1-21,23-32767,61000-65535")
		repPasted := checkTCPListenHostState(pasted, devV4, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPEstablished, inode: 10},
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 50123, state: linuxTCPEstablished, inode: 21},
		}, ephLo, ephHi)
		if len(repPasted.openPorts) != 0 || repPasted.ephemeralOverlap != 0 {
			t.Fatalf("pasted example still conflicted or overlapped ephemeral range: %+v", repPasted)
		}

		// Listen range wholly inside ip_local_port_range becomes empty once the
		// ephemeral range is excluded, and ephemeralHi=65535 does not wrap uint16.
		lInside := mustTestListen(t, ":40000-50000")
		repInside := checkTCPListenHostState(lInside, devV4, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 45120, state: linuxTCPEstablished, inode: 20},
		}, ephLo, ephHi)
		errInside := tcpListenHostOpenError(lInside, "eth0", repInside, nil)
		if errInside == nil || strings.Contains(errInside.Error(), "for example") ||
			!strings.Contains(errInside.Error(), "Removing port(s) 45120 and ephemeral range 32768-60999 leaves --tcp-listen empty") {
			t.Fatalf("wholly-ephemeral error = %v", errInside)
		}

		repHi65535 := checkTCPListenHostState(l, devV4, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPEstablished, inode: 10},
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 50000, state: linuxTCPEstablished, inode: 20},
		}, 32768, 65535)
		errHi65535 := tcpListenHostOpenError(l, "eth0", repHi65535, nil)
		if errHi65535 == nil || !strings.Contains(errHi65535.Error(), "--tcp-listen :1-21,23-32767") {
			t.Fatalf("ephemeralHi=65535 error = %v, want :1-21,23-32767", errHi65535)
		}
	})
}

func TestGuardStackedLinksFakeLinkTable(t *testing.T) {
	// Topology under test:
	//   eth0 (idx 2, master bond0)
	//     ├── bond0 (idx 3, master br0)
	//     │     ├── br0 (idx 4)
	//     │     │     └── mv0 (macvlan, idx 8, parent br0)
	//     │     └── bond0.30 (vlan 30, idx 7, parent bond0)
	//     ├── eth0.10 (vlan 10, idx 5, parent eth0, master br10)
	//     │     ├── br10 (bridge, idx 9)
	//     │     └── eth0.10.200 (QinQ vlan 200, idx 6, parent eth0.10)
	//     └── iv0 (ipvlan, idx 10, parent eth0)
	//
	// Unrelated / excluded interfaces:
	//   mgmt0 (idx 20, master brmgmt 21) + mgmt0.5 (vlan 5, idx 22, parent 20)
	//   eth1  (idx 11, master br0 4) — sibling slave port on br0, not an upper of eth0
	//   vethc (idx 12, parent 2)     — same-netns veth whose peer has ifindex 2
	//   net1  (idx 13, parent 2, NetNsID 0) — moved macvlan whose lower link in another netns has ifindex 2
	//   nk0   (idx 14, parent 2, NetNsID 1) — netkit whose peer in another netns has ifindex 2
	//   mvlan (idx 15, parent 4, NetNsID 0) — moved VLAN whose lower link in another netns has ifindex 4
	sameNSAttrs := func(idx int, name string, parent, master int) netlink.LinkAttrs {
		la := netlink.NewLinkAttrs()
		la.Index = idx
		la.Name = name
		la.ParentIndex = parent
		la.MasterIndex = master
		return la
	}
	crossNSAttrs := func(idx int, name string, parent, nsID int) netlink.LinkAttrs {
		la := sameNSAttrs(idx, name, parent, 0)
		la.NetNsID = nsID
		return la
	}

	eth0 := &netlink.Dummy{LinkAttrs: sameNSAttrs(2, "eth0", 0, 3)}
	bond0 := &netlink.Bond{LinkAttrs: sameNSAttrs(3, "bond0", 0, 4)}
	br0 := &netlink.Bridge{LinkAttrs: sameNSAttrs(4, "br0", 0, 0)}
	eth0V10 := &netlink.Vlan{LinkAttrs: sameNSAttrs(5, "eth0.10", 2, 9), VlanId: 10}
	qinq := &netlink.Vlan{LinkAttrs: sameNSAttrs(6, "eth0.10.200", 5, 0), VlanId: 200}
	bondV30 := &netlink.Vlan{LinkAttrs: sameNSAttrs(7, "bond0.30", 3, 0), VlanId: 30}
	mv0 := &netlink.Macvlan{LinkAttrs: sameNSAttrs(8, "mv0", 4, 0)}
	br10 := &netlink.Bridge{LinkAttrs: sameNSAttrs(9, "br10", 0, 0)}
	iv0 := &netlink.IPVlan{LinkAttrs: sameNSAttrs(10, "iv0", 2, 0)}

	eth1 := &netlink.Dummy{LinkAttrs: sameNSAttrs(11, "eth1", 0, 4)}
	vethc := &netlink.Veth{LinkAttrs: sameNSAttrs(12, "vethc", 2, 0)}
	net1 := &netlink.Macvlan{LinkAttrs: crossNSAttrs(13, "net1", 2, 0)}
	nk0 := &netlink.Netkit{LinkAttrs: crossNSAttrs(14, "nk0", 2, 1)}
	mvlan := &netlink.Vlan{LinkAttrs: crossNSAttrs(15, "mvlan", 4, 0), VlanId: 10}
	mgmt0 := &netlink.Dummy{LinkAttrs: sameNSAttrs(20, "mgmt0", 0, 21)}
	brmgmt := &netlink.Bridge{LinkAttrs: sameNSAttrs(21, "brmgmt", 0, 0)}
	mgmtV5 := &netlink.Vlan{LinkAttrs: sameNSAttrs(22, "mgmt0.5", 20, 0), VlanId: 5}

	links := []netlink.Link{
		eth0, bond0, br0, eth0V10, qinq, bondV30, mv0, br10, iv0,
		eth1, vethc, net1, nk0, mvlan, mgmt0, brmgmt, mgmtV5,
	}
	stackedAddrs := map[string]net.IP{
		"eth0":        net.IPv4(192, 0, 2, 1),
		"bond0":       net.IPv4(192, 0, 2, 2),
		"br0":         net.IPv4(192, 0, 2, 3),
		"eth0.10":     net.IPv4(192, 0, 2, 4),
		"eth0.10.200": net.IPv4(192, 0, 2, 5),
		"bond0.30":    net.IPv4(192, 0, 2, 6),
		"mv0":         net.IPv4(192, 0, 2, 7),
		"br10":        net.IPv4(192, 0, 2, 8),
		"iv0":         net.IPv4(192, 0, 2, 9),
	}
	unrelatedAddrs := map[string]net.IP{
		"eth1":    net.IPv4(10, 255, 1, 1),
		"vethc":   net.IPv4(10, 255, 2, 1),
		"net1":    net.IPv4(10, 255, 3, 1),
		"nk0":     net.IPv4(10, 255, 4, 1),
		"mvlan":   net.IPv4(10, 255, 6, 1),
		"mgmt0":   net.IPv4(10, 255, 0, 10),
		"brmgmt":  net.IPv4(10, 255, 0, 11),
		"mgmt0.5": net.IPv4(10, 255, 5, 10),
	}

	makeEnv := func(sockets []procTCPSocket) tcpListenGuardEnv {
		return tcpListenGuardEnv{
			readTCP4:     func() ([]procTCPSocket, error) { return sockets, nil },
			readTCP6:     func() ([]procTCPSocket, error) { return nil, nil },
			readEphRange: func() (uint16, uint16, error) { return 32768, 60999, nil },
			linkByName: func(name string) (netlink.Link, error) {
				if name == "eth0" {
					return eth0, nil
				}
				return nil, fmt.Errorf("unknown link %s", name)
			},
			linkList: func() ([]netlink.Link, error) { return links, nil },
			addrList: func(l netlink.Link, _ int) ([]net.IP, error) {
				name := l.Attrs().Name
				if ip, ok := stackedAddrs[name]; ok {
					return []net.IP{ip}, nil
				}
				if ip, ok := unrelatedAddrs[name]; ok {
					return []net.IP{ip}, nil
				}
				return nil, nil
			},
			procRoot: t.TempDir(),
		}
	}

	l := mustTestListen(t, ":1-30000")
	// Notice neither TCPVlanID nor TCPTunnel is set: VLANs of any VID, masters,
	// macvlan, and ipvlan must still be protected, while SSH on mgmt0 is ignored.
	core, _ := observer.New(zapcore.DebugLevel)
	x := &Xdperf{
		cfg:    Config{Device: "eth0", TCPServer: true, TCPListen: ":1-30000"},
		Device: &net.Interface{Name: "eth0", Index: 2, MTU: 1500},
		Logger: zap.New(core),
	}

	var unrelatedSSH []procTCPSocket
	for _, ip := range unrelatedAddrs {
		unrelatedSSH = append(unrelatedSSH, procTCPSocket{
			localIP: ip, localPort: 22, state: linuxTCPEstablished, inode: 99,
		})
	}
	if err := x.guardTCPListenHostWith(l, makeEnv(unrelatedSSH)); err != nil {
		t.Fatalf("SSH on management/unrelated NICs must not block eth0: %v", err)
	}

	for linkName, ip := range stackedAddrs {
		t.Run("blocks_ssh_on_"+linkName, func(t *testing.T) {
			socks := append([]procTCPSocket{
				{localIP: ip, localPort: 22, state: linuxTCPEstablished, inode: 42},
			}, unrelatedSSH...)
			err := x.guardTCPListenHostWith(l, makeEnv(socks))
			if err == nil || !strings.Contains(err.Error(), "22") {
				t.Fatalf("expected conflict on stacked link %s (%s), got %v", linkName, ip, err)
			}
		})
	}
}

func TestGuardWarnsWhenInputsCannotBeRead(t *testing.T) {
	l := mustTestListen(t, ":5201")
	eth0Attrs := netlink.NewLinkAttrs()
	eth0Attrs.Index = 2
	eth0Attrs.Name = "eth0"
	eth0 := &netlink.Dummy{LinkAttrs: eth0Attrs}
	unreadableTCP6Path := filepath.Join(t.TempDir(), "tcp6-dir")
	if err := os.Mkdir(unreadableTCP6Path, 0700); err != nil {
		t.Fatal(err)
	}

	baseEnv := func() tcpListenGuardEnv {
		return tcpListenGuardEnv{
			readTCP4:     func() ([]procTCPSocket, error) { return nil, nil },
			readTCP6:     func() ([]procTCPSocket, error) { return nil, nil },
			readEphRange: func() (uint16, uint16, error) { return 32768, 60999, nil },
			linkByName:   func(string) (netlink.Link, error) { return eth0, nil },
			linkList:     func() ([]netlink.Link, error) { return []netlink.Link{eth0}, nil },
			addrList:     func(netlink.Link, int) ([]net.IP, error) { return []net.IP{net.IPv4(192, 0, 2, 1)}, nil },
			procRoot:     t.TempDir(),
		}
	}

	cases := []struct {
		name    string
		mutate  func(*tcpListenGuardEnv)
		wantMsg string
	}{
		{
			name: "missing_proc_net_tcp",
			mutate: func(e *tcpListenGuardEnv) {
				e.readTCP4 = func() ([]procTCPSocket, error) {
					return readOneProcNetTCP("/nonexistent/thread-self/net/tcp", "/nonexistent/proc/net/tcp", false)
				}
			},
			wantMsg: "could not read /proc/net/tcp",
		},
		{
			name: "missing_proc_net_tcp6_ipv6_disabled_no_warning",
			mutate: func(e *tcpListenGuardEnv) {
				e.readTCP6 = func() ([]procTCPSocket, error) {
					return readOneProcNetTCP("/nonexistent/thread-self/net/tcp6", "/nonexistent/proc/net/tcp6", true)
				}
			},
			wantMsg: "",
		},
		{
			name: "unreadable_existing_proc_net_tcp6_warns",
			mutate: func(e *tcpListenGuardEnv) {
				e.readTCP6 = func() ([]procTCPSocket, error) {
					return readOneProcNetTCP("/nonexistent/thread-self/net/tcp6", unreadableTCP6Path, true)
				}
			},
			wantMsg: "could not read /proc/net/tcp6",
		},
		{
			name: "unreadable_ip_local_port_range",
			mutate: func(e *tcpListenGuardEnv) {
				e.readEphRange = func() (uint16, uint16, error) {
					return readEphemeralPortRange("/nonexistent/ip_local_port_range")
				}
			},
			wantMsg: "could not read ip_local_port_range",
		},
		{
			name: "netlink_link_by_name_error",
			mutate: func(e *tcpListenGuardEnv) {
				e.linkByName = func(string) (netlink.Link, error) {
					return nil, errors.New("netlink LinkByName failed")
				}
			},
			wantMsg: "could not inspect device link",
		},
		{
			name: "netlink_link_list_error",
			mutate: func(e *tcpListenGuardEnv) {
				e.linkList = func() ([]netlink.Link, error) {
					return nil, errors.New("netlink LinkList failed")
				}
			},
			wantMsg: "could not list network links",
		},
		{
			name: "netlink_addr_list_error",
			mutate: func(e *tcpListenGuardEnv) {
				e.addrList = func(netlink.Link, int) ([]net.IP, error) {
					return nil, errors.New("netlink AddrList failed")
				}
			},
			wantMsg: "could not list addresses on link",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.WarnLevel)
			x := &Xdperf{
				cfg:    Config{Device: "eth0", TCPServer: true, TCPListen: ":5201"},
				Device: &net.Interface{Name: "eth0", Index: 2, MTU: 1500},
				Logger: zap.New(core),
			}
			env := baseEnv()
			tc.mutate(&env)
			if err := x.guardTCPListenHostWith(l, env); err != nil {
				t.Fatalf("expected warning rather than fatal error, got %v", err)
			}
			entries := logs.AllUntimed()
			if tc.wantMsg == "" {
				if len(entries) != 0 {
					t.Fatalf("logs = %+v, want no warnings", entries)
				}
				return
			}
			if len(entries) != 1 || !strings.Contains(entries[0].Message, tc.wantMsg) {
				t.Fatalf("logs = %+v, want 1 warning containing %q", entries, tc.wantMsg)
			}
		})
	}
}

func TestFindProcessesBySocketInodes(t *testing.T) {
	fakeProc := t.TempDir()
	makePID := func(pid, comm string, links map[string]string) {
		t.Helper()
		fdDir := filepath.Join(fakeProc, pid, "fd")
		if err := os.MkdirAll(fdDir, 0700); err != nil {
			t.Fatal(err)
		}
		if comm != "" {
			if err := os.WriteFile(filepath.Join(fakeProc, pid, "comm"), []byte(comm+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for fd, target := range links {
			if err := os.Symlink(target, filepath.Join(fdDir, fd)); err != nil {
				t.Fatal(err)
			}
		}
	}

	makePID("101", "sshd", map[string]string{"3": "socket:[11111]", "4": "pipe:[99999]"})
	makePID("102", "sshd", map[string]string{"5": "socket:[22222]"})
	makePID("205", "curl", map[string]string{"6": "socket:[33333]"})
	if err := os.Mkdir(filepath.Join(fakeProc, "net"), 0700); err != nil {
		t.Fatal(err)
	}

	portInodes := map[uint16][]uint64{
		22:    {11111, 22222},
		45120: {33333},
		5201:  {44444},
	}
	got := findProcessesBySocketInodes(fakeProc, portInodes)
	formatted := formatGuardPorts([]uint16{22, 45120, 5201}, portInodes, got)
	const want = "22 (sshd), 45120 (curl), 5201"
	if formatted != want {
		t.Fatalf("formatted = %q, want %q", formatted, want)
	}
}

func TestGuardTCPListenHostInNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	defer func() {
		if err := netns.Set(orig); err != nil {
			t.Fatal(err)
		}
	}()

	addLink := func(l netlink.Link, cidr string) {
		t.Helper()
		if l.Attrs().Name != "lo" {
			if err := netlink.LinkAdd(l); err != nil {
				t.Fatalf("LinkAdd(%s): %v", l.Attrs().Name, err)
			}
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatalf("LinkSetUp(%s): %v", l.Attrs().Name, err)
		}
		if cidr != "" {
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				t.Fatal(err)
			}
			addr.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(l, addr); err != nil {
				t.Fatalf("AddrAdd(%s, %s): %v", l.Attrs().Name, cidr, err)
			}
		}
	}

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	addLink(lo, "")

	br0 := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}
	addLink(br0, "192.0.2.10/24")
	g0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "g0", MasterIndex: br0.Attrs().Index}}
	addLink(g0, "192.0.2.1/24")
	g0Vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "g0.100", ParentIndex: g0.Attrs().Index}, VlanId: 100}
	addLink(g0Vlan, "198.51.100.1/24")
	mgmt0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mgmt0"}}
	addLink(mgmt0, "203.0.113.10/24")

	dev, err := net.InterfaceByName("g0")
	if err != nil {
		t.Fatal(err)
	}

	runGuard := func(listenSpec string) ([]observer.LoggedEntry, error) {
		core, logs := observer.New(zapcore.DebugLevel)
		x := &Xdperf{
			cfg:    Config{Device: "g0", TCPServer: true, TCPListen: listenSpec},
			Device: dev,
			Logger: zap.New(core),
		}
		l, err := x.resolveTCPListen()
		if err != nil {
			t.Fatalf("resolveTCPListen(%q): %v", listenSpec, err)
		}
		err = x.guardTCPListenHost(l)
		return logs.AllUntimed(), err
	}

	dialSelf := func(addr string) (net.Listener, net.Conn, net.Conn) {
		t.Helper()
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				accepted <- c
			}
		}()
		cli, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		srv := <-accepted
		return ln, cli, srv
	}

	// An active connection on unrelated mgmt0 must not block --device g0.
	mgmtLn, mgmtCli, mgmtSrv := dialSelf("203.0.113.10:2222")
	defer mgmtLn.Close()
	defer mgmtCli.Close()
	defer mgmtSrv.Close()
	if logs, err := runGuard(":2222,5201"); err != nil || len(logs) != 0 {
		t.Fatalf("clean g0 with active mgmt0 connection: err=%v logs=%+v", err, logs)
	}

	// A live connection on bridge master br0 (192.0.2.10) or VLAN g0.100 (198.51.100.1)
	// must block any-address listen on slave/parent g0 even without --tcp-vlan-id.
	brLn, brCli, brSrv := dialSelf("192.0.2.10:6100")
	if _, err := runGuard(":6100"); err == nil || !strings.Contains(err.Error(), "6100") {
		t.Fatalf("expected bridge master connection on 6100 to block g0, got %v", err)
	}
	brCli.Close()
	brSrv.Close()
	brLn.Close()

	vlanLn, vlanCli, vlanSrv := dialSelf("198.51.100.1:6200")
	if _, err := runGuard(":6200"); err == nil || !strings.Contains(err.Error(), "6200") {
		t.Fatalf("expected VLAN child connection on 6200 to block g0, got %v", err)
	}
	vlanCli.Close()
	vlanSrv.Close()
	vlanLn.Close()

	// Start a listener on 192.0.2.1:5201: warns on LISTEN, does not fail.
	ln, cli, srvConn := dialSelf("192.0.2.1:5201")
	defer ln.Close()
	defer cli.Close()
	defer srvConn.Close()

	_, err = runGuard(":5200-5202")
	if err == nil || !strings.Contains(err.Error(), "5201") || !strings.Contains(err.Error(), ":5200,5202") {
		t.Fatalf("with ESTABLISHED: err=%v, want refusal naming 5201 and :5200,5202", err)
	}
	cliPort := cli.LocalAddr().(*net.TCPAddr).Port
	_, err = runGuard(fmt.Sprintf(":%d", cliPort))
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%d", cliPort)) || !strings.Contains(err.Error(), "ephemeral port range") {
		t.Fatalf("with outgoing ESTABLISHED port %d: err=%v, want ephemeral warning", cliPort, err)
	}
	if _, err := runGuard(":5200,5202"); err != nil {
		t.Fatalf("excluding 5201 should pass: %v", err)
	}
}

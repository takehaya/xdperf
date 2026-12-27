package xdperf

import (
	"encoding/binary"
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
	const stdEph = "32768\t60999\n"

	t.Run("clean_namespace_no_error_or_warnings", func(t *testing.T) {
		l := mustTestListen(t, ":5201")
		rep := checkTCPListenHostState(l, devV4, nil, stdEph)
		if len(rep.openPorts) != 0 || len(rep.listenPorts) != 0 || rep.ephemeralOverlap != 0 {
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
		rep := checkTCPListenHostState(l, devV4, sockets, stdEph)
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
		rep := checkTCPListenHostState(l, devV4, sockets, stdEph)
		if len(rep.openPorts) != 0 {
			t.Fatalf("excluded port 22 still matched: %v", rep.openPorts)
		}
		if !reflect.DeepEqual(rep.listenPorts, []uint16{80}) {
			t.Fatalf("listenPorts = %v, want [80]", rep.listenPorts)
		}
		if rep.ephemeralOverlap != 60999-32768+1 {
			t.Fatalf("ephemeralOverlap = %d, want 28232", rep.ephemeralOverlap)
		}
		listenWarn := tcpListenHostListenWarning(l, "eth0", rep.listenPorts)
		for _, want := range []string{"80", "LISTEN", "not the host service", "eth0"} {
			if !strings.Contains(listenWarn, want) {
				t.Errorf("listen warning %q missing %q", listenWarn, want)
			}
		}
		ephWarn := tcpListenEphemeralWarning(l, "eth0", rep.ephemeralOverlap, rep.ephemeralLo, rep.ephemeralHi)
		for _, want := range []string{"28232 port(s)", "32768-60999", "outgoing TCP connections", "eth0"} {
			if !strings.Contains(ephWarn, want) {
				t.Errorf("ephemeral warning %q missing %q", ephWarn, want)
			}
		}
	})

	t.Run("every_open_state_blocks_while_time_wait_and_close_do_not", func(t *testing.T) {
		l := mustTestListen(t, "192.0.2.1:5201")
		openStates := []uint8{
			linuxTCPEstablished, linuxTCPSynSent, linuxTCPSynRecv,
			linuxTCPFinWait1, linuxTCPFinWait2, linuxTCPCloseWait,
			linuxTCPLastAck, linuxTCPClosing, linuxTCPNewSynRecv,
		}
		for _, st := range openStates {
			rep := checkTCPListenHostState(l, nil, []procTCPSocket{
				{localIP: net.IPv4(192, 0, 2, 1), localPort: 5201, state: st, inode: 1},
			}, stdEph)
			if len(rep.openPorts) != 1 || rep.openPorts[0] != 5201 {
				t.Errorf("state %#02x did not trigger open-connection guard: %+v", st, rep)
			}
		}
		for _, st := range []uint8{linuxTCPTimeWait, linuxTCPClose} {
			rep := checkTCPListenHostState(l, nil, []procTCPSocket{
				{localIP: net.IPv4(192, 0, 2, 1), localPort: 5201, state: st, inode: 0},
			}, stdEph)
			if len(rep.openPorts) != 0 || len(rep.listenPorts) != 0 {
				t.Errorf("closed/time-wait state %#02x should not block or warn: %+v", st, rep)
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

		// IPv4 wildcard on eth0: blocked by dual-stack ::ffff:192.0.2.1:8080, NOT by IPv6 [2001:db8::1]:22,
		// warns on [::]:8080 and 0.0.0.0:9000, does NOT warn on 127.0.0.54:53.
		l4 := mustTestListen(t, ":1-10000")
		rep4 := checkTCPListenHostState(l4, devV4, sockets, stdEph)
		if !reflect.DeepEqual(rep4.openPorts, []uint16{8080}) {
			t.Fatalf("v4 openPorts = %v, want [8080]", rep4.openPorts)
		}
		if !reflect.DeepEqual(rep4.listenPorts, []uint16{8080, 9000}) {
			t.Fatalf("v4 listenPorts = %v, want [8080 9000]", rep4.listenPorts)
		}

		// IPv6 wildcard on eth0: blocked by [2001:db8::1]:22, NOT by ::ffff:192.0.2.1:8080,
		// warns on [::]:8080, NOT on IPv4-only 0.0.0.0:9000.
		l6 := mustTestListen(t, "[::]:1-10000")
		rep6 := checkTCPListenHostState(l6, devV6, sockets, stdEph)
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

	t.Run("partial_ephemeral_overlap_and_single_port_fallback_hint", func(t *testing.T) {
		l := mustTestListen(t, "192.0.2.1:22,32768-32770,60999-61005")
		rep := checkTCPListenHostState(l, nil, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPSynSent, inode: 500},
		}, stdEph)
		if rep.ephemeralOverlap != 4 {
			t.Fatalf("ephemeralOverlap = %d, want 4", rep.ephemeralOverlap)
		}
		err := tcpListenHostOpenError(l, "eth0", rep, map[uint64][]string{500: {"ssh"}})
		if err == nil || !strings.Contains(err.Error(), "192.0.2.1:32768-32770,60999-61005") {
			t.Fatalf("err = %v, want exact remaining range hint", err)
		}

		// Single-port spec where nothing remains after exclusion falls back to 1-21,23-65535.
		lSingle := mustTestListen(t, "192.0.2.1:22")
		repSingle := checkTCPListenHostState(lSingle, nil, []procTCPSocket{
			{localIP: net.IPv4(192, 0, 2, 1), localPort: 22, state: linuxTCPEstablished, inode: 0},
		}, stdEph)
		errSingle := tcpListenHostOpenError(lSingle, "eth0", repSingle, nil)
		if errSingle == nil || !strings.Contains(errSingle.Error(), "--tcp-listen 192.0.2.1:1-21,23-65535") {
			t.Fatalf("single-port fallback err = %v", errSingle)
		}

		// Highly fragmented remaining bitmap (>8 ranges) falls back to 1-21,23-65535,
		// and >16 open/LISTEN ports summarize the tail cleanly.
		lAll := mustTestListen(t, ":1-65535")
		var manyOpen []procTCPSocket
		for i := uint16(1); i <= 20; i++ {
			port := i * 10
			manyOpen = append(manyOpen,
				procTCPSocket{localIP: net.IPv4(192, 0, 2, 1), localPort: port, state: linuxTCPEstablished, inode: uint64(i)},
				procTCPSocket{localIP: net.IPv4zero, localPort: port, state: linuxTCPListen, inode: uint64(100 + i)},
			)
		}
		repMany := checkTCPListenHostState(lAll, devV4, manyOpen, stdEph)
		errMany := tcpListenHostOpenError(lAll, "eth0", repMany, nil)
		if errMany == nil || !strings.Contains(errMany.Error(), "and 4 more") || !strings.Contains(errMany.Error(), "--tcp-listen :1-21,23-65535") {
			t.Fatalf("many-port open err = %v", errMany)
		}
		warnMany := tcpListenHostListenWarning(lAll, "eth0", repMany.listenPorts)
		if !strings.Contains(warnMany, "and 4 more") {
			t.Fatalf("many-port listen warning = %q", warnMany)
		}
	})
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
	formatted := formatOpenPortsWithProcs([]uint16{22, 45120, 5201}, portInodes, got)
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

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	g0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "g0"}}
	if err := netlink.LinkAdd(g0); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(g0); err != nil {
		t.Fatal(err)
	}
	addr, err := netlink.ParseAddr("192.0.2.1/24")
	if err != nil {
		t.Fatal(err)
	}
	addr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(g0, addr); err != nil {
		t.Fatal(err)
	}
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

	// Clean namespace: even port 22 has no host SSH session here.
	if logs, err := runGuard(":22,5201"); err != nil || len(logs) != 0 {
		t.Fatalf("clean netns: err=%v logs=%+v", err, logs)
	}

	// Start a listener on 192.0.2.1:5201: warns on LISTEN, does not fail.
	ln, err := net.Listen("tcp4", "192.0.2.1:5201")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if logs, err := runGuard(":5201"); err != nil || len(logs) != 1 || !strings.Contains(logs[0].Message, "5201") {
		t.Fatalf("with LISTEN: err=%v logs=%+v", err, logs)
	}

	// Establish a live connection to 192.0.2.1:5201: refuses to start, names port,
	// and succeeds once 5201 is excluded.
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	cli, err := net.Dial("tcp4", "192.0.2.1:5201")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srvConn := <-accepted
	defer srvConn.Close()

	_, err = runGuard(":5200-5202")
	if err == nil || !strings.Contains(err.Error(), "5201") || !strings.Contains(err.Error(), ":5200,5202") {
		t.Fatalf("with ESTABLISHED: err=%v, want refusal naming 5201 and :5200,5202", err)
	}
	cliPort := cli.LocalAddr().(*net.TCPAddr).Port
	_, err = runGuard(fmt.Sprintf(":%d", cliPort))
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%d", cliPort)) {
		t.Fatalf("with outgoing ESTABLISHED port %d: err=%v", cliPort, err)
	}
	if _, err := runGuard(":5200,5202"); err != nil {
		t.Fatalf("excluding 5201 should pass: %v", err)
	}
}

package xdperf

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// Linux TCP socket states from include/net/tcp_states.h, encoded in column 4
// ("st") of /proc/net/tcp and /proc/net/tcp6 as two hex digits.
const (
	linuxTCPEstablished uint8 = 0x01
	linuxTCPSynSent     uint8 = 0x02
	linuxTCPSynRecv     uint8 = 0x03
	linuxTCPFinWait1    uint8 = 0x04
	linuxTCPFinWait2    uint8 = 0x05
	linuxTCPTimeWait    uint8 = 0x06
	linuxTCPClose       uint8 = 0x07
	linuxTCPCloseWait   uint8 = 0x08
	linuxTCPLastAck     uint8 = 0x09
	linuxTCPListen      uint8 = 0x0A
	linuxTCPClosing     uint8 = 0x0B
	linuxTCPNewSynRecv  uint8 = 0x0C

	maxSuggestedListenRanges = 8
	maxDisplayedGuardPorts   = 16
)

// procTCPSocket is one socket entry parsed from /proc/net/tcp or /proc/net/tcp6.
type procTCPSocket struct {
	localIP   net.IP
	localPort uint16
	state     uint8
	inode     uint64
	fromTCP6  bool
}

// tcpListenHostCheck holds the pure comparison between a resolved --tcp-listen
// endpoint and the host's TCP sockets and ephemeral port range.
type tcpListenHostCheck struct {
	openPorts        []uint16
	openPortInodes   map[uint16][]uint64
	listenPorts      []uint16
	ephemeralOverlap int
	ephemeralLo      uint16
	ephemeralHi      uint16
}

// isLinuxTCPOpenState reports whether st is an in-progress or connected TCP
// state that xdp_rx_tcp_server would disrupt (answering peer segments with
// stray RST via XDP_TX or dropping peer RSTs). LISTEN is warned separately;
// CLOSE (unconnected) and TIME_WAIT (both FINs already exchanged, no owning
// socket) have no live transfer to cut.
func isLinuxTCPOpenState(st uint8) bool {
	switch st {
	case linuxTCPEstablished, linuxTCPSynSent, linuxTCPSynRecv,
		linuxTCPFinWait1, linuxTCPFinWait2, linuxTCPCloseWait,
		linuxTCPLastAck, linuxTCPClosing, linuxTCPNewSynRecv:
		return true
	default:
		return false
	}
}

// parseProcNetHexIP decodes the kernel's %08X native-endian 32-bit words from
// /proc/net/tcp (1 word) or /proc/net/tcp6 (4 words) into network byte order.
func parseProcNetHexIP(hexIP string, ipv6 bool) (net.IP, error) {
	words := 1
	if ipv6 {
		words = 4
	}
	if len(hexIP) != words*8 {
		return nil, fmt.Errorf("unexpected hex IP length %d in %q", len(hexIP), hexIP)
	}
	ip := make(net.IP, words*4)
	for i := 0; i < words; i++ {
		w, err := strconv.ParseUint(hexIP[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid hex IP %q: %w", hexIP, err)
		}
		binary.NativeEndian.PutUint32(ip[i*4:(i+1)*4], uint32(w))
	}
	return ip, nil
}

func parseProcNetTCPAddr(s string, ipv6 bool) (net.IP, uint16, error) {
	hexIP, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, fmt.Errorf("missing port separator in %q", s)
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid hex port %q: %w", hexPort, err)
	}
	ip, err := parseProcNetHexIP(hexIP, ipv6)
	if err != nil {
		return nil, 0, err
	}
	return ip, uint16(port), nil
}

func parseProcNetTCPLine(line string, ipv6 bool) (procTCPSocket, bool, error) {
	fields := strings.Fields(line)
	if len(fields) == 0 || fields[0] == "sl" {
		return procTCPSocket{}, false, nil
	}
	if len(fields) < 10 {
		return procTCPSocket{}, false, fmt.Errorf("short /proc/net/tcp row (%d fields)", len(fields))
	}
	ip, port, err := parseProcNetTCPAddr(fields[1], ipv6)
	if err != nil {
		return procTCPSocket{}, false, err
	}
	st, err := strconv.ParseUint(fields[3], 16, 8)
	if err != nil {
		return procTCPSocket{}, false, fmt.Errorf("invalid TCP state %q: %w", fields[3], err)
	}
	inode, err := strconv.ParseUint(fields[9], 10, 64)
	if err != nil {
		return procTCPSocket{}, false, fmt.Errorf("invalid socket inode %q: %w", fields[9], err)
	}
	return procTCPSocket{
		localIP:   ip,
		localPort: port,
		state:     uint8(st),
		inode:     inode,
		fromTCP6:  ipv6,
	}, true, nil
}

func parseProcNetTCP(r io.Reader, ipv6 bool) ([]procTCPSocket, error) {
	var out []procTCPSocket
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		sock, ok, err := parseProcNetTCPLine(sc.Text(), ipv6)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, sock)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseEphemeralPortRange(s string) (uint16, uint16, bool) {
	var lo, hi int
	if _, err := fmt.Sscan(s, &lo, &hi); err != nil {
		return 0, 0, false
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, false
	}
	return uint16(lo), uint16(hi), true
}

func hasTCPListenPort(ports *[2048]uint32, port uint16) bool {
	return port != 0 && ports[port>>5]&(1<<(port&31)) != 0
}

func countListenPortsInRange(ports *[2048]uint32, lo, hi uint16) int {
	if lo == 0 || lo > hi {
		return 0
	}
	n := 0
	for p := uint32(lo); p <= uint32(hi); p++ {
		if ports[p>>5]&(1<<(p&31)) != 0 {
			n++
		}
	}
	return n
}

func ipInList(ip net.IP, list []net.IP) bool {
	for _, cand := range list {
		if cand.Equal(ip) {
			return true
		}
	}
	return false
}

// socketMatchesTargetAddr reports whether a concrete socket address belongs to
// the responder's IP family and either equals the explicit listen IP or is
// assigned to the attached device when listening on all addresses. Dual-stack
// IPv4 connections in /proc/net/tcp6 carry ::ffff:a.b.c.d, where To4() != nil.
func socketMatchesTargetAddr(l *tcpListen, deviceIPs []net.IP, localIP net.IP) bool {
	isV4 := localIP.To4() != nil
	if (l.ipVersion == 4) != isV4 {
		return false
	}
	if !l.any {
		return localIP.Equal(l.ip)
	}
	return ipInList(localIP, deviceIPs)
}

func listenSocketMatchesTargetAddr(l *tcpListen, deviceIPs []net.IP, s procTCPSocket) bool {
	if s.localIP.IsUnspecified() {
		// 0.0.0.0 in /proc/net/tcp is IPv4-only; [::] in /proc/net/tcp6 also
		// accepts IPv4 on dual-stack listeners (e.g. Go's net.Listen("tcp", ":p")).
		return s.fromTCP6 || l.ipVersion == 4
	}
	return socketMatchesTargetAddr(l, deviceIPs, s.localIP)
}

func addUniqueUint16(seen map[uint16]struct{}, list *[]uint16, v uint16) {
	if _, ok := seen[v]; !ok {
		seen[v] = struct{}{}
		*list = append(*list, v)
	}
}

func recordOpenHostSocket(res *tcpListenHostCheck, seen map[uint16]struct{}, port uint16, inode uint64) {
	addUniqueUint16(seen, &res.openPorts, port)
	if inode != 0 {
		if res.openPortInodes == nil {
			res.openPortInodes = make(map[uint16][]uint64)
		}
		res.openPortInodes[port] = append(res.openPortInodes[port], inode)
	}
}

// checkTCPListenHostState compares l against parsed host TCP sockets and the
// raw ip_local_port_range text without touching /proc or netlink.
func checkTCPListenHostState(l *tcpListen, deviceIPs []net.IP, sockets []procTCPSocket, ephRange string) tcpListenHostCheck {
	var res tcpListenHostCheck
	openSeen := make(map[uint16]struct{})
	listenSeen := make(map[uint16]struct{})

	for _, s := range sockets {
		if !hasTCPListenPort(&l.ports, s.localPort) {
			continue
		}
		if s.state == linuxTCPListen {
			if listenSocketMatchesTargetAddr(l, deviceIPs, s) {
				addUniqueUint16(listenSeen, &res.listenPorts, s.localPort)
			}
			continue
		}
		if isLinuxTCPOpenState(s.state) && socketMatchesTargetAddr(l, deviceIPs, s.localIP) {
			recordOpenHostSocket(&res, openSeen, s.localPort, s.inode)
		}
	}
	slices.Sort(res.openPorts)
	slices.Sort(res.listenPorts)

	if lo, hi, ok := parseEphemeralPortRange(ephRange); ok {
		res.ephemeralLo = lo
		res.ephemeralHi = hi
		res.ephemeralOverlap = countListenPortsInRange(&l.ports, lo, hi)
	}
	return res
}

func tcpListenHostPrefix(l *tcpListen) string {
	if l.any {
		if l.ipVersion == 6 {
			return "[::]:"
		}
		return ":"
	}
	if l.ipVersion == 6 {
		return "[" + l.ip.String() + "]:"
	}
	return l.ip.String() + ":"
}

func collectBitmapPortRanges(bm *[2048]uint32, limit int) ([]string, bool) {
	var ranges []string
	var p uint32 = 1
	for p <= 65535 {
		if bm[p>>5]&(1<<(p&31)) == 0 {
			p++
			continue
		}
		start := p
		for p <= 65535 && bm[p>>5]&(1<<(p&31)) != 0 {
			p++
		}
		end := p - 1
		if len(ranges) >= limit {
			return nil, false
		}
		if start == end {
			ranges = append(ranges, strconv.FormatUint(uint64(start), 10))
		} else {
			ranges = append(ranges, fmt.Sprintf("%d-%d", start, end))
		}
	}
	return ranges, len(ranges) > 0
}

// suggestTCPListenExcluding builds a concrete --tcp-listen argument with
// excludePorts removed, falling back to "<host>:1-21,23-65535" when nothing
// remains (e.g. single-port spec) or the result splits into too many ranges.
func suggestTCPListenExcluding(l *tcpListen, excludePorts []uint16) string {
	bm := l.ports
	for _, p := range excludePorts {
		bm[p>>5] &^= 1 << (p & 31)
	}
	prefix := tcpListenHostPrefix(l)
	if ranges, ok := collectBitmapPortRanges(&bm, maxSuggestedListenRanges); ok {
		return prefix + strings.Join(ranges, ",")
	}
	return prefix + "1-21,23-65535"
}

func procsForPort(inodes []uint64, inodeProcs map[uint64][]string) []string {
	if len(inodes) == 0 || len(inodeProcs) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var names []string
	for _, ino := range inodes {
		for _, name := range inodeProcs[ino] {
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

func formatOpenPortsWithProcs(ports []uint16, portInodes map[uint16][]uint64, inodeProcs map[uint64][]string) string {
	limit := min(len(ports), maxDisplayedGuardPorts)
	parts := make([]string, 0, limit+1)
	for _, p := range ports[:limit] {
		names := procsForPort(portInodes[p], inodeProcs)
		if len(names) > 0 {
			parts = append(parts, fmt.Sprintf("%d (%s)", p, strings.Join(names, ", ")))
		} else {
			parts = append(parts, strconv.FormatUint(uint64(p), 10))
		}
	}
	if len(ports) > limit {
		parts = append(parts, fmt.Sprintf("and %d more", len(ports)-limit))
	}
	return strings.Join(parts, ", ")
}

func formatListenPortList(ports []uint16) string {
	limit := min(len(ports), maxDisplayedGuardPorts)
	parts := make([]string, 0, limit+1)
	for _, p := range ports[:limit] {
		parts = append(parts, strconv.FormatUint(uint64(p), 10))
	}
	if len(ports) > limit {
		parts = append(parts, fmt.Sprintf("and %d more", len(ports)-limit))
	}
	return strings.Join(parts, ", ")
}

func tcpListenHostOpenError(l *tcpListen, devName string, rep tcpListenHostCheck, inodeProcs map[uint64][]string) error {
	if len(rep.openPorts) == 0 {
		return nil
	}
	target := l.ip.String()
	if l.any {
		target = devName
	}
	example := suggestTCPListenExcluding(l, rep.openPorts)
	return fmt.Errorf("--tcp-listen %q matches open host TCP connection(s) on %s at port(s) %s; "+
		"attaching the XDP responder would cut those connections. "+
		"Exclude the port(s) from --tcp-listen (for example --tcp-listen %s)",
		l.spec, target, formatOpenPortsWithProcs(rep.openPorts, rep.openPortInodes, inodeProcs), example)
}

func tcpListenHostListenWarning(l *tcpListen, devName string, listenPorts []uint16) string {
	if len(listenPorts) == 0 {
		return ""
	}
	return fmt.Sprintf("--tcp-listen %q overlaps host TCP LISTEN socket(s) on port(s) %s; "+
		"the XDP responder, not the host service, will answer new connections to them on %s",
		l.spec, formatListenPortList(listenPorts), devName)
}

func tcpListenEphemeralWarning(l *tcpListen, devName string, overlap int, lo, hi uint16) string {
	if overlap <= 0 {
		return ""
	}
	from := l.ip.String()
	if l.any {
		from = devName
	}
	return fmt.Sprintf("--tcp-listen %q overlaps %d port(s) of the host ephemeral port range %d-%d; "+
		"replies to the host's own outgoing TCP connections from %s would be taken by the XDP responder",
		l.spec, overlap, lo, hi, from)
}

func isNumericPID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSocketLinkInode(s string) (uint64, bool) {
	rest, ok := strings.CutPrefix(s, "socket:[")
	if !ok {
		return 0, false
	}
	num, ok := strings.CutSuffix(rest, "]")
	if !ok {
		return 0, false
	}
	inode, err := strconv.ParseUint(num, 10, 64)
	return inode, err == nil && inode != 0
}

func readPIDComm(procRoot, pid string) string {
	b, err := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func scanPIDSocketInodes(procRoot, pid string, targets map[uint64]struct{}, out map[uint64][]string) {
	fdDir := filepath.Join(procRoot, pid, "fd")
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return
	}
	commLoaded := false
	comm := ""
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err != nil {
			continue
		}
		inode, ok := parseSocketLinkInode(link)
		if !ok {
			continue
		}
		if _, want := targets[inode]; !want {
			continue
		}
		if !commLoaded {
			commLoaded = true
			comm = readPIDComm(procRoot, pid)
		}
		if comm != "" {
			out[inode] = append(out[inode], comm)
		}
	}
}

func collectTargetInodes(portInodes map[uint16][]uint64) map[uint64]struct{} {
	if len(portInodes) == 0 {
		return nil
	}
	targets := make(map[uint64]struct{})
	for _, inodes := range portInodes {
		for _, ino := range inodes {
			if ino != 0 {
				targets[ino] = struct{}{}
			}
		}
	}
	return targets
}

// findProcessesBySocketInodes maps target socket inodes to owning process
// names (from /proc/<pid>/comm). Called only on the error path when an open
// host connection conflicts with --tcp-listen; permission errors are ignored.
func findProcessesBySocketInodes(procRoot string, portInodes map[uint16][]uint64) map[uint64][]string {
	targets := collectTargetInodes(portInodes)
	if len(targets) == 0 {
		return nil
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	out := make(map[uint64][]string)
	for _, e := range entries {
		if e.IsDir() && isNumericPID(e.Name()) {
			scanPIDSocketInodes(procRoot, e.Name(), targets, out)
		}
	}
	return out
}

// readOneProcNetTCP prefers /proc/thread-self/net/* over /proc/net/* (/proc/self)
// so that a thread switched into a network namespace via setns reads that
// namespace's TCP table as well as processes started via ip netns exec.
func readOneProcNetTCP(primary, fallback string, ipv6 bool) ([]procTCPSocket, error) {
	f, err := os.Open(primary)
	if errors.Is(err, os.ErrNotExist) {
		f, err = os.Open(fallback)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	return parseProcNetTCP(f, ipv6)
}

func readHostProcNetTCP() ([]procTCPSocket, error) {
	s4, err := readOneProcNetTCP("/proc/thread-self/net/tcp", "/proc/net/tcp", false)
	if err != nil {
		return nil, err
	}
	s6, err := readOneProcNetTCP("/proc/thread-self/net/tcp6", "/proc/net/tcp6", true)
	if err != nil {
		return nil, err
	}
	return append(s4, s6...), nil
}

func appendLinkAddrs(dst []net.IP, link netlink.Link, family int) []net.IP {
	addrs, err := netlink.AddrList(link, family)
	if err != nil {
		return dst
	}
	for _, a := range addrs {
		dst = append(dst, a.IP)
	}
	return dst
}

// collectTCPListenDeviceIPs returns the addresses of x.Device (and any
// matching VLAN sub-interfaces when --tcp-vlan-id or --tcp-tunnel is active)
// whose traffic passes through xdp_rx_tcp_server when listening on all IPs.
func (x *Xdperf) collectTCPListenDeviceIPs(ipVersion uint8) []net.IP {
	if x.Device == nil {
		return nil
	}
	link, err := netlink.LinkByName(x.Device.Name)
	if err != nil {
		return nil
	}
	family := netlink.FAMILY_V6
	if ipVersion == 4 {
		family = netlink.FAMILY_V4
	}
	ips := appendLinkAddrs(nil, link, family)
	if x.cfg.TCPVlanID == 0 && !x.cfg.TCPTunnel {
		return ips
	}
	links, err := netlink.LinkList()
	if err != nil {
		return ips
	}
	parentIdx := link.Attrs().Index
	for _, cand := range links {
		v, ok := cand.(*netlink.Vlan)
		if !ok || v.ParentIndex != parentIdx {
			continue
		}
		if x.cfg.TCPTunnel || v.VlanId == x.cfg.TCPVlanID {
			ips = appendLinkAddrs(ips, cand, family)
		}
	}
	return ips
}

// guardTCPListenHost checks /proc TCP sockets and ip_local_port_range before
// attaching xdp_rx_tcp_server, refusing to cut open host connections and
// warning when LISTEN sockets or ephemeral ports overlap --tcp-listen.
func (x *Xdperf) guardTCPListenHost(l *tcpListen) error {
	sockets, err := readHostProcNetTCP()
	if err != nil {
		return fmt.Errorf("read host TCP sockets: %w", err)
	}
	var deviceIPs []net.IP
	if l.any {
		deviceIPs = x.collectTCPListenDeviceIPs(l.ipVersion)
	}
	var ephRaw string
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		ephRaw = string(b)
	}

	devName := x.cfg.Device
	if x.Device != nil && x.Device.Name != "" {
		devName = x.Device.Name
	}
	rep := checkTCPListenHostState(l, deviceIPs, sockets, ephRaw)
	if len(rep.openPorts) > 0 {
		procs := findProcessesBySocketInodes("/proc", rep.openPortInodes)
		return tcpListenHostOpenError(l, devName, rep, procs)
	}
	if msg := tcpListenHostListenWarning(l, devName, rep.listenPorts); msg != "" {
		x.Logger.Warn(msg,
			zap.String("listen", l.spec),
			zap.String("device", devName),
			zap.Uint16s("ports", rep.listenPorts),
		)
	}
	if msg := tcpListenEphemeralWarning(l, devName, rep.ephemeralOverlap, rep.ephemeralLo, rep.ephemeralHi); msg != "" {
		x.Logger.Warn(msg,
			zap.String("listen", l.spec),
			zap.String("device", devName),
			zap.Int("overlap_ports", rep.ephemeralOverlap),
			zap.Uint16("ephemeral_lo", rep.ephemeralLo),
			zap.Uint16("ephemeral_hi", rep.ephemeralHi),
		)
	}
	return nil
}

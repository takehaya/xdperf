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
	closingPorts     []uint16
	listenPorts      []uint16
	ephemeralOverlap int
	ephemeralLo      uint16
	ephemeralHi      uint16
}

// Live states (including CLOSE_WAIT and SYN_RECV / NEW_SYN_RECV handshakes)
// and owned sockets in closing states (inode != 0, such as a half-closed
// FIN_WAIT1 or FIN_WAIT2 after shutdown(SHUT_WR) that still receives data)
// block startup because xdp_rx_tcp_server would cut them with a stray RST via
// XDP_TX. Unowned sockets in closing states (FIN_WAIT1, FIN_WAIT2, CLOSING,
// LAST_ACK with inode 0 after close()) only warn so orphan teardown sockets do
// not block lab reruns; CLOSE and TIME_WAIT are ignored.
func isLinuxTCPLiveState(st uint8) bool {
	return st == linuxTCPEstablished || st == linuxTCPSynSent ||
		st == linuxTCPSynRecv || st == linuxTCPCloseWait || st == linuxTCPNewSynRecv
}

func isLinuxTCPClosingState(st uint8) bool {
	return st == linuxTCPFinWait1 || st == linuxTCPFinWait2 ||
		st == linuxTCPClosing || st == linuxTCPLastAck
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
	for i := range words {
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
		localIP: ip, localPort: port, state: uint8(st), inode: inode, fromTCP6: ipv6,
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
	return out, sc.Err()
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
		if hasTCPListenPort(ports, uint16(p)) {
			n++
		}
	}
	return n
}

// socketMatchesTargetAddr reports whether localIP belongs to l's IP family and
// equals l.ip (explicit listen) or an address on the device and its stacked
// links (any-address listen). Dual-stack IPv4 rows in tcp6 have To4() != nil.
func socketMatchesTargetAddr(l *tcpListen, deviceIPs []net.IP, localIP net.IP) bool {
	if (l.ipVersion == 4) != (localIP.To4() != nil) {
		return false
	}
	if !l.any {
		return localIP.Equal(l.ip)
	}
	return slices.ContainsFunc(deviceIPs, localIP.Equal)
}

func listenSocketMatchesTargetAddr(l *tcpListen, deviceIPs []net.IP, s procTCPSocket) bool {
	if s.localIP.IsUnspecified() {
		// 0.0.0.0 in tcp is IPv4-only; [::] in tcp6 also accepts dual-stack IPv4.
		return s.fromTCP6 || l.ipVersion == 4
	}
	return socketMatchesTargetAddr(l, deviceIPs, s.localIP)
}

func blocksTCPListenStartup(s procTCPSocket) bool {
	return isLinuxTCPLiveState(s.state) || (isLinuxTCPClosingState(s.state) && s.inode != 0)
}

// checkTCPListenHostState compares l against parsed host TCP sockets and the
// ephemeral port range [ephLo, ephHi] without touching /proc or netlink.
func checkTCPListenHostState(l *tcpListen, deviceIPs []net.IP, sockets []procTCPSocket, ephLo, ephHi uint16) tcpListenHostCheck {
	var res tcpListenHostCheck
	for _, s := range sockets {
		if !hasTCPListenPort(&l.ports, s.localPort) {
			continue
		}
		if s.state == linuxTCPListen {
			if listenSocketMatchesTargetAddr(l, deviceIPs, s) {
				res.listenPorts = append(res.listenPorts, s.localPort)
			}
			continue
		}
		if !socketMatchesTargetAddr(l, deviceIPs, s.localIP) {
			continue
		}
		switch {
		case blocksTCPListenStartup(s):
			res.openPorts = append(res.openPorts, s.localPort)
			if s.inode != 0 {
				if res.openPortInodes == nil {
					res.openPortInodes = make(map[uint16][]uint64)
				}
				res.openPortInodes[s.localPort] = append(res.openPortInodes[s.localPort], s.inode)
			}
		case isLinuxTCPClosingState(s.state):
			res.closingPorts = append(res.closingPorts, s.localPort)
		}
	}
	slices.Sort(res.openPorts)
	res.openPorts = slices.Compact(res.openPorts)
	slices.Sort(res.closingPorts)
	res.closingPorts = slices.Compact(res.closingPorts)
	slices.Sort(res.listenPorts)
	res.listenPorts = slices.Compact(res.listenPorts)

	if ephLo != 0 && ephLo <= ephHi {
		res.ephemeralLo = ephLo
		res.ephemeralHi = ephHi
		res.ephemeralOverlap = countListenPortsInRange(&l.ports, ephLo, ephHi)
	}
	return res
}

func collectBitmapPortRanges(bm *[2048]uint32, limit int) ([]string, int) {
	var ranges []string
	total := 0
	for p := uint32(1); p <= 65535; {
		if !hasTCPListenPort(bm, uint16(p)) {
			p++
			continue
		}
		start := p
		for p <= 65535 && hasTCPListenPort(bm, uint16(p)) {
			p++
		}
		end := p - 1
		total++
		if total <= limit {
			if start == end {
				ranges = append(ranges, strconv.FormatUint(uint64(start), 10))
			} else {
				ranges = append(ranges, fmt.Sprintf("%d-%d", start, end))
			}
		}
	}
	if total > limit {
		return nil, total
	}
	return ranges, total
}

// suggestTCPListenExcluding derives a --tcp-listen argument from l minus
// excludePorts and, when clearLo > 0 && clearLo <= clearHi, minus
// [clearLo, clearHi]. It returns the total remaining range count (0 when empty).
func suggestTCPListenExcluding(l *tcpListen, excludePorts []uint16, clearLo, clearHi uint16) (string, int) {
	bm := l.ports
	for _, p := range excludePorts {
		bm[p>>5] &^= 1 << (p & 31)
	}
	if clearLo > 0 && clearLo <= clearHi {
		for p := uint32(clearLo); p <= uint32(clearHi); p++ {
			bm[p>>5] &^= 1 << (p & 31)
		}
	}
	ranges, total := collectBitmapPortRanges(&bm, maxSuggestedListenRanges)
	if len(ranges) == 0 {
		return "", total
	}
	host, _, _ := net.SplitHostPort(l.spec)
	return net.JoinHostPort(host, strings.Join(ranges, ",")), total
}

func procsForPort(inodes []uint64, inodeProcs map[uint64][]string) []string {
	var names []string
	for _, ino := range inodes {
		names = append(names, inodeProcs[ino]...)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func formatGuardPorts(ports []uint16, portInodes map[uint16][]uint64, inodeProcs map[uint64][]string) string {
	limit := min(len(ports), maxDisplayedGuardPorts)
	parts := make([]string, 0, limit+1)
	for _, p := range ports[:limit] {
		if names := procsForPort(portInodes[p], inodeProcs); len(names) > 0 {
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

func ephemeralPortsInSlice(ports []uint16, lo, hi uint16) []uint16 {
	if lo == 0 || lo > hi {
		return nil
	}
	var out []uint16
	for _, p := range ports {
		if p >= lo && p <= hi {
			out = append(out, p)
		}
	}
	return out
}

func tcpListenHostOpenError(l *tcpListen, devName string, rep tcpListenHostCheck, inodeProcs map[uint64][]string) error {
	if len(rep.openPorts) == 0 {
		return nil
	}
	target := l.ip.String()
	if l.any {
		target = devName
	}
	plainPorts := formatGuardPorts(rep.openPorts, nil, nil)
	ephPorts := ephemeralPortsInSlice(rep.openPorts, rep.ephemeralLo, rep.ephemeralHi)

	var clearLo, clearHi uint16
	excluded := fmt.Sprintf("port(s) %s", plainPorts)
	excludeTarget := "the port(s)"
	if len(ephPorts) > 0 {
		clearLo, clearHi = rep.ephemeralLo, rep.ephemeralHi
		excluded = fmt.Sprintf("port(s) %s and ephemeral range %d-%d", plainPorts, clearLo, clearHi)
		excludeTarget = fmt.Sprintf("the port(s) and %d-%d", clearLo, clearHi)
	}
	example, numRanges := suggestTCPListenExcluding(l, rep.openPorts, clearLo, clearHi)

	var remedy string
	switch {
	case numRanges == 0:
		remedy = fmt.Sprintf("Removing %s leaves --tcp-listen empty; choose unused port(s) or a dedicated listen address", excluded)
	case example == "":
		remedy = fmt.Sprintf("Excluding %s splits --tcp-listen into %d ranges (too long to print); remove those port(s) from --tcp-listen",
			excluded, numRanges)
	default:
		remedy = fmt.Sprintf("Exclude %s from --tcp-listen (for example --tcp-listen %s)", excludeTarget, example)
	}

	if len(ephPorts) > 0 {
		remedy += fmt.Sprintf(". Port(s) %s are inside the host ephemeral port range %d-%d (outgoing host connections), "+
			"which --tcp-listen overlaps; exclude %d-%d from --tcp-listen, use a dedicated listen address, "+
			"or reserve listened ports with net.ipv4.ip_local_reserved_ports",
			formatGuardPorts(ephPorts, nil, nil), rep.ephemeralLo, rep.ephemeralHi, rep.ephemeralLo, rep.ephemeralHi)
	}

	return fmt.Errorf("--tcp-listen %q matches open host TCP connection(s) on %s at port(s) %s; "+
		"attaching the XDP responder would cut those connections. %s",
		l.spec, target, formatGuardPorts(rep.openPorts, rep.openPortInodes, inodeProcs), remedy)
}

func tcpListenHostClosingWarning(l *tcpListen, devName string, closingPorts []uint16) string {
	if len(closingPorts) == 0 {
		return ""
	}
	target := l.ip.String()
	if l.any {
		target = devName
	}
	return fmt.Sprintf("--tcp-listen %q overlaps closing host TCP socket(s) (FIN_WAIT1/FIN_WAIT2/CLOSING/LAST_ACK) on %s at port(s) %s; "+
		"the XDP responder will reset any remaining peer teardown packets on those port(s)",
		l.spec, target, formatGuardPorts(closingPorts, nil, nil))
}

func tcpListenHostListenWarning(l *tcpListen, devName string, listenPorts []uint16) string {
	if len(listenPorts) == 0 {
		return ""
	}
	return fmt.Sprintf("--tcp-listen %q overlaps host TCP LISTEN socket(s) on port(s) %s; "+
		"the XDP responder, not the host service, will answer new connections to them on %s",
		l.spec, formatGuardPorts(listenPorts, nil, nil), devName)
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
		"replies to the host's own outgoing TCP connections from %s would be taken by the XDP responder. "+
		"Exclude %d-%d, use a dedicated listen address, or reserve the ports with net.ipv4.ip_local_reserved_ports",
		l.spec, overlap, lo, hi, from, lo, hi)
}

func parseSocketLinkInode(s string) (uint64, bool) {
	num, ok := strings.CutPrefix(s, "socket:[")
	if !ok {
		return 0, false
	}
	num, ok = strings.CutSuffix(num, "]")
	if !ok {
		return 0, false
	}
	inode, err := strconv.ParseUint(num, 10, 64)
	return inode, err == nil && inode != 0
}

func scanPIDSocketInodes(procRoot, pid string, targets map[uint64]struct{}, out map[uint64][]string) {
	fdDir := filepath.Join(procRoot, pid, "fd")
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return
	}
	commLoaded, comm := false, ""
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
			b, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
			comm = strings.TrimSpace(string(b))
		}
		if comm != "" {
			out[inode] = append(out[inode], comm)
		}
	}
}

// findProcessesBySocketInodes maps target socket inodes to owning process
// names (from /proc/<pid>/comm). Called only on the error path when an open
// host connection conflicts with --tcp-listen; permission errors are ignored.
func findProcessesBySocketInodes(procRoot string, portInodes map[uint16][]uint64) map[uint64][]string {
	if len(portInodes) == 0 {
		return nil
	}
	targets := make(map[uint64]struct{})
	for _, inodes := range portInodes {
		for _, ino := range inodes {
			targets[ino] = struct{}{}
		}
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	out := make(map[uint64][]string)
	for _, e := range entries {
		if e.IsDir() {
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
		return nil, err
	}
	defer f.Close()
	return parseProcNetTCP(f, ipv6)
}

// stackedDeviceLinks returns root, its MasterIndex chain (bridge, bond, team),
// and every same-netns non-veth link whose ParentIndex is root or any reached
// link (VLANs of any VID, QinQ, macvlan, ipvlan), recursively. Veth sets
// ParentIndex to its peer's ifindex, and links whose lower device lives in
// another netns (such as a moved macvlan/VLAN or netkit) carry NetNsID >= 0.
func stackedDeviceLinks(root netlink.Link, links []netlink.Link) []netlink.Link {
	if root == nil {
		return nil
	}
	byIdx := make(map[int]netlink.Link, len(links)+1)
	children := make(map[int][]netlink.Link)
	for _, l := range links {
		a := l.Attrs()
		if a.Index > 0 {
			byIdx[a.Index] = l
		}
		if a.ParentIndex > 0 && a.NetNsID < 0 && !isVeth(l) {
			children[a.ParentIndex] = append(children[a.ParentIndex], l)
		}
	}
	seen := map[int]bool{root.Attrs().Index: true}
	queue := []netlink.Link{root}
	enqueue := func(l netlink.Link) {
		if idx := l.Attrs().Index; idx <= 0 || !seen[idx] {
			if idx > 0 {
				seen[idx] = true
			}
			queue = append(queue, l)
		}
	}
	for i := 0; i < len(queue); i++ {
		a := queue[i].Attrs()
		if m, ok := byIdx[a.MasterIndex]; ok && a.MasterIndex > 0 {
			enqueue(m)
		}
		for _, c := range children[a.Index] {
			enqueue(c)
		}
	}
	return queue
}

func netlinkLinkIPs(link netlink.Link, family int) ([]net.IP, error) {
	addrs, err := netlink.AddrList(link, family)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

func deviceOrVLANHasIP(root netlink.Link, vlanID, family int, ip net.IP) bool {
	var links []netlink.Link
	if vlanID != 0 {
		links, _ = netlink.LinkList()
	}
	for _, cand := range stackedDeviceLinks(root, links) {
		if cand != root {
			v, ok := cand.(*netlink.Vlan)
			if !ok || v.ParentIndex != root.Attrs().Index || v.VlanId != vlanID {
				continue
			}
		}
		ips, err := netlinkLinkIPs(cand, family)
		if err == nil && slices.ContainsFunc(ips, ip.Equal) {
			return true
		}
	}
	return false
}

type tcpListenGuardEnv struct {
	readTCP4     func() ([]procTCPSocket, error)
	readTCP6     func() ([]procTCPSocket, error)
	readEphRange func() (uint16, uint16, error)
	linkByName   func(string) (netlink.Link, error)
	linkList     func() ([]netlink.Link, error)
	addrList     func(netlink.Link, int) ([]net.IP, error)
	procRoot     string
}

func (x *Xdperf) collectTCPListenDeviceIPs(ipVersion uint8, devName string, env tcpListenGuardEnv) []net.IP {
	if devName == "" {
		x.Logger.Warn("device name unavailable; host TCP any-address check skipped")
		return nil
	}
	root, err := env.linkByName(devName)
	if err != nil {
		x.Logger.Warn("could not inspect device link; host TCP any-address check skipped",
			zap.String("device", devName), zap.Error(err))
		return nil
	}
	links, err := env.linkList()
	if err != nil {
		x.Logger.Warn("could not list network links; stacked-link host TCP check skipped",
			zap.String("device", devName), zap.Error(err))
	}
	family := netlink.FAMILY_V6
	if ipVersion == 4 {
		family = netlink.FAMILY_V4
	}
	var ips []net.IP
	for _, cand := range stackedDeviceLinks(root, links) {
		linkIPs, err := env.addrList(cand, family)
		if err != nil {
			x.Logger.Warn("could not list addresses on link; host TCP check may be incomplete",
				zap.String("link", cand.Attrs().Name), zap.Error(err))
			continue
		}
		ips = append(ips, linkIPs...)
	}
	return ips
}

// guardTCPListenHost checks /proc TCP sockets and ip_local_port_range before
// attaching xdp_rx_tcp_server, refusing to cut live host connections and
// warning when closing sockets, LISTEN sockets, or ephemeral ports overlap.
func (x *Xdperf) guardTCPListenHost(l *tcpListen) error {
	return x.guardTCPListenHostWith(l, tcpListenGuardEnv{
		readTCP4:     func() ([]procTCPSocket, error) { return readOneProcNetTCP("/proc/thread-self/net/tcp", "/proc/net/tcp", false) },
		readTCP6:     func() ([]procTCPSocket, error) { return readOneProcNetTCP("/proc/thread-self/net/tcp6", "/proc/net/tcp6", true) },
		readEphRange: func() (uint16, uint16, error) { return readEphemeralPortRange(linuxEphemeralPortRangePath) },
		linkByName:   netlink.LinkByName,
		linkList:     netlink.LinkList,
		addrList:     netlinkLinkIPs,
		procRoot:     "/proc",
	})
}

func (x *Xdperf) guardTCPListenHostWith(l *tcpListen, env tcpListenGuardEnv) error {
	devName := x.cfg.Device
	if x.Device != nil && x.Device.Name != "" {
		devName = x.Device.Name
	}
	s4, err := env.readTCP4()
	if err != nil {
		x.Logger.Warn("could not read /proc/net/tcp; host IPv4 TCP socket check skipped", zap.Error(err))
	}
	s6, err := env.readTCP6()
	// /proc/net/tcp6 is absent when IPv6 is disabled (ipv6.disable=1), in which
	// case there are no IPv6 or dual-stack sockets to miss.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		x.Logger.Warn("could not read /proc/net/tcp6; host IPv6 TCP socket check skipped", zap.Error(err))
	}
	var deviceIPs []net.IP
	if l.any {
		deviceIPs = x.collectTCPListenDeviceIPs(l.ipVersion, devName, env)
	}
	ephLo, ephHi, err := env.readEphRange()
	if err != nil {
		x.Logger.Warn("could not read ip_local_port_range; host ephemeral port overlap check skipped", zap.Error(err))
	}

	rep := checkTCPListenHostState(l, deviceIPs, append(s4, s6...), ephLo, ephHi)
	if len(rep.openPorts) > 0 {
		procs := findProcessesBySocketInodes(env.procRoot, rep.openPortInodes)
		return tcpListenHostOpenError(l, devName, rep, procs)
	}
	if msg := tcpListenHostClosingWarning(l, devName, rep.closingPorts); msg != "" {
		x.Logger.Warn(msg, zap.String("listen", l.spec), zap.String("device", devName), zap.Uint16s("ports", rep.closingPorts))
	}
	if msg := tcpListenHostListenWarning(l, devName, rep.listenPorts); msg != "" {
		x.Logger.Warn(msg, zap.String("listen", l.spec), zap.String("device", devName), zap.Uint16s("ports", rep.listenPorts))
	}
	if msg := tcpListenEphemeralWarning(l, devName, rep.ephemeralOverlap, rep.ephemeralLo, rep.ephemeralHi); msg != "" {
		x.Logger.Warn(msg,
			zap.String("listen", l.spec), zap.String("device", devName),
			zap.Int("overlap_ports", rep.ephemeralOverlap),
			zap.Uint16("ephemeral_lo", rep.ephemeralLo), zap.Uint16("ephemeral_hi", rep.ephemeralHi),
		)
	}
	return nil
}

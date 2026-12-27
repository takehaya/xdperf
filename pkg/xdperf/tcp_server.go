package xdperf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/probe"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
	"golang.org/x/text/message"
)

// tcpSrvState mirrors enum tcp_srv_state in src/xdp_tcp_server.h.
const (
	tcpSrvSynRcvd     uint8 = 1
	tcpSrvEstablished uint8 = 2
	tcpSrvLastAck     uint8 = 3
	tcpSrvFinWait     uint8 = 4
	tcpSrvTimeWait    uint8 = 5
	tcpSrvMaxResp     int   = 2048
	tcpTSOptLen       int   = 12 // NOP(2) + RFC 7323 Timestamps(10), mirrors TCP_TS_OPT_LEN
)

// tcpServerSweep holds what the control-plane sweeper removed from the flow
// table: the data plane has no timers, so entries whose last packet was lost
// are retired here (see sweepTCPServerFlows).
type tcpServerSweep struct {
	closedImplicit atomic.Uint64 // LAST_ACK entries whose final ACK never came
	synTimeouts    atomic.Uint64 // SYN_RCVD entries that never completed
}

// TCP responder (--tcp-server): see docs/ja/design_xdp_tcp.md section 12.
// The data plane is xdp_rx_tcp_server (src/xdp_tcp_server.h), attached to
// --device; this file resolves the listen address, fills tcp_srv_cfg_map and
// reports the statistics. There are no workers: everything is driven by the
// NIC's receive path.

// tcpListen is the resolved listen endpoint of a --tcp-server run.
type tcpListen struct {
	ipVersion   uint8
	ip          net.IP // unspecified when any == true
	any         bool
	ports       [2048]uint32
	portCount   int
	spec        string
	mss         uint16
	reqBytes    uint32
	respBytes   uint16
	closeAfter  uint32
	respPayload []byte
}

func parseTCPRespondSize(v string) (uint64, error) {
	s := strings.ToLower(v)
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult, num := uint64(1), s
	switch {
	case strings.HasSuffix(s, "k"):
		mult, num = 1000, strings.TrimSuffix(s, "k")
	case strings.HasSuffix(s, "m"):
		mult, num = 1000*1000, strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "g"):
		mult, num = 1000*1000*1000, strings.TrimSuffix(s, "g")
	}
	n, err := strconv.ParseUint(num, 10, 64)
	if err != nil || n == 0 || n > ^uint64(0)/mult {
		return 0, fmt.Errorf("invalid size %q", v)
	}
	return n * mult, nil
}

// ParseTCPRespond validates --tcp-respond Q:R, --tcp-close-after N, and
// --tcp-respond-file PATH. Returns reqBytes=0, respBytes=0 when spec is empty.
func ParseTCPRespond(spec string, closeAfter int, filePath string) (uint32, uint16, error) {
	if closeAfter < 0 || uint64(closeAfter) > math.MaxUint32 {
		return 0, 0, fmt.Errorf("--tcp-close-after must be in 0..%d", uint32(math.MaxUint32))
	}
	if spec == "" {
		if closeAfter > 0 {
			return 0, 0, fmt.Errorf("--tcp-close-after requires --tcp-respond")
		}
		if filePath != "" {
			return 0, 0, fmt.Errorf("--tcp-respond-file requires --tcp-respond")
		}
		return 0, 0, nil
	}
	qStr, rStr, ok := strings.Cut(spec, ":")
	if !ok || strings.Contains(rStr, ":") {
		return 0, 0, fmt.Errorf("--tcp-respond wants Q:R, got %q", spec)
	}
	q, err := parseTCPRespondSize(qStr)
	if err != nil || q > uint64(^uint32(0)) {
		return 0, 0, fmt.Errorf("invalid --tcp-respond request size %q: must be in 1..%d", qStr, ^uint32(0))
	}
	r, err := parseTCPRespondSize(rStr)
	if err != nil || r > uint64(tcpSrvMaxResp) {
		return 0, 0, fmt.Errorf("invalid --tcp-respond response size %q: single-segment responder supports 1..%d (use xdperf-sink -respond for larger responses)", rStr, tcpSrvMaxResp)
	}
	return uint32(q), uint16(r), nil
}

func parseTCPListenHost(host string) (net.IP, error) {
	if host == "" {
		return net.IPv4zero.To4(), nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("not an IP address: %q", host)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4, nil
	}
	return ip, nil
}

func parseTCPPort(s string) (uint16, error) {
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("port must be in 1..65535: %q", s)
	}
	return uint16(p), nil
}

func parseTCPPortRange(tok, loStr, hiStr string) (uint16, uint16, error) {
	if strings.Contains(hiStr, "-") {
		return 0, 0, fmt.Errorf("invalid port range %q", tok)
	}
	lo, err := strconv.ParseUint(loStr, 10, 16)
	if err != nil || lo == 0 {
		return 0, 0, fmt.Errorf("port must be in 1..65535 in %q: %q", tok, loStr)
	}
	hi, err := strconv.ParseUint(hiStr, 10, 16)
	if err != nil || hi == 0 {
		return 0, 0, fmt.Errorf("port must be in 1..65535 in %q: %q", tok, hiStr)
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("inverted port range %q", tok)
	}
	return uint16(lo), uint16(hi), nil
}

func parseTCPPortToken(tok string) (uint16, uint16, error) {
	if loStr, hiStr, ok := strings.Cut(tok, "-"); ok {
		return parseTCPPortRange(tok, loStr, hiStr)
	}
	p, err := parseTCPPort(tok)
	if err != nil {
		return 0, 0, err
	}
	return p, p, nil
}

func setTCPListenPortRange(bitmap *[2048]uint32, lo, hi uint16) int {
	added := 0
	for p := uint32(lo); p <= uint32(hi); p++ {
		word := p >> 5
		mask := uint32(1) << (p & 31)
		if bitmap[word]&mask == 0 {
			bitmap[word] |= mask
			added++
		}
	}
	return added
}

// ParseTCPListen splits "[ip]:port". An empty host means any IPv4 address,
// "::" (written "[::]:port") any IPv6 address.
func ParseTCPListen(s string) (net.IP, uint16, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return nil, 0, err
	}
	port, err := parseTCPPort(portStr)
	if err != nil {
		return nil, 0, err
	}
	ip, err := parseTCPListenHost(host)
	if err != nil {
		return nil, 0, err
	}
	return ip, port, nil
}

// ParseTCPListenSpec splits "[ip]:port[,port|lo-hi...]". It populates a
// 65536-bit port bitmap and returns the distinct port count.
func ParseTCPListenSpec(s string) (net.IP, [2048]uint32, int, error) {
	var bitmap [2048]uint32
	host, portSpec, err := net.SplitHostPort(s)
	if err != nil {
		return nil, bitmap, 0, err
	}
	ip, err := parseTCPListenHost(host)
	if err != nil {
		return nil, bitmap, 0, err
	}
	if portSpec == "" {
		return nil, bitmap, 0, fmt.Errorf("empty port specification")
	}
	count := 0
	for _, tok := range strings.Split(portSpec, ",") {
		if tok == "" {
			return nil, bitmap, 0, fmt.Errorf("empty port entry in %q", portSpec)
		}
		lo, hi, err := parseTCPPortToken(tok)
		if err != nil {
			return nil, bitmap, 0, err
		}
		count += setTCPListenPortRange(&bitmap, lo, hi)
	}
	return ip, bitmap, count, nil
}

func (x *Xdperf) resolveTCPListen() (*tcpListen, error) {
	ip, ports, portCount, err := ParseTCPListenSpec(x.cfg.TCPListen)
	if err != nil {
		return nil, err
	}
	l := &tcpListen{ip: ip, ports: ports, portCount: portCount, spec: x.cfg.TCPListen, any: ip.IsUnspecified()}
	family := netlink.FAMILY_V6
	if ip.To4() != nil {
		l.ipVersion = 4
		family = netlink.FAMILY_V4
	} else {
		l.ipVersion = 6
	}

	mss, err := x.resolveTCPServerMSS(l.ipVersion)
	if err != nil {
		return nil, err
	}
	l.mss = mss

	if err := x.resolveTCPServerRespond(l); err != nil {
		return nil, err
	}

	if !l.any {
		x.warnMissingTCPListenAddr(ip, family)
	}
	return l, nil
}

func (x *Xdperf) effectiveTCPServerMSS(l *tcpListen) int {
	eff := int(l.mss)
	if x.Device != nil && x.Device.MTU > 0 {
		ipLen := 20
		if l.ipVersion == 6 {
			ipLen = 40
		}
		if maxMSS := x.Device.MTU - tcpHeaderLen - ipLen; maxMSS < eff {
			eff = maxMSS
		}
	}
	return eff
}

// tcpTunnelKindMaxOverhead lists the largest L3-MTU overhead (bytes beyond the
// inner IP + 20B TCP + 12B Timestamps headers) accepted by xdp_rx_tcp_server
// for each symmetric tunnel kind when --tcp-tunnel is enabled.
var tcpTunnelKindMaxOverhead = [...]struct {
	name        string
	maxOverhead int
}{
	{"QinQ", 4},     // 2nd outer 802.1Q tag
	{"MPLS", 8},     // outer QinQ(4) + single MPLS label(4)
	{"IPIP", 52},    // outer QinQ(4) + outer IPv6(40) + encap limit(8)
	{"GTP-U", 60},   // outer QinQ(4) + outer IPv6(40) + UDP(8) + GTP-U(8)
	{"GRE", 78},     // outer QinQ(4) + IPv6(40) + encap limit(8) + keyed GRE(8) + inner Eth+802.1Q(18)
	{"VXLAN", 78},   // outer QinQ(4) + outer IPv6(40) + UDP(8) + VXLAN(8) + inner Eth+802.1Q(18)
	{"GENEVE", 142}, // outer QinQ(4) + outer IPv6(40) + UDP(8) + GENEVE(8+64) + inner Eth+802.1Q(18)
}

func loadTCPRespondFile(path, spec string, respBytes uint16) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat --tcp-respond-file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("--tcp-respond-file %q is not a regular file (mode %s)", path, fi.Mode().Type())
	}
	if fi.Size() != int64(respBytes) {
		return nil, fmt.Errorf("--tcp-respond-file %q has size %d bytes, want exact R=%d from --tcp-respond %s",
			path, fi.Size(), respBytes, spec)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open --tcp-respond-file %q: %w", path, err)
	}
	defer f.Close()
	if ffi, err := f.Stat(); err != nil {
		return nil, fmt.Errorf("stat opened --tcp-respond-file %q: %w", path, err)
	} else if !ffi.Mode().IsRegular() {
		return nil, fmt.Errorf("--tcp-respond-file %q is not a regular file (mode %s)", path, ffi.Mode().Type())
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(respBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read --tcp-respond-file %q: %w", path, err)
	}
	if len(raw) != int(respBytes) {
		return nil, fmt.Errorf("--tcp-respond-file %q read %d bytes, want exact R=%d from --tcp-respond %s",
			path, len(raw), respBytes, spec)
	}
	return raw, nil
}

func (x *Xdperf) warnTCPTunnelRespondMTU(l *tcpListen) {
	if !x.cfg.TCPTunnel || x.Device == nil || x.Device.MTU <= 0 {
		return
	}
	ipLen := 20
	if l.ipVersion == 6 {
		ipLen = 40
	}
	baseHdr := ipLen + tcpHeaderLen + tcpTSOptLen
	var kinds []string
	var maxByKind map[string]int
	for _, tk := range tcpTunnelKindMaxOverhead {
		if baseHdr+int(l.respBytes)+tk.maxOverhead > x.Device.MTU {
			if maxByKind == nil {
				maxByKind = make(map[string]int)
			}
			kinds = append(kinds, tk.name)
			maxByKind[tk.name] = max(x.Device.MTU-baseHdr-tk.maxOverhead, 0)
		}
	}
	if len(kinds) > 0 {
		x.Logger.Warn("response size with worst-case tunnel headers and Timestamps may exceed device MTU",
			zap.Uint16("resp_bytes", l.respBytes),
			zap.Int("mtu", x.Device.MTU),
			zap.Strings("tunnel_kinds", kinds),
			zap.Any("max_resp_bytes_by_kind", maxByKind),
		)
	}
}

// A veth copy of a kernel TCP segment typically leaves less than 64 B.
// This is only a warning threshold: generic XDP tailroom varies by driver,
// and Q cannot predict how much payload the last request segment carries.
const tcpRespondTailroomMargin = 64

func tcpRespondTailroomWarning(respBytes uint16, mode XDPMode, dev netlink.Link) string {
	if respBytes <= tcpRespondTailroomMargin {
		return ""
	}
	// An attach without a mode flag can select generic even without a retry.
	if mode == XDPModeAuto && dev != nil {
		if xdp := dev.Attrs().Xdp; xdp != nil && probe.XDPAttachMode(xdp.AttachMode) == probe.XDPAttachModeSKB {
			mode = XDPModeGeneric
		}
	}
	veth := isVeth(dev)
	var path string
	switch {
	case veth && mode == XDPModeGeneric:
		path = "veth in generic XDP mode"
	case veth:
		path = "veth"
	case mode == XDPModeGeneric:
		path = "generic XDP"
	default:
		return ""
	}
	return fmt.Sprintf("--tcp-respond on %s may run out of tailroom (build_errors, no response) "+
		"if the segment that completes the request carries less than %d B of payload (the response size R). "+
		"Failure is likely when the payload is much smaller than R, as on resends triggered by pure ACKs. "+
		"Keep R no larger than the last request segment's payload or use native XDP on a physical NIC. "+
		"See docs/cli.md#tcp-and-mixed-modes", path, respBytes)
}

func (x *Xdperf) warnTCPRespondTailroom(respBytes uint16, mode XDPMode) {
	if respBytes <= tcpRespondTailroomMargin {
		return
	}
	dev, _ := netlink.LinkByIndex(x.Device.Index)
	if msg := tcpRespondTailroomWarning(respBytes, mode, dev); msg != "" {
		x.Logger.Warn(msg, zap.String("device", x.Device.Name), zap.Uint16("resp_bytes", respBytes))
	}
}

// resolveTCPServerRespond validates --tcp-respond against the resolved MSS
// (reserving 12 bytes for RFC 7323 Timestamps), warns when tunnel encapsulation
// overhead could exceed MTU, and loads any --tcp-respond-file payload into l.
func (x *Xdperf) resolveTCPServerRespond(l *tcpListen) error {
	reqBytes, respBytes, err := ParseTCPRespond(x.cfg.TCPRespond, x.cfg.TCPCloseAfter, x.cfg.TCPRespondFile)
	if err != nil {
		return err
	}
	if respBytes == 0 {
		return nil
	}
	effMSS := x.effectiveTCPServerMSS(l)
	if int(respBytes) > effMSS {
		return fmt.Errorf("--tcp-respond response size %d exceeds effective MSS %d (single-segment responder limit; use xdperf-sink -respond for multi-segment responses)", respBytes, effMSS)
	}
	maxWithTS := max(effMSS-tcpTSOptLen, 0)
	if int(respBytes) > maxWithTS {
		return fmt.Errorf("--tcp-respond response size %d exceeds %d (effective MSS %d minus %d bytes for RFC 7323 Timestamps, which any peer may negotiate)", respBytes, maxWithTS, effMSS, tcpTSOptLen)
	}
	l.reqBytes = reqBytes
	l.respBytes = respBytes
	l.closeAfter = uint32(x.cfg.TCPCloseAfter)
	if x.cfg.TCPRespondFile != "" {
		raw, err := loadTCPRespondFile(x.cfg.TCPRespondFile, x.cfg.TCPRespond, respBytes)
		if err != nil {
			return err
		}
		l.respPayload = raw
	}
	x.warnTCPTunnelRespondMTU(l)
	return nil
}

// resolveTCPServerMSS computes the MSS to advertise for ipVersion. The MSS we
// advertise is what we can receive, so the default is bounded by the device
// MTU; an explicit --tcp-mss above that bound is kept, with a warning. It
// fails when the result is below 1 (the MTU is too small for TCP).
func (x *Xdperf) resolveTCPServerMSS(ipVersion uint8) (uint16, error) {
	maxMSS := x.Device.MTU - tcpHeaderLen - 20
	if ipVersion == 6 {
		maxMSS = x.Device.MTU - tcpHeaderLen - 40
	}
	mss := x.cfg.TCPMSS
	if mss == 0 {
		mss = tcpDefaultMSSv4
		if ipVersion == 6 {
			mss = tcpDefaultMSSv6
		}
		if x.cfg.TCPVlanID != 0 {
			mss -= 4 // keep the tagged frame at MTU+14, like the client side
		}
		if mss > maxMSS {
			mss = maxMSS
		}
	} else if mss > maxMSS {
		msg := "advertised MSS exceeds what the device MTU can receive"
		if x.cfg.TCPTunnel {
			msg = "configured MSS exceeds the device MTU allowance. XDP clamps the advertised MSS to fit each tunnel header"
		}
		x.Logger.Warn(msg,
			zap.Int("mss", mss), zap.Int("mtu", x.Device.MTU))
	}
	if mss < 1 {
		return 0, fmt.Errorf("device MTU %d too small for TCP", x.Device.MTU)
	}
	return uint16(mss), nil
}

// warnMissingTCPListenAddr warns when ip is not configured on the device (or
// its VLAN sub-interface). Inner addresses may use a separate neighbor
// resolution path that cannot be checked on the outer device.
func (x *Xdperf) warnMissingTCPListenAddr(ip net.IP, family int) {
	link, err := netlink.LinkByName(x.Device.Name)
	if err != nil || deviceOrVLANHasIP(link, x.cfg.TCPVlanID, family, ip) {
		return
	}
	msg := "listen address is not configured on the device; ARP/NDP for it will go unanswered"
	if x.cfg.TCPTunnel {
		msg = "inner listen address is absent from the outer device. For L2 tunnels, check inner ARP/NDP or configure static neighbors"
	}
	x.Logger.Warn(msg,
		zap.String("ip", ip.String()), zap.String("device", x.Device.Name))
}

func (x *Xdperf) initTCPServerMaps(l *tcpListen, inferQinQ bool) error {
	mtu := x.Device.MTU
	if mtu > 65535 {
		mtu = 65535
	} else if mtu < 0 {
		mtu = 0
	}
	cfg := coreelf.BpfTcpSrvCfg{
		VlanId:      uint16(x.cfg.TCPVlanID),
		VlanPcp:     uint8(x.cfg.TCPVlanPCP),
		IpVersion:   l.ipVersion,
		AckEvery:    uint8(x.cfg.TCPAckEvery),
		Mss:         l.mss,
		Mtu:         uint16(mtu),
		ReqBytes:    l.reqBytes,
		RespBytes:   l.respBytes,
		CloseAfter:  l.closeAfter,
		ListenIp:    ipTo4Words(l.ip),
		ListenPorts: l.ports,
	}
	if l.any {
		cfg.AnyAddr = 1
	}
	if inferQinQ {
		cfg.InferQinq = 1
	}
	if x.cfg.tcpVlanProto() == "802.1ad" {
		cfg.VlanAd = 1
	}
	if x.cfg.TCPTunnel {
		cfg.Tunnel = 1
	}
	zero := uint32(0)
	if err := x.bpfobjs.TcpSrvCfgMap.Put(&zero, &cfg); err != nil {
		return fmt.Errorf("tcp_srv_cfg_map: %w", err)
	}
	if l.respBytes > 0 {
		if err := x.initTCPServerRespMap(l); err != nil {
			return err
		}
	}
	return nil
}

func (x *Xdperf) initTCPServerRespMap(l *tcpListen) error {
	var resp coreelf.BpfTcpSrvResp
	copy(resp.Data[:], l.respPayload)
	var sum uint32
	for i := 0; i < int(l.respBytes); i++ {
		if i%2 == 0 {
			sum += uint32(resp.Data[i]) << 8
		} else {
			sum += uint32(resp.Data[i])
		}
		resp.CsumPrefix[i+1] = sum
	}
	zero := uint32(0)
	if err := x.bpfobjs.TcpSrvRespMap.Put(&zero, &resp); err != nil {
		return fmt.Errorf("tcp_srv_resp_map: %w", err)
	}
	return nil
}

// readTCPServerStats sums tcp_srv_stats_map over all CPUs.
func (x *Xdperf) readTCPServerStats(recs []coreelf.BpfTcpSrvStats) (coreelf.BpfTcpSrvStats, error) {
	var zero uint32
	if err := x.bpfobjs.TcpSrvStatsMap.Lookup(&zero, &recs); err != nil {
		return coreelf.BpfTcpSrvStats{}, err
	}
	return sumPerCPU(recs), nil
}

// tcpServerSweepAfter is the age (since the last packet) after which the
// sweeper retires a LAST_ACK / SYN_RCVD entry. It must exceed the longest gap
// between two retransmissions of the peer's FIN or SYN (rto << 6 for the XDP
// client, similar for Linux), otherwise a live flow would be swept and its
// next retransmission answered with RST.
func (x *Xdperf) tcpServerSweepAfter() time.Duration {
	if x.cfg.TCPSweepAfter > 0 {
		return x.cfg.TCPSweepAfter
	}
	d := 65 * x.cfg.TCPRTO
	if d < 2*time.Second {
		d = 2 * time.Second
	}
	return d
}

// tcpServerActive is the number of accepted flows that have not ended. An
// entry silently evicted by the LRU (table full, see table_full) is not seen
// and stays counted.
func tcpServerActive(s coreelf.BpfTcpSrvStats, closedImplicit uint64) uint64 {
	gone := s.Closed + s.ResetEst + s.RecycledEst + closedImplicit
	if s.Accepted < gone {
		return 0
	}
	return s.Accepted - gone
}

func monotonicNow() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Nano()), nil
}

type tcpSrvFlowVictim struct {
	key coreelf.BpfTcpSrvKey
	val coreelf.BpfTcpSrvFlow
}

// sweepTCPServerFlows walks the flow table once and retires entries the data
// plane can never finish by itself: a LAST_ACK flow whose final ACK was lost
// (the peer is done, so it counts as closed) and a SYN_RCVD flow whose
// handshake never completed. stale is the age (in ns since the entry's last
// packet) beyond which an entry is retired (0 = every such entry, used at
// shutdown when nothing more will arrive).
//
// The data plane keeps running meanwhile, so an entry is skipped while its
// trylock is held (Busy != 0 during live sweeps, stale > 0) and is deleted
// only if a fresh lookup still shows the snapshotted state, ISN and timestamp
// (a new SYN from the same peer recycles the entry in place with a new ISN),
// and it is counted only when the delete itself succeeds (the data plane may
// have closed it first). Busy is advisory: between lookup and delete XDP
// can recycle or promote the entry. Deleting it can lose a new handshake or
// count both an acceptance and a timeout. LRU reuse can also let an old
// reference modify or unlock a different flow (design section 12.3).
func (x *Xdperf) sweepTCPServerFlows(sw *tcpServerSweep, stale uint64) error {
	now, err := monotonicNow()
	if err != nil {
		return err
	}
	m := x.bpfobjs.TcpSrvFlowMap
	victims, err := collectStaleTCPServerFlows(m, now, stale)
	if err != nil {
		return err
	}
	return retireTCPServerFlows(m, victims, sw, stale)
}

// isStaleTCPServerFlow reports whether v is a closing or half-open entry
// ready to retire: not busy in live sweeps (stale > 0) and idle for at least
// stale (with stale == 0, every qualifying entry retires).
func isStaleTCPServerFlow(v coreelf.BpfTcpSrvFlow, now, stale uint64) bool {
	if stale > 0 && v.Busy != 0 {
		return false
	}
	if v.State != tcpSrvLastAck && v.State != tcpSrvSynRcvd && v.State != tcpSrvFinWait && v.State != tcpSrvTimeWait {
		return false
	}
	if stale > 0 && (now < v.LastNs || now-v.LastNs < stale) {
		return false
	}
	return true
}

func collectStaleTCPServerFlows(m *ebpf.Map, now, stale uint64) ([]tcpSrvFlowVictim, error) {
	const chunk = 4096
	keys := make([]coreelf.BpfTcpSrvKey, chunk)
	vals := make([]coreelf.BpfTcpSrvFlow, chunk)
	var cursor ebpf.MapBatchCursor
	var victims []tcpSrvFlowVictim
	for {
		n, err := m.BatchLookup(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			if isStaleTCPServerFlow(vals[i], now, stale) {
				victims = append(victims, tcpSrvFlowVictim{keys[i], vals[i]})
			}
		}
		if err == nil {
			continue
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return victims, nil
		}
		if errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.EINVAL) {
			return iterateStaleTCPServerFlows(m, now, stale)
		}
		return nil, err
	}
}

// iterateStaleTCPServerFlows handles kernels without batch lookup: one syscall
// pair per entry.
func iterateStaleTCPServerFlows(m *ebpf.Map, now, stale uint64) ([]tcpSrvFlowVictim, error) {
	var victims []tcpSrvFlowVictim
	var k coreelf.BpfTcpSrvKey
	var v coreelf.BpfTcpSrvFlow
	it := m.Iterate()
	for it.Next(&k, &v) {
		if isStaleTCPServerFlow(v, now, stale) {
			victims = append(victims, tcpSrvFlowVictim{k, v})
		}
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	return victims, nil
}

// retireTCPServerFlows deletes victims whose map entry has not changed since
// collection (see sweepTCPServerFlows for the concurrency rationale): a fresh
// lookup must match State, Iss and LastNs, and in live sweeps (stale > 0) also
// see Busy == 0. An entry is counted only after Delete succeeds, because
// ENOENT means the data plane closed it first.
func retireTCPServerFlows(m *ebpf.Map, victims []tcpSrvFlowVictim, sw *tcpServerSweep, stale uint64) error {
	for i := range victims {
		vc := &victims[i]
		var cur coreelf.BpfTcpSrvFlow
		if err := m.Lookup(&vc.key, &cur); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return err
		}
		if (stale > 0 && cur.Busy != 0) || cur.State != vc.val.State || cur.Iss != vc.val.Iss || cur.LastNs != vc.val.LastNs {
			continue // the flow is held on a CPU or moved on (new packet or recycled by a new SYN)
		}
		if err := m.Delete(&vc.key); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return err
		}
		switch cur.State {
		case tcpSrvLastAck, tcpSrvFinWait:
			sw.closedImplicit.Add(1)
		case tcpSrvSynRcvd:
			sw.synTimeouts.Add(1)
		case tcpSrvTimeWait:
			// Already counted in st->closed on entering TS_TIME_WAIT.
		}
	}
	return nil
}

func (x *Xdperf) runTCPServerSweeper(ctx context.Context, sw *tcpServerSweep, stale time.Duration, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := x.sweepTCPServerFlows(sw, uint64(stale.Nanoseconds())); err != nil {
				x.Logger.Warn("tcp server flow sweep failed", zap.Error(err))
			}
		}
	}
}

func formatTCPServerStats(cur, prev coreelf.BpfTcpSrvStats, closedImplicit uint64, respond bool) string {
	p := message.NewPrinter(message.MatchLanguage("en"))
	gbps := float64(safeDelta(cur.BytesRcvd, prev.BytesRcvd)*8) / 1e9
	line := p.Sprintf("tcp-server: active %d accepted %d closed %d | %.3f Gbps rcvd, %d segs/s, %d acks/s, ooo %d/s, rst %d/s",
		tcpServerActive(cur, closedImplicit), cur.Accepted, cur.Closed+closedImplicit, gbps,
		safeDelta(cur.DataSegs, prev.DataSegs), safeDelta(cur.AcksSent, prev.AcksSent),
		safeDelta(cur.OutOfOrder, prev.OutOfOrder), safeDelta(cur.RstRcvd, prev.RstRcvd))
	busy, paws := safeDelta(cur.BusyDrops, prev.BusyDrops), safeDelta(cur.PawsDrops, prev.PawsDrops)
	if busy != 0 || paws != 0 {
		line += p.Sprintf(" | busy_drops %d/s, paws_drops %d/s", busy, paws)
	}
	if cur.VlanMismatch != 0 || cur.TunnelUnsupported != 0 {
		line += p.Sprintf(" | vlan_mismatch %d, tunnel_unsupported %d", cur.VlanMismatch, cur.TunnelUnsupported)
	}
	if respond {
		line += p.Sprintf(" | responses %d, response_bytes %d, resp_retransmits %d, resp_too_large %d, resp_wnd_suppressed %d",
			cur.ResponsesSent, cur.BytesSent, cur.RespRetransmits, cur.RespTooLarge, cur.RespWndSuppressed)
	}
	return line
}

func (x *Xdperf) showTCPServerStats(ctx context.Context, sw *tcpServerSweep) {
	recs := make([]coreelf.BpfTcpSrvStats, ebpf.MustPossibleCPU())
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var prev coreelf.BpfTcpSrvStats
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur, err := x.readTCPServerStats(recs)
			if err != nil {
				x.Logger.Warn("failed to read tcp server stats", zap.Error(err))
				continue
			}
			fmt.Println(formatTCPServerStats(cur, prev, sw.closedImplicit.Load(), x.cfg.TCPRespond != ""))
			prev = cur
		}
	}
}

func newTCPServerSummary(s coreelf.BpfTcpSrvStats, sw *tcpServerSweep, respond bool) *tcpServerSummary {
	closedImp := sw.closedImplicit.Load()
	srv := &tcpServerSummary{
		SynRcvd:             s.SynRcvd,
		SynackSent:          s.SynackSent,
		Accepted:            s.Accepted,
		Closed:              s.Closed + closedImp,
		ClosedImplicit:      closedImp,
		SynTimeouts:         sw.synTimeouts.Load(),
		Active:              tcpServerActive(s, closedImp),
		Bytes:               s.BytesRcvd,
		DataSegments:        s.DataSegs,
		AcksSent:            s.AcksSent,
		DupAcksSent:         s.DupAcksSent,
		OutOfOrder:          s.OutOfOrder,
		FinRcvd:             s.FinRcvd,
		FinSent:             s.FinSent,
		RstRcvd:             s.RstRcvd,
		Recycled:            s.Recycled,
		RecycledEstablished: s.RecycledEst,
		TableFull:           s.TableFull,
		Stray:               s.Stray,
		RstSent:             s.RstSent,
		ResetEstablished:    s.ResetEst,
		Unexpected:          s.Unexpected,
		BadLength:           s.BadLen,
		ChallengeAcks:       s.ChallengeAcks,
		BusyDrops:           s.BusyDrops,
		PawsDrops:           s.PawsDrops,
		MtuDrops:            s.MtuDrops,
		TsMissing:           s.TsMissing,
		VlanMismatch:        s.VlanMismatch,
		TunnelUnsupported:   s.TunnelUnsupported,
		BuildErrors:         s.BuildErrors,
	}
	if respond {
		r := s.ResponsesSent
		rb := s.BytesSent
		rtl := s.RespTooLarge
		rrx := s.RespRetransmits
		suppressed := s.RespWndSuppressed
		srv.Responses = &r
		srv.ResponseBytes = &rb
		srv.RespTooLarge = &rtl
		srv.RespRetransmits = &rrx
		srv.RespWndSuppressed = &suppressed
	}
	return srv
}

// runTCPServer is the entry point of --tcp-server mode.
func (x *Xdperf) runTCPServer(ctx context.Context) error {
	l, err := x.resolveTCPListen()
	if err != nil {
		return err
	}
	if err := x.guardTCPListenHost(l); err != nil {
		return err
	}
	inferQinQ, qinQReason := x.tcpQinQInference()
	if err := x.initTCPServerMaps(l, inferQinQ); err != nil {
		return fmt.Errorf("failed to init TCP server maps: %w", err)
	}
	sw := &tcpServerSweep{}
	if x.otlpMeter != nil {
		if err := x.registerTCPServerMetrics(sw, l.respBytes > 0); err != nil {
			return fmt.Errorf("register TCP server metrics: %w", err)
		}
	}
	x.Logger.Info("TCP responder configured",
		zap.Uint8("ip_version", l.ipVersion),
		zap.String("listen", l.spec),
		zap.Int("listen_ports", l.portCount),
		zap.Bool("any_addr", l.any),
		zap.Uint16("mss", l.mss),
		zap.Int("vlan_id", x.cfg.TCPVlanID),
		zap.String("vlan_proto", x.cfg.tcpVlanProto()),
		zap.Bool("infer_qinq", inferQinQ),
		zap.String("infer_qinq_reason", qinQReason),
		zap.Bool("tunnel", x.cfg.TCPTunnel),
		zap.Uint32("respond_req_bytes", l.reqBytes),
		zap.Uint16("respond_resp_bytes", l.respBytes),
		zap.Uint32("close_after", l.closeAfter),
		zap.Int("ack_every", x.cfg.TCPAckEvery),
		zap.Int("max_conns", x.cfg.TCPMaxConns),
		zap.Duration("sweep_after", x.tcpServerSweepAfter()),
	)

	link, mode, err := x.attachXDPWithMode(x.bpfobjs.XdpRxTcpServer, x.Device)
	if err != nil {
		return err
	}
	// Detached explicitly before the final sweep and statistics (below);
	// the deferred call only covers early returns. Close is idempotent.
	detach := func() {
		x.Logger.Info("detaching XDP program")
		if err := link.Close(); err != nil {
			x.Logger.Warn("failed to detach XDP program", zap.Error(err))
		}
	}
	detached := false
	defer func() {
		if !detached {
			detach()
		}
	}()

	x.warnTCPRespondTailroom(l.respBytes, mode)
	x.beginSummary()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	statsDone := make(chan struct{})
	go func() { defer close(statsDone); x.showTCPServerStats(ctx, sw) }()
	sweeperDone := make(chan struct{})
	go x.runTCPServerSweeper(ctx, sw, x.tcpServerSweepAfter(), sweeperDone)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	var durationCh <-chan time.Time
	if x.cfg.Duration > 0 {
		durationCh = time.After(x.cfg.Duration)
	}
	x.Logger.Info("TCP responder started", zap.String("device", x.Device.Name))
	select {
	case <-durationCh:
		x.Logger.Info("duration elapsed, shutting down TCP responder")
	case s := <-sig:
		x.Logger.Info("received signal, shutting down TCP responder", zap.String("signal", s.String()))
	case <-ctx.Done():
	}
	cancel()
	<-sweeperDone // never run two sweeps at once (double counting)
	<-statsDone

	// Stop answering first: otherwise the final sweep below could delete a
	// flow that is still in use (its next retransmission would get a stray
	// RST) and the statistics would miss what arrives after they are read.
	detach()
	detached = true

	// One last sweep, regardless of age: nothing more will be answered, so a
	// LAST_ACK flow (final ACK lost) is closed and a SYN_RCVD one timed out.
	if err := x.sweepTCPServerFlows(sw, 0); err != nil {
		x.Logger.Warn("tcp server flow sweep failed", zap.Error(err))
		if x.summary != nil {
			return fmt.Errorf("summary JSON TCP server sweep: %w", err)
		}
	}
	recs := make([]coreelf.BpfTcpSrvStats, ebpf.MustPossibleCPU())
	s, err := x.readTCPServerStats(recs)
	if err != nil {
		x.Logger.Error("failed to read tcp server stats", zap.Error(err))
		if x.summary != nil {
			return fmt.Errorf("summary JSON TCP server stats: %w", err)
		}
		return nil
	}
	// Field names accepted / closed / bytes match the xdperf-sink JSON so the
	// two receivers can be compared with the same scripts.
	if x.summary != nil {
		x.summary.TCPServer = newTCPServerSummary(s, sw, l.respBytes > 0)
	}
	x.Logger.Info("tcp server final statistics",
		zap.Uint64("syn_rcvd", s.SynRcvd),
		zap.Uint64("synack_sent", s.SynackSent),
		zap.Uint64("accepted", s.Accepted),
		zap.Uint64("closed", s.Closed+sw.closedImplicit.Load()),
		zap.Uint64("closed_implicit", sw.closedImplicit.Load()),
		zap.Uint64("syn_timeouts", sw.synTimeouts.Load()),
		zap.Uint64("active", tcpServerActive(s, sw.closedImplicit.Load())),
		zap.Uint64("bytes", s.BytesRcvd),
		zap.Uint64("data_segments", s.DataSegs),
		zap.Uint64("acks_sent", s.AcksSent),
		zap.Uint64("dup_acks_sent", s.DupAcksSent),
		zap.Uint64("out_of_order", s.OutOfOrder),
		zap.Uint64("fin_rcvd", s.FinRcvd),
		zap.Uint64("fin_sent", s.FinSent),
		zap.Uint64("rst_rcvd", s.RstRcvd),
		zap.Uint64("recycled", s.Recycled),
		zap.Uint64("recycled_established", s.RecycledEst),
		zap.Uint64("table_full", s.TableFull),
		zap.Uint64("stray", s.Stray),
		zap.Uint64("rst_sent", s.RstSent),
		zap.Uint64("reset_established", s.ResetEst),
		zap.Uint64("unexpected", s.Unexpected),
		zap.Uint64("bad_length", s.BadLen),
		zap.Uint64("challenge_acks", s.ChallengeAcks),
		zap.Uint64("busy_drops", s.BusyDrops),
		zap.Uint64("paws_drops", s.PawsDrops),
		zap.Uint64("mtu_drops", s.MtuDrops),
		zap.Uint64("ts_missing", s.TsMissing),
		zap.Uint64("vlan_mismatch", s.VlanMismatch),
		zap.Uint64("tunnel_unsupported", s.TunnelUnsupported),
		zap.Uint64("responses", s.ResponsesSent),
		zap.Uint64("response_bytes", s.BytesSent),
		zap.Uint64("resp_too_large", s.RespTooLarge),
		zap.Uint64("resp_retransmits", s.RespRetransmits),
		zap.Uint64("resp_wnd_suppressed", s.RespWndSuppressed),
		zap.Uint64("build_errors", s.BuildErrors),
	)
	return x.writeSummary()
}

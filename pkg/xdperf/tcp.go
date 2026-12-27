package xdperf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/plugin"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
	"golang.org/x/text/message"
)

// TCP stream mode: see docs/ja/design_xdp_tcp.md. The data plane is
// xdp_tx_mixed (driven by bpf_prog_run live frames) and xdp_rx_mixed (attached to
// the device); this file builds the frame template, fills the maps, drives the
// workers and reports the statistics.

const (
	tcpHeaderLen = 20
	tcpSynOptLen = 8 // MSS + NOP + window scale on SYN (TCP_SYN_OPT_LEN)
	// tcpMinMSS keeps every data frame at or above the 60-byte Ethernet
	// minimum (no padding to account for) and above the SYN option length.
	tcpMinMSS       = 64
	tcpDefaultMSSv4 = 1448
	tcpDefaultMSSv6 = 1428
	// tcpTxRepeatBurst is the bpf_prog_run repeat count per worker when not rate
	// limited (see tcpTxRepeat). A run holds the RCU read lock, so every grace
	// period on the host waits for its end: long runs stall the system under
	// test, e.g. a server that grows its file table. 4096 iterations take 1 to
	// 10 ms.
	tcpTxRepeatBurst = 1 << 12
	tcpTxRepeatMax   = 1 << 16
	// tcpCPSBatchSize is the frames per flush on veth with a CPS target (see tcpBatchSize).
	tcpCPSBatchSize = 8

	// Retry limits written to tcp_cfg. SYN/FIN back off exponentially
	// (rto << n), so 6 retries span rto * (1+2+...+64) = 127 rto.
	tcpMaxSynRetries  = 6
	tcpMaxFinRetries  = 6
	tcpMaxDataRetries = 8
	// tcpBackoffSpan is how long the longest retry sequence (FIN, or the ACK
	// probes of FIN_WAIT_2) can take, in units of rto.
	tcpBackoffSpan = 127
	// tcpAbortGrace bounds how long the workers keep running after abort so
	// that every open flow gets its RST out.
	tcpAbortGrace = 500 * time.Millisecond
)

// tcpFlowState mirrors enum tcp_flow_state in src/xdp_tcp.h.
const (
	tcpFlowClosed uint8 = iota
	tcpFlowSynSent
	tcpFlowEstablished
	tcpFlowFinWait1
	tcpFlowFinWait2
	tcpFlowDone
	tcpFlowFailed
	tcpFlowSkipped
)

// tcpTarget is the resolved L2/L3 endpoint of a TCP stream run.
type tcpTarget struct {
	ipVersion uint8
	srcIP     net.IP
	dstIP     net.IP
	dstPort   uint16
	srcMAC    net.HardwareAddr
	dstMAC    net.HardwareAddr
	vlanID    uint16
	vlanPCP   uint8
	l3Off     uint16
	l4Off     uint16
	hdrLen    uint16
	mss       uint16
}

// resolveTCPTarget parses the destination, picks the source address and resolves the
// next-hop MAC through the kernel's routing table and neighbor cache.
func (x *Xdperf) resolveTCPTarget(destination string, mss int) (*tcpTarget, error) {
	host, portStr, err := net.SplitHostPort(destination)
	if err != nil {
		return nil, fmt.Errorf("invalid TCP destination %q: %w", destination, err)
	}
	dstIP := net.ParseIP(host)
	if dstIP == nil {
		return nil, fmt.Errorf("invalid TCP destination host %q", host)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid TCP destination port %q", portStr)
	}

	t := &tcpTarget{dstIP: dstIP, dstPort: uint16(port), srcMAC: x.Device.HardwareAddr}
	if v4 := dstIP.To4(); v4 != nil {
		t.ipVersion = 4
		t.dstIP = v4
	} else {
		t.ipVersion = 6
	}

	// Routing lookup: egress link, gateway and preferred source address.
	routes, err := netlink.RouteGet(dstIP)
	if err != nil || len(routes) == 0 {
		return nil, fmt.Errorf("no route to %s: %v", dstIP, err)
	}
	route := routes[0]
	nextHop := dstIP
	if route.Gw != nil {
		nextHop = route.Gw
	}
	t.srcIP = route.Src
	if t.srcIP == nil {
		return nil, fmt.Errorf("could not determine a source address for %s", dstIP)
	}
	if t.ipVersion == 4 {
		if t.srcIP.To4() == nil {
			return nil, fmt.Errorf("source IP %s is not IPv4 but TCP destination is", t.srcIP)
		}
		t.srcIP = t.srcIP.To4()
	} else if t.srcIP.To4() != nil {
		return nil, fmt.Errorf("source IP %s is not IPv6 but TCP destination is", t.srcIP)
	}

	egress, err := netlink.LinkByIndex(route.LinkIndex)
	if err != nil {
		return nil, fmt.Errorf("route egress link %d: %w", route.LinkIndex, err)
	}
	egressName := egress.Attrs().Name
	if route.LinkIndex != x.Device.Index {
		vlan, ok := egress.(*netlink.Vlan)
		if !ok || vlan.ParentIndex != x.Device.Index {
			return nil, fmt.Errorf("TCP variant route via %s does not use device %s or its VLAN child", egressName, x.Device.Name)
		}
		if vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
			return nil, fmt.Errorf("TCP variant route via %s requires an 802.1Q VLAN child; use base_packet for other VLAN protocols", egressName)
		}
		t.vlanID = uint16(vlan.VlanId)
	}
	macStr := plugin.ResolveNeighborMAC(nextHop.String(), egressName)
	if macStr == "" {
		return nil, fmt.Errorf("could not resolve the MAC address of next hop %s via %s", nextHop, egressName)
	}
	t.dstMAC, err = net.ParseMAC(macStr)
	if err != nil {
		return nil, fmt.Errorf("neighbor cache returned an invalid MAC %q: %w", macStr, err)
	}

	t.l3Off = 14
	if t.vlanID != 0 {
		t.l3Off += 4
	}
	if t.ipVersion == 4 {
		t.l4Off = t.l3Off + 20
	} else {
		t.l4Off = t.l3Off + 40
	}
	t.hdrLen = t.l4Off + tcpHeaderLen

	if err := x.templateMSS(t, mss, 0); err != nil {
		return nil, err
	}
	return t, nil
}

// buildTCPTemplate serializes the frame the TX program rewrites per segment:
// everything except ports/seq/ack/flags/lengths/checksums is final here.
func buildTCPTemplate(t *tcpTarget, srcPort uint16) ([]byte, error) {
	eth := &layers.Ethernet{SrcMAC: t.srcMAC, DstMAC: t.dstMAC}
	var ipLayer gopacket.SerializableLayer
	var ipType layers.EthernetType
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(t.dstPort), Window: 65535, DataOffset: 5}
	if t.ipVersion == 4 {
		ipType = layers.EthernetTypeIPv4
		ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Flags: layers.IPv4DontFragment, Protocol: layers.IPProtocolTCP, SrcIP: t.srcIP, DstIP: t.dstIP}
		if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
			return nil, err
		}
		ipLayer = ip4
	} else {
		ipType = layers.EthernetTypeIPv6
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: t.srcIP, DstIP: t.dstIP}
		if err := tcp.SetNetworkLayerForChecksum(ip6); err != nil {
			return nil, err
		}
		ipLayer = ip6
	}
	stack := []gopacket.SerializableLayer{eth}
	if t.vlanID != 0 {
		eth.EthernetType = layers.EthernetTypeDot1Q
		stack = append(stack, &layers.Dot1Q{Priority: t.vlanPCP, VLANIdentifier: t.vlanID, Type: ipType})
	} else {
		eth.EthernetType = ipType
	}
	stack = append(stack, ipLayer, tcp, gopacket.Payload(make([]byte, t.mss)))

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, stack...); err != nil {
		return nil, fmt.Errorf("serialize TCP template: %w", err)
	}
	out := buf.Bytes()
	if len(out) != int(t.hdrLen)+int(t.mss) {
		return nil, fmt.Errorf("template length %d != expected %d", len(out), int(t.hdrLen)+int(t.mss))
	}
	return out, nil
}

// pseudoHeaderAddrSum is the unfolded 16-bit word sum of src+dst addresses,
// the constant part of the TCP pseudo header checksum.
func pseudoHeaderAddrSum(src, dst net.IP) uint32 {
	var sum uint32
	for _, ip := range [][]byte{src, dst} {
		for i := 0; i+1 < len(ip); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
	}
	return sum
}

func ipTo4Words(ip net.IP) [4]uint32 {
	var w [4]uint32
	b := []byte(ip)
	for i := 0; i < len(b)/4 && i < 4; i++ {
		// network byte order in memory: NativeEndian read of the raw bytes
		w[i] = binary.NativeEndian.Uint32(b[i*4:])
	}
	return w
}

// tcpTxRepeat returns the TX iterations per bpf_prog_run when not rate limited.
// The kernel sets up and destroys a page pool for every run, partly under one
// lock for the whole host, so runs get longer with the worker count to keep
// their total number per second. Without the pin sending pauses whenever all
// workers are between two runs, which calls for the longest runs.
func tcpTxRepeat(workers int, pinned bool) uint32 {
	if !pinned {
		return tcpTxRepeatMax
	}
	return uint32(min(workers*tcpTxRepeatBurst, tcpTxRepeatMax))
}

// tcpBatchSize returns the frames per flush. On veth a flush also runs the
// peer's receive side, and a start that falls due meanwhile is lost, so runs in
// which every variant has a cps target flush early there unless --batch-size is
// given. 64 sends bulk data 15% faster but doubles the time of short connections.
func (x *Xdperf) tcpBatchSize(veth bool) uint32 {
	if !veth || x.cfg.BatchSizeSet || x.mixed.packetWeight > 0 {
		return x.cfg.BatchSize
	}
	for i := range x.mixed.groups {
		if x.mixed.groups[i].cps == 0 {
			return x.cfg.BatchSize
		}
	}
	return min(x.cfg.BatchSize, tcpCPSBatchSize)
}

func (x *Xdperf) initTCPMaps(t *tcpTarget, template []byte) error {
	cfg := coreelf.BpfTcpCfg{
		FlowCount:      uint32(x.mixed.connections),
		GridIps:        x.mixed.groups[0].gridIPs,
		GridPorts:      x.mixed.groups[0].gridPorts,
		WindowSegs:     uint32(x.mixed.groups[0].window),
		Mss:            t.mss,
		PortBase:       uint16(x.mixed.portBase),
		DstPort:        t.dstPort,
		HdrLen:         t.hdrLen,
		L3Off:          t.l3Off,
		L4Off:          t.l4Off,
		VlanId:         t.vlanID,
		VlanPcp:        t.vlanPCP,
		IpVersion:      t.ipVersion,
		MaxSynRetries:  tcpMaxSynRetries,
		MaxFinRetries:  tcpMaxFinRetries,
		MaxDataRetries: tcpMaxDataRetries,
		PseudoSum:      pseudoHeaderAddrSum(t.srcIP, t.dstIP),
		SrcIp:          ipTo4Words(t.srcIP),
		DstIp:          ipTo4Words(t.dstIP),
		RtoNs:          uint64(x.mixed.groups[0].rto),
		Connections:    x.mixed.attempts,
		ReuseDelayNs:   uint64(x.mixed.portReuseDelay),
		TargetCps:      x.mixed.cps,
		StartBurst:     tcpStartBurst(x.mixed.cps, x.mixed.flows, len(x.cpus), x.cfg.TCPPollInterval),
	}
	if x.mixed.repeat {
		cfg.SlotCount = uint32(x.mixed.flows)
	}
	cfg.IpIdShared = x.mixed.groups[0].ipIDShared
	copy(cfg.HdrTmpl[:], template[:min(int(t.l4Off), len(cfg.HdrTmpl))])
	zero := uint32(0)
	if err := x.bpfobjs.TcpCfgMap.Put(&zero, &cfg); err != nil {
		return fmt.Errorf("tcp_cfg_map: %w", err)
	}

	flowSrcIPID, groupGridSrcIPID, srcIPs, err := x.initTCPTemplates(t, template, cfg)
	if err != nil {
		return err
	}
	if err := x.initTCPSrcIPs(srcIPs); err != nil {
		return err
	}
	if err := x.initTCPFlows(flowSrcIPID, groupGridSrcIPID); err != nil {
		return err
	}
	if x.mixed.features.Grid2DRX {
		if err := x.initTCPPortGroups(); err != nil {
			return err
		}
	}
	if x.mixed.repeat {
		if err := x.initTCPSlots(); err != nil {
			return err
		}
	}
	return x.initTCPCPUStates()
}

func (x *Xdperf) initTCPSrcIPs(srcIPs []coreelf.BpfTcpSrcIp) error {
	if uint32(len(srcIPs)) > x.bpfobjs.TcpSrcIpMap.MaxEntries() {
		return fmt.Errorf("TCP source IPs (%d) exceed tcp_src_ip_map capacity (%d)", len(srcIPs)-1, x.bpfobjs.TcpSrcIpMap.MaxEntries()-1)
	}
	for id := 1; id < len(srcIPs); id++ {
		if err := x.bpfobjs.TcpSrcIpMap.Put(uint32(id), srcIPs[id]); err != nil {
			return fmt.Errorf("tcp_src_ip_map[%d]: %w", id, err)
		}
	}
	return nil
}

func (x *Xdperf) initTCPFlows(flowSrcIPID []uint32, groupGridSrcIPID [][]uint32) error {
	flows := x.mixed.connections
	if uint32(flows) > x.bpfobjs.TcpFlowMap.MaxEntries() {
		return fmt.Errorf("TCP flows (%d) exceed tcp_flow_map capacity (%d)", flows, x.bpfobjs.TcpFlowMap.MaxEntries())
	}
	keys := make([]uint32, flows)
	vals := make([]coreelf.BpfTcpFlow, flows)
	for i := 0; i < flows; i++ {
		keys[i] = uint32(i)
	}
	for j, g := range x.mixed.groups {
		id, err := tcpGroupIPID(g)
		if err != nil {
			return err
		}
		if g.gridIPs > 1 {
			fillTCPGridFlows(vals, j, g, id, groupGridSrcIPID[j])
			continue
		}
		fillTCPFlows(vals, j, g, id, flowSrcIPID)
	}
	if _, err := x.bpfobjs.TcpFlowMap.BatchUpdate(keys, vals, nil); err != nil {
		// Older kernels without batch ops: fall back to one update per flow.
		x.Logger.Debug("tcp_flow_map batch update unavailable, falling back to per-entry updates", zap.Error(err))
		for i := range keys {
			if err := x.bpfobjs.TcpFlowMap.Put(&keys[i], &vals[i]); err != nil {
				return fmt.Errorf("tcp_flow_map[%d]: %w", i, err)
			}
		}
	}
	return nil
}

func tcpGroupIPID(g mixedGroup) (uint16, error) {
	if len(g.variant.Base.Data) == 0 {
		return 0, nil
	}
	target, err := parseTCPVariant(g.variant)
	if err != nil {
		return 0, err
	}
	if target.ipVersion != 4 {
		return 0, nil
	}
	return binary.BigEndian.Uint16(g.variant.Base.Data[int(target.l3Off)+4:]), nil
}

func fillTCPGridFlows(vals []coreelf.BpfTcpFlow, groupIdx int, g mixedGroup, ipID uint16, gridSrcIPID []uint32) {
	for pos := uint32(0); pos < g.flowCount; pos++ {
		ipOrd := pos % g.gridIPs
		pOff := pos / g.gridIPs
		idx := g.flowFirst + ipOrd*g.gridPorts + pOff
		slotInGroup := pos % g.slots
		vals[idx] = coreelf.BpfTcpFlow{
			State:        tcpFlowClosed,
			ConnectionId: uint64(pos),
			SrcPort:      g.portFirst + uint16(pOff),
			Iss:          rand.Uint32(),
			BytesTarget:  g.flowBytes[slotInGroup],
			RespTarget:   g.exchange[slotInGroup].resp,
			RoundsTarget: g.exchange[slotInGroup].rounds,
			TemplateId:   uint32(groupIdx),
			SrcIpId:      gridSrcIPID[ipOrd],
			IpId:         ipID,
		}
	}
}

func fillTCPFlows(vals []coreelf.BpfTcpFlow, groupIdx int, g mixedGroup, ipID uint16, flowSrcIPID []uint32) {
	for k := uint32(0); k < g.flowCount; k++ {
		idx := g.flowFirst + k
		slotInGroup := k % g.slots
		vals[idx] = coreelf.BpfTcpFlow{
			State:        tcpFlowClosed,
			ConnectionId: uint64(k),
			SrcPort:      g.portFirst + uint16(k),
			Iss:          rand.Uint32(),
			BytesTarget:  g.flowBytes[slotInGroup],
			RespTarget:   g.exchange[slotInGroup].resp,
			RoundsTarget: g.exchange[slotInGroup].rounds,
			TemplateId:   uint32(groupIdx),
			SrcIpId:      flowSrcIPID[g.slotFirst+slotInGroup],
			IpId:         ipID,
		}
	}
}

func (x *Xdperf) initTCPPortGroups() error {
	var pg coreelf.BpfTcpPortGroups
	var rxEntries uint32
	for j, g := range x.mixed.groups {
		for p := uint32(0); p < g.portCount; p++ {
			pg.Group[uint32(g.portFirst)+p] = uint8(j + 1)
		}
		if g.gridIPs > 1 {
			for ipOrd, ip := range g.gridSrcIPs {
				rxEntries++
				if rxEntries > x.bpfobjs.TcpRxIpMap.MaxEntries() {
					return fmt.Errorf("TCP 2D RX IPs (%d) exceed tcp_rx_ip_map capacity (%d)", rxEntries, x.bpfobjs.TcpRxIpMap.MaxEntries())
				}
				key := coreelf.BpfTcpRxIpKey{
					DstAddr: ipTo4Words(ip),
					Group:   uint32(j),
				}
				base := g.flowFirst + uint32(ipOrd)*g.gridPorts
				if err := x.bpfobjs.TcpRxIpMap.Put(&key, &base); err != nil {
					return fmt.Errorf("tcp_rx_ip_map[%d/%d]: %w", j, ipOrd, err)
				}
			}
		}
	}
	zero := uint32(0)
	if err := x.bpfobjs.TcpPortGroupMap.Put(&zero, &pg); err != nil {
		return fmt.Errorf("tcp_port_group_map: %w", err)
	}
	return nil
}

func (x *Xdperf) initTCPSlots() error {
	if uint32(x.mixed.flows) > x.bpfobjs.TcpSlotMap.MaxEntries() {
		return fmt.Errorf("TCP slots (%d) exceed tcp_slot_map capacity (%d)", x.mixed.flows, x.bpfobjs.TcpSlotMap.MaxEntries())
	}
	for _, g := range x.mixed.groups {
		if err := x.initTCPGroupSlots(g); err != nil {
			return err
		}
	}
	return nil
}

func (x *Xdperf) initTCPGroupSlots(g mixedGroup) error {
	for s := uint32(0); s < g.slots; s++ {
		slot := g.slotFirst + s
		retired := s >= g.flowCount || (g.attempts > 0 && uint64(s) >= g.attempts)
		current := g.flowFirst + s
		if retired {
			current = math.MaxUint32
		} else if g.gridIPs > 1 {
			current = g.flowFirst + (s%g.gridIPs)*g.gridPorts + (s / g.gridIPs)
		}
		if err := x.bpfobjs.TcpSlotMap.Put(slot, current); err != nil {
			return err
		}
		if retired {
			owner := slot % uint32(len(x.cpus))
			var closed uint32
			if err := x.bpfobjs.MixedClosedMap.Lookup(owner, &closed); err != nil {
				return err
			}
			if err := x.bpfobjs.MixedClosedMap.Put(owner, closed+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (x *Xdperf) initTCPCPUStates() error {
	flows := x.mixed.flows
	// Flow ownership: worker slot k drives flows k, k+P, k+2P, ...
	numCPU, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	states := make([]coreelf.BpfTcpCpuState, numCPU)
	par := len(x.cpus)
	for k, cpu := range x.cpus {
		if cpu < 0 || cpu >= numCPU {
			return fmt.Errorf("worker cpu %d out of range", cpu)
		}
		count := 0
		if flows > k {
			count = (flows - k + par - 1) / par
		}
		states[cpu] = coreelf.BpfTcpCpuState{First: uint32(k), Stride: uint32(par), Count: uint32(count)}
	}
	zero := uint32(0)
	if err := x.bpfobjs.TcpCpuStateMap.Put(&zero, states); err != nil {
		return fmt.Errorf("tcp_cpu_state_map: %w", err)
	}
	for j, g := range x.mixed.groups {
		gstates := make([]coreelf.BpfTcpCpuState, numCPU)
		for k, cpu := range x.cpus {
			relFirst := (uint32(k) + uint32(par) - g.slotFirst%uint32(par)) % uint32(par)
			gcount := uint32(0)
			if relFirst < g.slots {
				gcount = (g.slots-1-relFirst)/uint32(par) + 1
			}
			gstates[cpu] = coreelf.BpfTcpCpuState{
				First:  relFirst,
				Stride: uint32(par),
				Count:  gcount,
			}
		}
		if err := x.bpfobjs.TcpGroupCpuMap.Put(uint32(j), gstates); err != nil {
			return fmt.Errorf("tcp_group_cpu_map[%d]: %w", j, err)
		}
	}
	return nil
}

const linuxEphemeralPortRangePath = "/proc/sys/net/ipv4/ip_local_port_range"

func parseEphemeralPortRange(s string) (uint16, uint16, error) {
	var lo, hi int
	if _, err := fmt.Sscan(s, &lo, &hi); err != nil {
		return 0, 0, err
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("invalid ephemeral port range %d..%d", lo, hi)
	}
	return uint16(lo), uint16(hi), nil
}

func readEphemeralPortRange(path string) (uint16, uint16, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	return parseEphemeralPortRange(string(b))
}

// warnEphemeralPortOverlap warns when the flows' source ports fall inside the
// kernel's ephemeral port range: xdp_rx_mixed would then also capture replies
// to the host's own connections to the same destination address and port.
func (x *Xdperf) warnEphemeralPortOverlap() {
	lo, hi, err := readEphemeralPortRange(linuxEphemeralPortRangePath)
	if err != nil {
		return
	}
	first, last := x.mixed.portBase, x.mixed.portBase
	for _, g := range x.mixed.groups {
		if g.portCount > 0 {
			if end := int(g.portFirst) + int(g.portCount) - 1; end > last {
				last = end
			}
		}
	}
	if first <= int(hi) && last >= int(lo) {
		x.Logger.Warn("TCP source ports overlap the kernel's ephemeral port range; host connections to the same destination may be captured by xdp_rx_mixed. Change tcp_port_base or reserve the ports with net.ipv4.ip_local_reserved_ports",
			zap.Int("first_port", first), zap.Int("last_port", last),
			zap.Int("ephemeral_lo", int(lo)), zap.Int("ephemeral_hi", int(hi)))
	}
}

// updateTCPCfg applies control updates to the per-template configs first and
// then the shared global config, so workers observing global drain never flush
// group permits against a stale template EndNs.
func (x *Xdperf) updateTCPCfg(fn func(*coreelf.BpfTcpCfg)) error {
	for id := uint32(0); id < uint32(len(x.mixed.groups)); id++ {
		var v coreelf.BpfTcpTemplate
		if err := x.bpfobjs.TcpTemplateMap.Lookup(id, &v); err != nil {
			return err
		}
		fn(&v.Cfg)
		if err := x.bpfobjs.TcpTemplateMap.Put(id, v); err != nil {
			return err
		}
	}
	zero := uint32(0)
	var cfg coreelf.BpfTcpCfg
	if err := x.bpfobjs.TcpCfgMap.Lookup(&zero, &cfg); err != nil {
		return err
	}
	fn(&cfg)
	return x.bpfobjs.TcpCfgMap.Put(&zero, &cfg)
}

func (x *Xdperf) drainTCP() error {
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
		return err
	}
	return x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) {
		c.Drain = 1
		// Flush opportunities only through the actual stop, including early signals.
		if c.EndNs == 0 || c.EndNs > uint64(clock.Nano()) {
			c.EndNs = uint64(clock.Nano())
		}
	})
}

// readTCPStats sums tcp_stats_map over all CPUs.
func (x *Xdperf) readTCPStats(recs []coreelf.BpfTcpStats) (coreelf.BpfTcpStats, error) {
	var zero uint32
	if err := x.bpfobjs.TcpStatsMap.Lookup(&zero, &recs); err != nil {
		return coreelf.BpfTcpStats{}, err
	}
	return sumPerCPU(recs), nil
}

// sumPerCPU adds up every uint64 field of a per-CPU stats struct, so a
// counter added to the BPF struct can never be forgotten in the sum.
func sumPerCPU[T any](recs []T) T {
	var sum T
	sv := reflect.ValueOf(&sum).Elem()
	for i := range recs {
		rv := reflect.ValueOf(&recs[i]).Elem()
		for f := 0; f < sv.NumField(); f++ {
			if fv := sv.Field(f); fv.Kind() == reflect.Uint64 && fv.CanSet() {
				fv.SetUint(fv.Uint() + rv.Field(f).Uint())
			}
		}
	}
	return sum
}

// tcpActiveFlows is the number of established flows not closed yet.
func tcpActiveFlows(s coreelf.BpfTcpStats) uint64 {
	gone := s.Done + s.FailedEst
	if s.Established < gone {
		return 0
	}
	return s.Established - gone
}

func (x *Xdperf) showTCPStats(ctx context.Context, started time.Time) {
	recs := make([]coreelf.BpfTcpStats, ebpf.MustPossibleCPU())
	p := message.NewPrinter(message.MatchLanguage("en"))
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var prev coreelf.BpfTcpStats
	previous := started
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur, err := x.readTCPStats(recs)
			if err != nil {
				x.Logger.Warn("failed to read tcp stats", zap.Error(err))
				continue
			}
			now := time.Now()
			seconds := now.Sub(previous).Seconds()
			gbps := float64(safeDelta(cur.BytesAcked, prev.BytesAcked)*8) / 1e9 / seconds
			p.Printf("tcp: est %d done %d fail %d | CPS start %.1f est %.1f done %.1f | %.3f Gbps acked, %d segs/s, %d acks/s, rtx %d/s, stalls %d/s\n",
				tcpActiveFlows(cur), cur.Done, cur.Failed,
				float64(safeDelta(cur.Started, prev.Started))/seconds, float64(safeDelta(cur.Established, prev.Established))/seconds, float64(safeDelta(cur.Done, prev.Done))/seconds, gbps,
				safeDelta(cur.DataSegs, prev.DataSegs), safeDelta(cur.AcksRcvd, prev.AcksRcvd),
				safeDelta(cur.RtxSegs, prev.RtxSegs), safeDelta(cur.WindowStalls, prev.WindowStalls))
			prev, previous = cur, now
		}
	}
}

// tcpWorker drives xdp_tx_mixed on one CPU until ctx is cancelled.
func (x *Xdperf) tcpWorker(ctx context.Context, cpu int, prog *ebpf.Program, runOpts *ebpf.RunOptions, interval, sleep time.Duration) error {
	runtime.LockOSThread()
	var cpuset unix.CPUSet
	cpuset.Set(cpu)
	if err := unix.SchedSetaffinity(unix.Gettid(), &cpuset); err != nil {
		return fmt.Errorf("failed to set CPU affinity: %v", err)
	}
	var ticker *time.Ticker
	if interval > 0 {
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
	}
	if sleep > 0 {
		// The default slack of 50 us would be a large part of the interval.
		if err := unix.Prctl(unix.PR_SET_TIMERSLACK, 1, 0, 0, 0); err != nil {
			x.Logger.Warn("could not lower the timer slack; the TCP poll interval is less exact", zap.Error(err))
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if sleep > 0 {
			ts := unix.NsecToTimespec(int64(sleep))
			_ = unix.Nanosleep(&ts, nil) // a signal only starts the run early
		} else {
			// Going straight into the next run is not a quiescent state for a
			// preemptible kernel: grace periods would last 100 ms or more. Passing
			// through the scheduler is one.
			_, _, _ = unix.RawSyscall(unix.SYS_SCHED_YIELD, 0, 0, 0)
		}
		ret, err := prog.Run(runOpts)
		if err != nil {
			return fmt.Errorf("bpf_prog_run failed: %w", err)
		}
		// In live-frames mode the kernel does not report the program's XDP
		// action; retval is 0 on success (same contract as the replay client).
		if ret != 0 {
			return fmt.Errorf("bpf_prog_run returned non-zero: %d", ret)
		}
		if ticker != nil {
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

type tcpWorkerFunc func(context.Context, int, *ebpf.Program, *ebpf.RunOptions, time.Duration, time.Duration) error

// runTCP drives TCP flow variants through the mixed engine. Passing the worker
// lets live tests bound TX calls without adding checks to the packet loop.
func (x *Xdperf) runTCP(ctx context.Context, worker tcpWorkerFunc) error {
	t, template, err := x.tcpRunTarget()
	if err != nil {
		return err
	}
	if err := x.initTCPMaps(t, template); err != nil {
		return fmt.Errorf("failed to init TCP maps: %w", err)
	}
	template, mss, err := x.growTCPFrame(template)
	if err != nil {
		return err
	}
	window, rto := x.mixed.groups[0].window, x.mixed.groups[0].rto
	x.Logger.Info("TCP stream target resolved",
		zap.Uint8("ip_version", t.ipVersion),
		zap.String("src", t.srcIP.String()),
		zap.String("dst", net.JoinHostPort(t.dstIP.String(), fmt.Sprint(t.dstPort))),
		zap.String("src_mac", t.srcMAC.String()),
		zap.String("dst_mac", t.dstMAC.String()),
		zap.Uint16("vlan_id", t.vlanID),
		zap.Uint16("mss", t.mss),
		zap.Int("frame_len", len(template)),
		zap.Int("flows", x.mixed.flows),
		zap.Int("port_base", x.mixed.portBase),
		zap.Int("window_segs", window),
		zap.Duration("rto", rto),
	)

	if err := x.initMixedMaps(); err != nil {
		return err
	}
	x.warnEphemeralPortOverlap()

	// The RX program must be in place before the first SYN leaves.
	rxProg := x.bpfobjs.XdpRxMixed
	lrx, err := x.attachXDP(rxProg, x.Device)
	if err != nil {
		return err
	}
	defer lrx.Close()

	unpin, pinErr := pinInDispatcher(x.bpfobjs.XdpTxMixed)
	pinned := pinErr == nil
	if pinned {
		defer unpin()
	} else {
		x.Logger.Warn("could not keep the TX program in the XDP dispatcher (needs CAP_SYS_ADMIN): with --parallelism 1 sending pauses for about 10 ms after every bpf_prog_run call and the target rate may not be reached; use --parallelism 2 or more", zap.Error(pinErr))
	}
	repeat, interval, sleep, err := x.tcpTxPacing(mss, pinned, pinErr)
	if err != nil {
		return err
	}
	liveFrame := tcpLiveFrame(t, template)
	_, veth := vethRxQueues(x.cfg.Device)
	runOpts := &ebpf.RunOptions{
		Data:      liveFrame,
		Repeat:    repeat,
		Flags:     unix.BPF_F_TEST_XDP_LIVE_FRAMES,
		Context:   coreelf.XdpMd{DataEnd: uint32(len(liveFrame)), IngressIfindex: uint32(x.Device.Index)},
		BatchSize: x.tcpBatchSize(veth),
	}

	// No worker may start or truncate a previous report until every clone
	// is ready. Keep ownership here so a partial setup closes all clones.
	programs := make([]*ebpf.Program, len(x.cpus))
	for i := range programs {
		p, err := x.bpfobjs.XdpTxMixed.Clone()
		if err != nil {
			return fmt.Errorf("failed to clone XDP program: %w", err)
		}
		defer p.Close()
		programs[i] = p
	}

	x.beginSummary()
	started, err := x.initTCPStartClock()
	if err != nil {
		return err
	}
	flowReport, err := x.startTCPFlowReportStreamer()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	statsDone := make(chan struct{})
	go func() { defer close(statsDone); x.showTCPStats(ctx, started) }()

	stop := x.newTCPRunStop(started, repeat, interval, sleep)
	var wg sync.WaitGroup
	for k, cpu := range x.cpus {
		wg.Add(1)
		go func(slot, cpu int, p *ebpf.Program) {
			defer wg.Done()
			if err := worker(ctx, cpu, p, runOpts, interval, sleep); err != nil {
				x.Logger.Error("tcp worker failed", zap.Int("cpu", cpu), zap.Int("slot", slot), zap.Error(err))
				stop.once.Do(func() { stop.firstErr = err; cancel() })
			}
		}(k, cpu, programs[k])
	}
	x.Logger.Info("TCP stream started", zap.Int("workers", len(x.cpus)), zap.Uint32("repeat", repeat), zap.Uint32("batch_size", runOpts.BatchSize), zap.Duration("interval", interval), zap.Duration("poll_interval", sleep))

	// Completion: mixed count reached, all flows DONE/FAILED/SKIPPED, --duration elapsed (then
	// drain), or a signal (drain; a second one aborts).
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	if x.cfg.Duration > 0 {
		stop.durationCh = time.After(time.Until(started.Add(x.cfg.Duration)))
	}
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	workersDone := make(chan struct{})
	go func() { wg.Wait(); close(workersDone) }()
	stop.wait(ctx, poll.C, sig, workersDone)

	cancel()
	wg.Wait()
	<-statsDone // no periodic line after (or interleaved with) the final one
	// Detach RX before the final read: it keeps answering (e.g. a
	// retransmitted FIN) and would bump the counters while they are read.
	if err := lrx.Close(); err != nil {
		x.Logger.Warn("failed to detach TCP RX program", zap.Error(err))
	}

	s, statsErr := stop.showFinalStats()
	// The report is written even when flows failed: that is when the
	// per-flow view matters most.
	if err := x.finishTCPFlowReport(flowReport); err != nil && statsErr == nil {
		statsErr = err
	}
	if stop.firstErr != nil {
		return fmt.Errorf("worker failed: %w", stop.firstErr)
	}
	if statsErr != nil {
		return statsErr
	}
	if stop.countReached {
		unfinished, err := x.unfinishedTCPAtCount(s)
		if err != nil {
			x.Logger.Warn("failed to count unfinished flows at --count", zap.Error(err))
		} else if unfinished > 0 {
			x.Logger.Warn(fmt.Sprintf("count reached before %d flows completed", unfinished))
		}
	}
	return x.finishTCPRun(s)
}

func (x *Xdperf) tcpRunTarget() (*tcpTarget, []byte, error) {
	var t *tcpTarget
	var template []byte
	var err error
	if len(x.mixed.groups[0].variant.Base.Data) != 0 {
		t, err = parseTCPVariant(x.mixed.groups[0].variant)
		if err == nil {
			err = x.templateMSS(t, x.mixed.groups[0].mss, 0)
		}
		template = append([]byte(nil), x.mixed.groups[0].variant.Base.Data...)
	} else {
		t, err = x.resolveTCPTarget(x.mixed.destination, x.mixed.groups[0].mss)
		if err == nil {
			template, err = buildTCPTemplate(t, uint16(x.mixed.portBase))
		}
	}
	return t, template, err
}

func (x *Xdperf) growTCPFrame(template []byte) ([]byte, []int, error) {
	mss := make([]int, len(x.mixed.groups))
	for id := uint32(0); id < uint32(len(x.mixed.groups)); id++ {
		var v coreelf.BpfTcpTemplate
		if err := x.bpfobjs.TcpTemplateMap.Lookup(id, &v); err != nil {
			return nil, nil, err
		}
		mss[id] = int(v.Cfg.Mss)
		n := int(v.Cfg.HdrLen) + max(int(v.DataLen)+int(v.Cfg.Mss), int(v.SynLen))
		if v.Timestamps != 0 {
			n += 12
		}
		if n > len(template) {
			template = append(template, make([]byte, n-len(template))...)
		}
	}
	return template, mss, nil
}

func (x *Xdperf) tcpTxPacing(mss []int, pinned bool, pinErr error) (repeat uint32, interval, sleep time.Duration, err error) {
	// Rate limiting: --pps caps the number of TX iterations (segments) per second.
	// --infinite runs at maximum speed and ignores --pps, matching packet mode.
	repeat = tcpTxRepeat(len(x.cpus), pinned)
	if x.cfg.PPS > 0 && !x.cfg.Infinite {
		// Fractional per-worker rate: with --pps below the worker count each
		// worker runs less than once per second instead of being rounded
		// up to 1 pps (which would exceed the total).
		ppsPerCPU := float64(x.cfg.PPS) / float64(len(x.cpus))
		repeat = uint32(ppsPerCPU / 100) // 10ms batches
		if repeat < 1 {
			repeat = 1
		}
		interval = time.Duration(float64(repeat) * float64(time.Second) / ppsPerCPU)
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
	}
	sleep = x.cfg.TCPPollInterval
	if sleep > 0 {
		if !pinned {
			return 0, 0, 0, fmt.Errorf("--tcp-poll-interval needs the TX program in the XDP dispatcher: %w", pinErr)
		}
		var enough bool
		if repeat, enough = x.mixed.tcpPollRepeat(mss, len(x.cpus), sleep); !enough {
			x.Logger.Warn("the cps targets need more frames per wakeup than one TX run may send and may not be reached; shorten --tcp-poll-interval or leave it out", zap.Duration("poll_interval", sleep), zap.Uint32("repeat", repeat))
		}
	}
	return repeat, interval, sleep, nil
}

func tcpLiveFrame(t *tcpTarget, template []byte) []byte {
	// The live frame is one byte longer than the largest segment, so every
	// segment resizes it with bpf_xdp_adjust_tail. The kernel refreshes the
	// xdp_frame length after a run only when the program changed data_end;
	// a full-size segment on an unresized frame would otherwise go out with
	// whatever length the previous user of the recycled page left (on veth,
	// the peer's XDP program shrinking it in place into an ACK), i.e. a
	// header-only frame claiming mss bytes of payload.
	// The SYN (headers + options) must not hit that length either.
	liveFrame := append([]byte(nil), template...)
	if synLen := int(t.hdrLen) + tcpSynOptLen; synLen > len(liveFrame) {
		liveFrame = append(liveFrame, make([]byte, synLen-len(liveFrame))...)
	}
	if len(liveFrame) < 2048 {
		liveFrame = append(liveFrame, make([]byte, 2048-len(liveFrame))...)
	}
	return append(liveFrame, 0)
}

// tcpRunStop is the state of runTCP's main loop: how the load phase ended,
// which deadlines are armed, and the first worker or loop error.
type tcpRunStop struct {
	x            *Xdperf
	started      time.Time
	repeat       uint32
	pause        time.Duration
	recs         []coreelf.BpfTcpStats
	flows        uint64
	budgetStates []coreelf.BpfPktState
	packetCounts []coreelf.BpfDatarec
	linger       time.Duration
	drainTimeout time.Duration

	// once and firstErr are shared with the worker goroutines: firstErr is
	// written only inside once.Do and read only after wg.Wait. Every other
	// field belongs to the goroutine that runs wait.
	once     sync.Once
	firstErr error

	countReached  bool
	draining      bool
	aborting      bool
	loadEnded     time.Time
	loadStats     coreelf.BpfTcpStats
	stopReason    string
	durationCh    <-chan time.Time
	lingerCh      <-chan time.Time
	drainDeadline <-chan time.Time
	abortDeadline <-chan time.Time
}

func (x *Xdperf) newTCPRunStop(started time.Time, repeat uint32, interval, sleep time.Duration) *tcpRunStop {
	recs := make([]coreelf.BpfTcpStats, ebpf.MustPossibleCPU())
	flows := uint64(x.mixed.flows)
	// Covers the longest retry sequence after drain starts (FIN backoff, or
	// the FIN_WAIT_2 ACK probes), plus slack.
	drainTimeout := tcpBackoffSpan*x.tcpRTO() + time.Second
	pause := max(interval, sleep)
	drainTimeout += mixedDrainSchedulingGrace(flows, uint64(len(x.cpus)), uint64(repeat), pause)
	return &tcpRunStop{
		x:            x,
		started:      started,
		repeat:       repeat,
		pause:        pause,
		recs:         recs,
		flows:        flows,
		budgetStates: make([]coreelf.BpfPktState, len(recs)),
		packetCounts: make([]coreelf.BpfDatarec, len(recs)),
		// After the last flow closes, keep the RX program attached for a while so
		// that a retransmitted FIN from the peer is still answered instead of
		// hitting the kernel (which would reply with RST and leave the peer in
		// LAST-ACK).
		linger:       2 * x.tcpRTO(),
		drainTimeout: drainTimeout,
		stopReason:   "worker stopped",
	}
}

func (r *tcpRunStop) wait(ctx context.Context, tick <-chan time.Time, sig <-chan os.Signal, workersDone <-chan struct{}) {
	for {
		select {
		case <-tick:
			if r.poll() {
				return
			}
		case <-r.lingerCh:
			return
		case <-r.durationCh:
			r.durationCh = nil
			r.startDrain("duration elapsed")
		case <-sig:
			if r.onSignal() {
				return
			}
		case <-r.drainDeadline:
			r.drainDeadline = nil
			r.startAbort("drain timeout: some flows did not close cleanly")
		case <-r.abortDeadline:
			return
		case <-workersDone:
			return
		case <-ctx.Done():
			return
		}
	}
}

// poll runs the checks of one tick. It returns true when the loop must stop:
// a read on the --count path failed; its error is recorded through once, so
// a worker's earlier error wins.
func (r *tcpRunStop) poll() (stop bool) {
	x := r.x
	if x.mixedCountLimited() && !r.draining && !r.countReached {
		inTransit, err := r.pollCount()
		if err != nil {
			r.once.Do(func() { r.firstErr = err })
			return true
		}
		if inTransit {
			return false
		}
	}
	if r.lingerCh == nil && r.allClosed() {
		reason := "all flows closed"
		if x.cfg.Duration > 0 && !time.Now().Before(r.started.Add(x.cfg.Duration)) {
			reason = "duration elapsed"
		}
		r.startDrain(reason)
		r.lingerCh = time.After(r.linger)
	}
	return false
}

// pollCount ends the load phase when the TX count pool is used up. inTransit
// means the pool looks empty while fewer than --count segments were sent:
// the caller skips the rest of this tick and checks again on the next one.
// It returns false, nil both when the count is not reached and when it has
// just been reached.
func (r *tcpRunStop) pollCount() (inTransit bool, err error) {
	x := r.x
	var remaining int64
	if err := x.bpfobjs.MixedBudgetMap.Lookup(uint32(0), &remaining); err != nil {
		return false, fmt.Errorf("read TX count pool: %w", err)
	}
	if err := x.bpfobjs.PktStateMap.Lookup(uint32(0), &r.budgetStates); err != nil {
		return false, fmt.Errorf("read TX budgets: %w", err)
	}
	if !x.mixedCountReached(remaining, r.budgetStates) {
		return false, nil
	}
	// Pool and per-CPU reads can catch a reservation in transit.
	if err := x.bpfobjs.TxStatsMap.Lookup(uint32(0), &r.packetCounts); err != nil {
		return false, err
	}
	tcpStats, err := x.readTCPStats(r.recs)
	if err != nil {
		return false, err
	}
	sent := tcpStats.TxPkts
	for _, p := range r.packetCounts {
		sent += p.Packets
	}
	if sent < x.cfg.Count {
		return true, nil
	}
	r.countReached = true
	r.loadEnded = time.Now()
	r.loadStats = tcpStats
	r.stopReason = "count reached"
	x.Logger.Info("count reached", zap.Uint64("count", x.cfg.Count))
	r.lingerCh = time.After(r.linger)
	r.durationCh, r.drainDeadline, r.abortDeadline = nil, nil, nil
	return false, nil
}

func (r *tcpRunStop) allClosed() bool {
	x := r.x
	s, err := x.readTCPStats(r.recs)
	if err != nil {
		return false
	}
	if !x.mixed.repeat {
		return s.Done+s.Failed+s.Skipped >= r.flows
	}
	for owner := range x.cpus {
		var closed uint32
		if err := x.bpfobjs.MixedClosedMap.Lookup(uint32(owner), &closed); err != nil {
			return false
		}
		count := (x.mixed.flows + len(x.cpus) - 1 - owner) / len(x.cpus)
		if closed < uint32(count) {
			return false
		}
	}
	return true
}

// onSignal returns true when the loop must exit at once: the signal came
// after the abort had started.
func (r *tcpRunStop) onSignal() (stop bool) {
	if r.aborting {
		r.x.Logger.Warn("third signal: exiting immediately")
		return true
	}
	if r.draining {
		r.startAbort("second signal")
		return false
	}
	r.startDrain("signal")
	return false
}

// startAbort resets every open flow with RST (so the peer does not keep the
// connection into the next run) and gives the workers a moment to send them.
func (r *tcpRunStop) startAbort(reason string) {
	if r.aborting {
		return
	}
	r.aborting = true
	r.stopReason = reason
	r.x.Logger.Warn("aborting: resetting open flows", zap.String("reason", reason))
	if err := r.x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) { c.Drain = 1; c.Abort = 1 }); err != nil {
		r.x.Logger.Warn("failed to set abort flag", zap.Error(err))
	}
	// One RST per TX iteration: with --pps or a poll interval a worker runs
	// `repeat` iterations every `pause`, and in the worst case one worker
	// owns every flow, so it needs ceil(flows/repeat) runs. One more
	// run covers an abort that lands right after a run, and the whole
	// is doubled for slack.
	grace := tcpAbortGrace
	if r.pause > 0 {
		runs := (r.flows + uint64(r.repeat) - 1) / uint64(r.repeat)
		if need := 2 * time.Duration(runs+1) * r.pause; need > grace {
			grace = need
		}
	}
	r.abortDeadline = time.After(grace)
}

func (r *tcpRunStop) startDrain(reason string) {
	if r.draining {
		return
	}
	var err error
	r.draining = true
	if r.loadEnded.IsZero() {
		r.loadEnded = time.Now()
		r.loadStats, err = r.x.readTCPStats(r.recs)
		if err != nil {
			r.x.Logger.Warn("failed to read load statistics", zap.Error(err))
			r.once.Do(func() { r.firstErr = err })
		}
		r.stopReason = reason
	}
	if r.countReached {
		r.lingerCh = nil
	}
	r.x.Logger.Info("draining: closing all flows", zap.String("reason", reason))
	if err := r.x.drainTCP(); err != nil {
		r.x.Logger.Warn("failed to set drain flag", zap.Error(err))
	}
	r.drainDeadline = time.After(r.drainTimeout)
}

func (r *tcpRunStop) showFinalStats() (coreelf.BpfTcpStats, error) {
	x := r.x
	s, statsErr := x.showTCPFinalStats(r.recs)
	ended := time.Now()
	if r.loadEnded.IsZero() {
		r.loadEnded, r.loadStats = ended, s
	}
	x.showTCPConnectionRates(r.loadStats, r.loadEnded.Sub(r.started), ended.Sub(r.loadEnded), r.stopReason)
	if err := x.showMixedStats(); err != nil && statsErr == nil {
		statsErr = err
	}
	return s, statsErr
}

func (x *Xdperf) finishTCPFlowReport(flowReport *tcpFlowReportStreamer) error {
	var reportErr error
	if flowReport != nil {
		reportErr = flowReport.finish(x)
	} else {
		reportErr = x.writeTCPFlowReport()
	}
	if reportErr != nil {
		x.Logger.Error("tcp flow report failed", zap.Error(reportErr))
	}
	return reportErr
}

func tcpFlowTerminal(state uint8) bool {
	return state == tcpFlowDone || state == tcpFlowFailed || state == tcpFlowSkipped
}

// tcpCountUnfinished counts connections that had not reached a terminal state
// when --count halted a repeating run: unfinished attempts on finite groups
// plus in-flight started connections on unlimited repeating groups.
func tcpCountUnfinished(groups []mixedGroup, slotCur []uint32, lookupFlow func(uint32) (coreelf.BpfTcpFlow, error)) (uint64, error) {
	var unfinished uint64
	for _, g := range groups {
		var n uint64
		var err error
		if g.repeat {
			n, err = tcpSlotsUnfinished(g, slotCur, lookupFlow)
		} else {
			n, err = tcpFlowsUnfinished(g, lookupFlow)
		}
		if err != nil {
			return 0, err
		}
		unfinished += n
	}
	return unfinished, nil
}

func tcpFlowsUnfinished(g mixedGroup, lookupFlow func(uint32) (coreelf.BpfTcpFlow, error)) (uint64, error) {
	var unfinished uint64
	for k := uint32(0); k < g.flowCount; k++ {
		f, err := lookupFlow(g.flowFirst + k)
		if err != nil {
			return 0, err
		}
		if !tcpFlowTerminal(f.State) {
			unfinished++
		}
	}
	return unfinished, nil
}

func tcpSlotsUnfinished(g mixedGroup, slotCur []uint32, lookupFlow func(uint32) (coreelf.BpfTcpFlow, error)) (uint64, error) {
	var unfinished uint64
	for s := uint32(0); s < g.slots; s++ {
		cur := slotCur[g.slotFirst+s]
		if cur == math.MaxUint32 || (g.attempts > 0 && uint64(s) >= g.attempts) {
			continue
		}
		f, err := lookupFlow(cur)
		if err != nil {
			return 0, err
		}
		if g.attempts == 0 {
			if f.Started != 0 && !tcpFlowTerminal(f.State) {
				unfinished++
			}
			continue
		}
		slotTarget := (g.attempts - uint64(s) + uint64(g.slots) - 1) / uint64(g.slots)
		doneOnSlot := f.ConnectionId / uint64(g.slots)
		if tcpFlowTerminal(f.State) {
			doneOnSlot++
		}
		if doneOnSlot < slotTarget {
			unfinished += slotTarget - doneOnSlot
		}
	}
	return unfinished, nil
}

func (x *Xdperf) unfinishedTCPAtCount(s coreelf.BpfTcpStats) (uint64, error) {
	if !x.mixed.repeat {
		flows := uint64(x.mixed.flows)
		if s.Done+s.Failed+s.Skipped < flows {
			return flows - (s.Done + s.Failed + s.Skipped), nil
		}
		return 0, nil
	}
	slotCur := make([]uint32, x.mixed.flows)
	for i := range slotCur {
		if err := x.bpfobjs.TcpSlotMap.Lookup(uint32(i), &slotCur[i]); err != nil {
			return 0, fmt.Errorf("tcp_slot_map[%d]: %w", i, err)
		}
	}
	return tcpCountUnfinished(x.mixed.groups, slotCur, func(idx uint32) (coreelf.BpfTcpFlow, error) {
		var f coreelf.BpfTcpFlow
		if err := x.bpfobjs.TcpFlowMap.Lookup(idx, &f); err != nil {
			return f, fmt.Errorf("tcp_flow_map[%d]: %w", idx, err)
		}
		return f, nil
	})
}

// finishTCPRun writes the summary and then reports failed flows and early
// peer closes in the exit status. The summary is written for those runs too:
// its failure and round counters are what such a run is read for.
func (x *Xdperf) finishTCPRun(s coreelf.BpfTcpStats) error {
	return errors.Join(x.tcpRunError(s), x.writeSummary())
}

// tcpRunError fails a run whose flows did not complete (e.g. every SYN
// refused), whose peers closed before the requested rounds were done, or whose
// streaming --tcp-flow-report dropped records from tcp_flow_rb.
func (x *Xdperf) tcpRunError(s coreelf.BpfTcpStats) error {
	var errs []error
	if s.Failed > 0 {
		errs = append(errs, fmt.Errorf("%d of %d flows failed (aborted %d, retransmit give-ups %d, FIN_WAIT_2 timeouts %d, response timeouts %d)",
			s.Failed, x.mixed.connections, s.Aborted, s.RtxGiveups, s.FinWait2Timeouts, s.RespTimeouts))
	}
	if err := tcpRoundsError(s); err != nil {
		errs = append(errs, err)
	}
	if s.RingbufDrops > 0 {
		errs = append(errs, fmt.Errorf("tcp flow report dropped %d records (ringbuf full)", s.RingbufDrops))
	}
	return errors.Join(errs...)
}

// tcpRoundsError fails a run whose peers closed before the requested rounds
// were done. Those flows still end cleanly (DONE), so Failed misses them.
func tcpRoundsError(s coreelf.BpfTcpStats) error {
	if s.ShortResponses == 0 && s.PeerClosedEarly == 0 {
		return nil
	}
	return fmt.Errorf("peers closed early: %d responses cut short, %d connections closed before the last round",
		s.ShortResponses, s.PeerClosedEarly)
}

func (x *Xdperf) showTCPConnectionRates(loadStats coreelf.BpfTcpStats, load, drain time.Duration, reason string) {
	seconds := max(load, 0).Seconds()
	var startedCPS, establishedCPS, doneCPS float64
	if seconds > 0 {
		startedCPS = float64(loadStats.Started) / seconds
		establishedCPS = float64(loadStats.Established) / seconds
		doneCPS = float64(loadStats.Done) / seconds
	}
	if x.summary != nil && x.summary.TCP != nil {
		s := x.summary.TCP
		s.Reason = reason
		s.LoadSeconds = seconds
		s.DrainLingerSeconds = drain.Seconds()
		s.StartedCPS = startedCPS
		s.EstablishedCPS = establishedCPS
		s.DoneCPS = doneCPS
	}
	x.Logger.Info("tcp connection rates", zap.String("reason", reason),
		zap.Float64("load_seconds", seconds), zap.Float64("drain_linger_seconds", drain.Seconds()),
		zap.Float64("started_cps", startedCPS),
		zap.Float64("established_cps", establishedCPS),
		zap.Float64("done_cps", doneCPS))
}

func (x *Xdperf) showTCPFinalStats(recs []coreelf.BpfTcpStats) (coreelf.BpfTcpStats, error) {
	s, err := x.readTCPStats(recs)
	if err != nil {
		return s, fmt.Errorf("failed to read tcp stats: %w", err)
	}
	var load coreelf.BpfTcpLoad
	if err := x.bpfobjs.TcpLoadMap.Lookup(uint32(0), &load); err != nil {
		return s, fmt.Errorf("read TCP occupancy: %w", err)
	}
	dropped := s.StartDroppedLate + s.StartDroppedBusy + s.StartDroppedQuarantine + s.StartDroppedScan + s.StartDroppedService
	unmet := x.mixed.cps > 0 && (dropped > 0 || s.StartPermits > s.Started)
	if x.summary != nil {
		x.summary.TCP = &tcpSummary{
			Flows:                  x.mixed.flows,
			TargetCPS:              x.mixed.cps,
			PollIntervalMicros:     uint64(x.cfg.TCPPollInterval / time.Microsecond),
			CPSUnmet:               unmet,
			SlotsInUse:             load.InUse,
			PeakSlotsInUse:         load.Peak,
			PortReuseDelayMillis:   uint64(x.mixed.portReuseDelay / time.Millisecond),
			StartOpportunities:     s.StartOpportunities,
			StartPermits:           s.StartPermits,
			StartDroppedLate:       s.StartDroppedLate,
			StartDroppedBusy:       s.StartDroppedBusy,
			StartDroppedQuarantine: s.StartDroppedQuarantine,
			StartDroppedScan:       s.StartDroppedScan,
			StartDroppedService:    s.StartDroppedService,
			PortReuses:             s.PortReuses,
			Started:                s.Started,
			PortExhausted:          false,
			SynSent:                s.SynSent,
			Established:            s.Established,
			Done:                   s.Done,
			Failed:                 s.Failed,
			RstRcvd:                s.RstRcvd,
			DataSegments:           s.DataSegs,
			DataBytesSent:          s.DataBytes,
			BytesAcked:             s.BytesAcked,
			Retransmits:            s.RtxSegs,
			RetransmitsTimeout:     s.RtxTimeouts,
			RetransmitsDupack:      s.RtxDupack,
			AcksRcvd:               s.AcksRcvd,
			AcksSent:               s.AcksSent,
			WindowStalls:           s.WindowStalls,
			IdleIterations:         s.IdleIters,
			Unexpected:             s.Unexpected,
			BuildErrors:            s.BuildErrors,
			FailedEstablished:      s.FailedEst,
			Skipped:                s.Skipped,
			Aborted:                s.Aborted,
			RstSent:                s.RstSent,
			RetransmitGiveups:      s.RtxGiveups,
			FinWait2Timeouts:       s.FinWait2Timeouts,
			AckProbes:              s.AckProbes,
			WindowProbes:           s.WindowProbes,
			ChallengeAcks:          s.ChallengeAcks,
			RoundsDone:             s.RoundsDone,
			ResponseBytes:          s.RespBytes,
			ResponseTimeouts:       s.RespTimeouts,
			ShortResponses:         s.ShortResponses,
			PeerClosedEarly:        s.PeerClosedEarly,
			RingbufDrops:           s.RingbufDrops,
		}
	}
	x.Logger.Info("tcp final statistics",
		zap.Int("flows", x.mixed.flows),
		zap.Uint32("target_cps", x.mixed.cps),
		zap.Bool("cps_unmet", unmet),
		zap.Uint32("slots_in_use", load.InUse),
		zap.Uint32("peak_slots_in_use", load.Peak),
		zap.Uint64("start_opportunities", s.StartOpportunities),
		zap.Uint64("start_permits", s.StartPermits),
		zap.Uint64("start_dropped_late", s.StartDroppedLate),
		zap.Uint64("start_dropped_busy", s.StartDroppedBusy),
		zap.Uint64("start_dropped_quarantine", s.StartDroppedQuarantine),
		zap.Uint64("start_dropped_scan", s.StartDroppedScan),
		zap.Uint64("start_dropped_service", s.StartDroppedService),
		zap.Uint64("port_reuses", s.PortReuses),
		zap.Uint64("started", s.Started),
		zap.Bool("port_exhausted", false),
		zap.Uint64("syn_sent", s.SynSent),
		zap.Uint64("established", s.Established),
		zap.Uint64("done", s.Done),
		zap.Uint64("failed", s.Failed),
		zap.Uint64("rst_rcvd", s.RstRcvd),
		zap.Uint64("data_segments", s.DataSegs),
		zap.Uint64("data_bytes_sent", s.DataBytes),
		zap.Uint64("bytes_acked", s.BytesAcked),
		zap.Uint64("retransmits", s.RtxSegs),
		zap.Uint64("retransmits_timeout", s.RtxTimeouts),
		zap.Uint64("retransmits_dupack", s.RtxDupack),
		zap.Uint64("acks_rcvd", s.AcksRcvd),
		zap.Uint64("acks_sent", s.AcksSent),
		zap.Uint64("window_stalls", s.WindowStalls),
		zap.Uint64("idle_iterations", s.IdleIters),
		zap.Uint64("unexpected", s.Unexpected),
		zap.Uint64("build_errors", s.BuildErrors),
		zap.Uint64("failed_established", s.FailedEst),
		zap.Uint64("skipped", s.Skipped),
		zap.Uint64("aborted", s.Aborted),
		zap.Uint64("rst_sent", s.RstSent),
		zap.Uint64("retransmit_giveups", s.RtxGiveups),
		zap.Uint64("fin_wait2_timeouts", s.FinWait2Timeouts),
		zap.Uint64("ack_probes", s.AckProbes),
		zap.Uint64("window_probes", s.WindowProbes),
		zap.Uint64("challenge_acks", s.ChallengeAcks),
		zap.Uint64("rounds_done", s.RoundsDone),
		zap.Uint64("response_bytes", s.RespBytes),
		zap.Uint64("response_timeouts", s.RespTimeouts),
		zap.Uint64("short_responses", s.ShortResponses),
		zap.Uint64("peer_closed_early", s.PeerClosedEarly),
		zap.Uint64("ringbuf_drops", s.RingbufDrops),
	)
	return s, nil
}

// initTCPStartClock is called after RX attach and map initialization, before TX starts.
func (x *Xdperf) initTCPStartClock() (time.Time, error) {
	if !x.mixed.repeat {
		return time.Now(), nil
	}
	// Give repeating workers the same clock and stagger their first opportunities.
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
		return time.Time{}, err
	}
	lead := time.Duration(0)
	if x.mixed.cps != 0 {
		lead = 100 * time.Millisecond
	}
	started := time.Now().Add(lead)
	startNS := uint64(clock.Nano() + int64(lead))
	if err := x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) {
		c.StartNs = startNS
		if x.cfg.Duration > 0 {
			c.EndNs = startNS + uint64(x.cfg.Duration)
		}
	}); err != nil {
		return time.Time{}, err
	}
	if x.mixed.cps == 0 {
		return started, nil
	}
	var err error
	if len(x.mixed.groups) == 1 {
		err = x.initTCPWorkerStartLimits()
	} else {
		err = x.initTCPGroupStartLimits()
	}
	if err != nil {
		return time.Time{}, err
	}
	return started, nil
}

func (x *Xdperf) initTCPWorkerStartLimits() error {
	workers := uint64(len(x.cpus))
	states := make([]coreelf.BpfTcpCpuState, ebpf.MustPossibleCPU())
	if err := x.bpfobjs.TcpCpuStateMap.Lookup(uint32(0), &states); err != nil {
		return err
	}
	slots := uint64(x.mixed.flows)
	full, tail := x.mixed.attempts/slots, x.mixed.attempts%slots
	for k, cpu := range x.cpus {
		// Complete rounds use all slots; the last partial round uses its prefix.
		owned := (slots + workers - 1 - uint64(k)) / workers
		tailOwned := uint64(0)
		if tail > uint64(k) {
			tailOwned = (tail + workers - 1 - uint64(k)) / workers
		}
		states[cpu].StartLimit = full*owned + tailOwned
	}
	return x.bpfobjs.TcpCpuStateMap.Put(uint32(0), states)
}

func (x *Xdperf) initTCPGroupStartLimits() error {
	workers := uint64(len(x.cpus))
	for j, g := range x.mixed.groups {
		if g.cps == 0 || g.attempts == 0 {
			continue
		}
		gstates := make([]coreelf.BpfTcpCpuState, ebpf.MustPossibleCPU())
		if err := x.bpfobjs.TcpGroupCpuMap.Lookup(uint32(j), &gstates); err != nil {
			return err
		}
		slots := uint64(g.slots)
		full, tail := g.attempts/slots, g.attempts%slots
		for k, cpu := range x.cpus {
			relFirst := uint64((uint32(k) + uint32(len(x.cpus)) - g.slotFirst%uint32(len(x.cpus))) % uint32(len(x.cpus)))
			owned := uint64(gstates[cpu].Count)
			tailOwned := uint64(0)
			if tail > relFirst {
				tailOwned = (tail + workers - 1 - relFirst) / workers
			}
			gstates[cpu].StartLimit = full*owned + tailOwned
		}
		if err := x.bpfobjs.TcpGroupCpuMap.Put(uint32(j), gstates); err != nil {
			return err
		}
	}
	return nil
}

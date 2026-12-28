package xdperf

import (
	"fmt"
	"math"
	"net"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
)

// mixedDrainSchedulingGrace allows every flow to be revisited even when
// completed entries consume most rate-limited iterations. Budget a full sweep
// for the initial action and each FIN/probe retry, for both closing phases.
func mixedDrainSchedulingGrace(flows, workers, repeat uint64, interval time.Duration) time.Duration {
	if interval == 0 {
		return 0
	}
	perWorker := (flows + workers - 1) / workers
	batches := (perWorker + repeat - 1) / repeat
	// One extra batch covers drain starting just after a worker's run.
	sweep := time.Duration(batches+1) * interval
	return 2 * (tcpMaxFinRetries + 2) * sweep
}

// decimalUint64 deliberately rejects signs, exponents and whitespace.
func decimalUint64(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("expected a uint64 decimal string")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("expected a uint64 decimal string, got %q", s)
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

type mixedGroup struct {
	weight, first, count uint32
	slotFirst, slots     uint32
	flowFirst, flowCount uint32
	portFirst            uint16
	portCount            uint32
	gridIPs, gridPorts   uint32
	gridSrcIPs           []net.IP
	variant              guest.PacketVariant
	window, mss          int
	rto                  time.Duration
	ipIDShared           uint8
	// per-group connection repetition
	repeat, reuse  bool
	attempts       uint64
	cps            uint32
	portReuseDelay time.Duration
	flowBytes      []uint64
	exchange       []tcpExchangeFlow
	// request/response rounds (tcp_cfg)
	closeByServer, untilFin uint8
	respTimeoutMs           uint32
}

// tcpDefaultResponseTimeout applies when response_timeout_ms is 0.
const tcpDefaultResponseTimeout = 10 * time.Second

// tcpExchangeFlow is the validated round setup of one flow. on matches the
// BPF test for a request/response flow (resp_target != 0 or until_fin);
// rounds 0 then means until drain.
type tcpExchangeFlow struct {
	on     bool
	resp   uint64
	rounds uint32
}

// parseTCPExchange validates the request/response fields of one TCP variant.
// It returns per-flow targets and whether any flow runs rounds.
func parseTCPExchange(f *guest.TCPFlowVariant, timed bool) ([]tcpExchangeFlow, bool, error) {
	if f.Close != "" && f.Close != "client" && f.Close != "server" {
		return nil, false, fmt.Errorf("close must be client or server")
	}
	out := make([]tcpExchangeFlow, len(f.Flows))
	hasRounds := f.ResponseUntilFin
	for i, flow := range f.Flows {
		xchg, err := parseTCPExchangeFlow(f, i, flow, timed)
		if err != nil {
			return nil, false, err
		}
		out[i] = xchg
		hasRounds = hasRounds || xchg.on
	}
	if !hasRounds && (f.Close != "" || f.ResponseTimeoutMillis != 0) {
		return nil, false, fmt.Errorf("close and response_timeout_ms require response_bytes or response_until_fin")
	}
	return out, hasRounds, nil
}

func parseTCPExchangeFlow(f *guest.TCPFlowVariant, i int, flow guest.TCPFlow, timed bool) (tcpExchangeFlow, error) {
	if f.ResponseUntilFin {
		// One request; the peer's FIN ends the response.
		if flow.ResponseBytes != "" || flow.Rounds != nil {
			return tcpExchangeFlow{}, fmt.Errorf("flow %d: response_until_fin sends one request and ends the response at the peer FIN; leave response_bytes and rounds unset", i)
		}
		return tcpExchangeFlow{on: true, rounds: 1}, nil
	}
	if flow.ResponseBytes == "" {
		if flow.Rounds != nil {
			return tcpExchangeFlow{}, fmt.Errorf("flow %d: rounds requires response_bytes", i)
		}
		return tcpExchangeFlow{}, nil
	}
	r, err := decimalUint64(flow.ResponseBytes)
	if err != nil {
		return tcpExchangeFlow{}, fmt.Errorf("flow %d response_bytes: %w", i, err)
	}
	if r == 0 {
		return tcpExchangeFlow{}, fmt.Errorf("flow %d: response_bytes must be above 0", i)
	}
	out := tcpExchangeFlow{on: true, resp: r, rounds: 1}
	if flow.Rounds != nil {
		out.rounds = *flow.Rounds
	}
	// Without a request nothing marks where the next response starts.
	if q, err := decimalUint64(flow.Bytes); err == nil && q == 0 && out.rounds != 1 {
		return tcpExchangeFlow{}, fmt.Errorf("flow %d: a download (bytes 0) has one response; rounds must be 1", i)
	}
	if out.rounds == 0 && !timed {
		return tcpExchangeFlow{}, fmt.Errorf("flow %d: rounds 0 runs until --duration, --count, or --infinite", i)
	}
	if out.rounds == 0 && f.Close == "server" {
		return tcpExchangeFlow{}, fmt.Errorf("flow %d: rounds 0 has no last round, so close server would always count the peer FIN as early", i)
	}
	if out.rounds == 0 && f.Connections != nil {
		return tcpExchangeFlow{}, fmt.Errorf("flow %d: rounds 0 never closes, so it cannot be used with connections", i)
	}
	return out, nil
}

type mixedPlan struct {
	packets                   guest.GeneratorProcessResponse
	groups                    []mixedGroup
	packetWeight, totalWeight uint32
	flows, portBase           int
	connections               int // number of retained port states
	attempts                  uint64
	cps                       uint32
	portReuseDelay            time.Duration
	reuse                     bool
	repeat                    bool
	destination               string
	features                  coreelf.MixedProgramFeatures
}

// prepareMixed validates the entire union before committing host configuration.
func (x *Xdperf) prepareMixed(resp *guest.GeneratorProcessResponse) error {
	if resp.TemplateType != guest.GeneratorTemplateTypeVariable {
		return nil
	}
	set := resp.VariablePacketTemplate
	hasTCP, err := x.checkMixedSet(set)
	if err != nil || !hasTCP {
		return err
	}
	portBase := 10000
	if set.TCPPortBase != 0 {
		portBase = int(set.TCPPortBase)
	}
	if portBase < 1 || portBase > 65535 {
		return fmt.Errorf("TCP flows exceed source port capacity")
	}
	plan, err := x.parseMixedVariants(set)
	if err != nil {
		return err
	}
	alloc, grids, err := planMixedPorts(plan.groups, 65536-portBase)
	if err != nil {
		return err
	}
	targets, exchange, err := x.layoutMixedGroups(plan, portBase, alloc, grids)
	if err != nil {
		return err
	}
	plan.features.FlowReport = plan.reuse && x.cfg.TCPFlowReport != ""
	if len(plan.groups) == 1 && plan.groups[0].repeat {
		plan.attempts = plan.groups[0].attempts
	}
	plan.portBase = portBase
	if !x.cfg.Infinite && x.cfg.Count > math.MaxInt64 && (!plan.repeat || !x.cfg.CountFromDuration || plan.packetWeight != 0) {
		return fmt.Errorf("mixed --count must be <= %d", int64(math.MaxInt64))
	}
	if plan.repeat && x.cfg.CountFromDuration && plan.packetWeight == 0 {
		x.cfg.Count = 0
	}
	if err := plan.checkTCPPoll(x.cfg.TCPPollInterval, len(x.cpus)); err != nil {
		return err
	}
	x.tcpVariantBytes, x.tcpExchange, x.mixed = targets, exchange, plan
	x.warnMixedWorkers()
	return nil
}

func (x *Xdperf) checkMixedSet(set guest.PacketVariantSet) (bool, error) {
	hasTCP := false
	for _, v := range set.Variants {
		switch v.Kind {
		case "", "packet":
			if v.TCPFlow != nil {
				return false, fmt.Errorf("packet variant cannot contain tcp_flow")
			}
		case "tcp_flow":
			hasTCP = true
		default:
			return false, fmt.Errorf("unknown variant kind %q", v.Kind)
		}
	}
	if !hasTCP {
		return false, nil
	}
	if len(set.Variants) > 16 || set.Pattern != guest.VariantSelectionModeMixed {
		return false, fmt.Errorf("mixed TCP variants require pattern=mixed and at most 16 variants")
	}
	if x.cfg.RxDevice != "" || x.cfg.SwapResp {
		return false, fmt.Errorf("mixed variants do not support --rx-device or --swap-resp")
	}
	return true, nil
}

func (x *Xdperf) parseMixedVariants(set guest.PacketVariantSet) (*mixedPlan, error) {
	plan := &mixedPlan{packets: guest.GeneratorProcessResponse{TemplateType: guest.GeneratorTemplateTypeVariable}}
	plan.packets.VariablePacketTemplate.Pattern = set.Pattern
	var total uint64
	for i, v := range set.Variants {
		if v.Weight == 0 {
			return nil, fmt.Errorf("mixed variant %d requires positive weight", i)
		}
		total += uint64(v.Weight)
		if total > math.MaxUint32 {
			return nil, fmt.Errorf("mixed weight sum exceeds uint32")
		}
		if v.Kind != "tcp_flow" {
			plan.packetWeight += v.Weight
			plan.packets.VariablePacketTemplate.Variants = append(plan.packets.VariablePacketTemplate.Variants, v)
			continue
		}
		group, destination, err := x.parseMixedTCPGroup(i, v, &plan.features)
		if err != nil {
			return nil, err
		}
		if plan.destination == "" {
			plan.destination = destination
		}
		plan.groups = append(plan.groups, group)
	}
	plan.totalWeight = uint32(total)
	return plan, nil
}

func (x *Xdperf) parseMixedTCPGroup(i int, v guest.PacketVariant, features *coreelf.MixedProgramFeatures) (mixedGroup, string, error) {
	f := v.TCPFlow
	if f == nil || len(f.Flows) == 0 || len(v.Checksums) != 0 {
		return mixedGroup{}, "", fmt.Errorf("TCP variant %d requires flows and cannot contain checksums", i)
	}
	repeat, attempts, reuseDelay, err := x.tcpGroupConnections(f)
	if err != nil {
		return mixedGroup{}, "", err
	}
	if err := validateTCPFlowParams(v); err != nil {
		return mixedGroup{}, "", fmt.Errorf("TCP variant %d: %w", i, err)
	}
	timed := x.cfg.Duration > 0 || x.cfg.Count != 0 || x.cfg.Infinite
	xchg, hasXchg, err := parseTCPExchange(f, timed)
	if err != nil {
		return mixedGroup{}, "", fmt.Errorf("TCP variant %d: %w", i, err)
	}
	features.Exchange = features.Exchange || hasXchg
	if err := addTCPVariantFeatures(i, v, features); err != nil {
		return mixedGroup{}, "", err
	}
	dest, err := tcpVariantDestination(i, v)
	if err != nil {
		return mixedGroup{}, "", err
	}
	if _, err := tcpFlowOptions(f, true); err != nil {
		return mixedGroup{}, "", err
	}
	if _, err := tcpFlowOptions(f, false); err != nil {
		return mixedGroup{}, "", err
	}
	canonical, err := canonicalTCPDestination(i, dest)
	if err != nil {
		return mixedGroup{}, "", err
	}
	if len(f.Flows) > 65536 {
		return mixedGroup{}, "", fmt.Errorf("TCP flows exceed source port capacity")
	}
	group := mixedGroup{
		weight: v.Weight, variant: v, window: 32, rto: 200 * time.Millisecond,
		repeat: repeat, attempts: attempts, cps: f.CPS, portReuseDelay: reuseDelay,
		flowBytes: make([]uint64, 0, len(f.Flows)),
		exchange:  make([]tcpExchangeFlow, 0, len(f.Flows)),
	}
	if err := setTCPGroupKnobs(i, f, hasXchg, &group); err != nil {
		return mixedGroup{}, "", err
	}
	if err := x.appendTCPFlowBytes(i, f, xchg, &group); err != nil {
		return mixedGroup{}, "", err
	}
	return group, canonical, nil
}

func (x *Xdperf) tcpGroupConnections(f *guest.TCPFlowVariant) (repeat bool, attempts uint64, reuseDelay time.Duration, err error) {
	if f.CPS > 1000000000 || (f.CPS > 0 && (f.Connections == nil || x.cfg.PPS != 0)) {
		return false, 0, 0, fmt.Errorf("cps must be <= 1000000000, requires connections, and cannot be used with --pps")
	}
	if f.PortReuseDelayMillis != 0 && (f.PortReuseDelayMillis < 1000 || f.Connections == nil) {
		return false, 0, 0, fmt.Errorf("port_reuse_delay_ms requires connections and must be >= 1000 (0 = 60000)")
	}
	if f.Connections == nil {
		return false, 0, 0, nil
	}
	untilEnd := *f.Connections == 0
	hasExplicitCount := x.cfg.Count != 0 && !x.cfg.CountFromDuration
	if untilEnd && x.cfg.Duration <= 0 && !hasExplicitCount && !x.cfg.Infinite {
		return false, 0, 0, fmt.Errorf("connections=0 requires --duration, --count, or --infinite")
	}
	reuseDelay = time.Minute
	if f.PortReuseDelayMillis != 0 {
		reuseDelay = time.Duration(f.PortReuseDelayMillis) * time.Millisecond
	}
	return true, uint64(*f.Connections), reuseDelay, nil
}

func addTCPVariantFeatures(i int, v guest.PacketVariant, features *coreelf.MixedProgramFeatures) error {
	f := v.TCPFlow
	payload, err := tcpPayload(f.PayloadPattern)
	if err != nil {
		return err
	}
	features.Payload = features.Payload || payload.Period != 0
	features.Timestamps = features.Timestamps || f.Timestamps
	if f.Encapsulation == nil {
		return nil
	}
	if len(v.Base.Data) == 0 {
		return fmt.Errorf("encapsulation requires base_packet")
	}
	p, err := parseTCPEncapsulation(v.Base, f.Encapsulation)
	if err != nil {
		return fmt.Errorf("TCP variant %d: %w", i, err)
	}
	features.Lengths = max(features.Lengths, uint32(len(p.lengths)))
	features.OuterIPs = max(features.OuterIPs, uint32(len(p.ips)))
	features.UDPs = max(features.UDPs, uint32(len(p.udps)))
	for j := range p.udps {
		if f.Encapsulation.UDPChecksums[j].Mode == "lco" {
			features.LCO = true
		}
	}
	return nil
}

func tcpVariantDestination(i int, v guest.PacketVariant) (string, error) {
	dest := v.TCPFlow.Destination
	if len(v.Base.Data) == 0 && v.Base.Length == 0 {
		return dest, nil
	}
	t, err := parseTCPVariant(v)
	if err != nil {
		return "", fmt.Errorf("TCP variant %d: %w", i, err)
	}
	inferred := net.JoinHostPort(t.dstIP.String(), strconv.Itoa(int(t.dstPort)))
	if dest == "" {
		return inferred, nil
	}
	h, p, e := net.SplitHostPort(dest)
	n, pe := strconv.Atoi(p)
	if e != nil || pe != nil || !net.ParseIP(h).Equal(t.dstIP) || n != int(t.dstPort) {
		return "", fmt.Errorf("TCP variant %d destination disagrees with base_packet", i)
	}
	return dest, nil
}

func canonicalTCPDestination(i int, dest string) (string, error) {
	host, port, err := net.SplitHostPort(dest)
	n, portErr := strconv.Atoi(port)
	if err != nil || net.ParseIP(host) == nil || portErr != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("TCP variant %d requires an IP literal and port 1..65535", i)
	}
	return net.JoinHostPort(net.ParseIP(host).String(), strconv.Itoa(n)), nil
}

func setTCPGroupKnobs(i int, f *guest.TCPFlowVariant, hasXchg bool, group *mixedGroup) error {
	if f.WindowSegs > 65535 {
		return fmt.Errorf("TCP variant %d window_segs must be in 1..65535 (0 = default)", i)
	}
	if f.WindowSegs != 0 {
		group.window = int(f.WindowSegs)
	}
	if f.MSS != 0 && (f.MSS < tcpMinMSS) {
		return fmt.Errorf("TCP variant %d mss must be 0 (default) or %d..65535", i, tcpMinMSS)
	}
	group.mss = int(f.MSS)
	if f.RTOMillis != 0 {
		group.rto = time.Duration(f.RTOMillis) * time.Millisecond
	}
	if f.IPID != "" && f.IPID != "flow" && f.IPID != "shared" {
		return fmt.Errorf("TCP variant %d ip_id must be flow or shared", i)
	}
	if f.IPID == "shared" {
		group.ipIDShared = 1
	}
	if !hasXchg {
		return nil
	}
	if f.Close == "server" {
		group.closeByServer = 1
	}
	if f.ResponseUntilFin {
		group.untilFin = 1
	}
	group.respTimeoutMs = uint32(tcpDefaultResponseTimeout / time.Millisecond)
	if f.ResponseTimeoutMillis != 0 {
		group.respTimeoutMs = f.ResponseTimeoutMillis
	}
	return nil
}

func (x *Xdperf) appendTCPFlowBytes(i int, f *guest.TCPFlowVariant, xchg []tcpExchangeFlow, group *mixedGroup) error {
	for k, flow := range f.Flows {
		b, err := decimalUint64(flow.Bytes)
		if err != nil {
			return fmt.Errorf("TCP variant %d bytes: %w", i, err)
		}
		group.exchange = append(group.exchange, xchg[k])
		if xchg[k].on {
			// bytes is the request size: 0 is a download, not unlimited.
			group.flowBytes = append(group.flowBytes, b)
			continue
		}
		if b == 0 && group.repeat {
			return fmt.Errorf("connections cannot be used with unlimited bytes (0)")
		}
		if b == 0 && x.cfg.Duration <= 0 && x.cfg.Count == 0 && !x.cfg.Infinite {
			return fmt.Errorf("unlimited TCP flow requires --count, --duration, or --infinite")
		}
		group.flowBytes = append(group.flowBytes, b)
	}
	return nil
}

// planMixedPorts first determines which groups would need to reuse ports
// with a single address. Keep that choice and the sampled addresses fixed
// while redistributing ports, so a group cannot switch modes between passes.
func planMixedPorts(groups []mixedGroup, capacity int) ([]int, []mixedGrid, error) {
	alloc := make([]int, len(groups))
	grids := make([]mixedGrid, len(groups))
	if err := allocMixedPorts(groups, grids, alloc, capacity); err != nil {
		return nil, nil, err
	}
	num2D := 0
	for i := range groups {
		ips, err := tcpGroupGrid(i, &groups[i], alloc[i])
		if err != nil {
			return nil, nil, err
		}
		if ips != nil {
			grids[i].ips = ips
			num2D++
		}
	}
	if num2D == 0 {
		return alloc, grids, nil
	}
	// A finite grid can return ports to any repeating group.
	if err := allocMixedPorts(groups, grids, alloc, capacity); err != nil {
		return nil, nil, err
	}
	if err := balanceGridFlows(groups, alloc, grids, num2D, capacity); err != nil {
		return nil, nil, err
	}
	return alloc, grids, nil
}

// Non-repeating groups and grids settled by the flow budget reserve their
// ports first. A finite group can make one attempt per address on each
// port before reuse. A zero limit means unbounded demand.
func allocMixedPorts(groups []mixedGroup, grids []mixedGrid, alloc []int, capacity int) error {
	limits := make([]uint64, len(groups))
	settled := make([]bool, len(groups))
	repeating := 0
	for i, g := range groups {
		switch {
		case !g.repeat:
			alloc[i] = len(g.flowBytes)
		case grids[i].ports > 0:
			alloc[i] = int(grids[i].ports)
		default:
			repeating++
			k := uint64(max(1, len(grids[i].ips)))
			limits[i] = (g.attempts + k - 1) / k
			continue
		}
		capacity -= alloc[i]
		settled[i] = true
	}
	if capacity < repeating {
		return fmt.Errorf("TCP flows exceed source port capacity")
	}
	fillRepeatingPorts(limits, alloc, settled, capacity, repeating)
	return nil
}

func fillRepeatingPorts(limits []uint64, alloc []int, settled []bool, remCap, unset int) {
	for unset > 0 {
		progressed := false
		share := remCap / unset
		for i := range limits {
			if !settled[i] && limits[i] > 0 && limits[i] <= uint64(share) {
				alloc[i] = int(limits[i])
				remCap -= alloc[i]
				settled[i] = true
				unset--
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	if unset > 0 {
		base, extra := remCap/unset, remCap%unset
		for i := range limits {
			if !settled[i] {
				alloc[i] = base
				if extra > 0 {
					alloc[i]++
					extra--
				}
			}
		}
	}
}

// mixedGrid is the 2D source-IP grid of a TCP group; a 1D group has no ips.
type mixedGrid struct {
	ips              []net.IP
	wantPorts, ports uint32
}

// balanceGridFlows reserves the 1D flows before sharing the rest between
// grids. Keep each grid's port share as its ceiling because an extra port
// costs one flow per address and could force another grid to shrink further.
// Only repeating 1D groups can take ports freed by the flow cap. Each port
// costs them one flow, so recheck the cap after each hand-off.
func balanceGridFlows(groups []mixedGroup, alloc []int, grids []mixedGrid, num2D, capacity int) error {
	for i := range grids {
		grids[i].wantPorts = uint32(alloc[i])
	}
	reserved := -1
	for {
		oneD := 0
		for i := range grids {
			if grids[i].ips == nil {
				oneD += alloc[i]
			}
		}
		// Each further pass must reserve more 1D flows, at most one per port.
		if oneD <= reserved {
			return nil
		}
		reserved = oneD
		if err := fillGridPorts(grids, uint64(maxTCPFlows-reserved), num2D); err != nil {
			return err
		}
		if err := allocMixedPorts(groups, grids, alloc, capacity); err != nil {
			return err
		}
	}
}

func tcpGroupGrid(group int, g *mixedGroup, ports int) ([]net.IP, error) {
	candidate := g.repeat && len(g.variant.Params) != 0 && (g.attempts == 0 || g.attempts > uint64(ports))
	if !candidate {
		return nil, nil
	}
	if rawCard, seq := tcpFlowParamRawCardinality(g.variant.Params); seq && rawCard > maxGridIPsPerGroup {
		return nil, fmt.Errorf("TCP group %d: 2D source IP range (%d) exceeds maximum %d source IPs per group", group, rawCard, maxGridIPsPerGroup)
	}
	distinctIPs, err := collectTCPGroupSourceIPs(g.variant, maxGridIPsPerGroup)
	if err != nil {
		return nil, fmt.Errorf("TCP group %d: %w", group, err)
	}
	if len(distinctIPs) <= 1 {
		return nil, nil
	}
	return distinctIPs, nil
}

func fillGridPorts(grids []mixedGrid, remFlows uint64, unset int) error {
	settled := make([]bool, len(grids))
	for unset > 0 {
		progressed := false
		share := remFlows / uint64(unset)
		for group := range grids {
			if grids[group].ips == nil || settled[group] {
				continue
			}
			want := uint64(len(grids[group].ips)) * uint64(grids[group].wantPorts)
			if want <= share {
				grids[group].ports = grids[group].wantPorts
				remFlows -= want
				settled[group] = true
				unset--
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	if unset > 0 {
		for group := range grids {
			if grids[group].ips == nil || settled[group] {
				continue
			}
			kIPs := uint64(len(grids[group].ips))
			share := remFlows / uint64(unset)
			p := share / kIPs
			if p > uint64(grids[group].wantPorts) {
				p = uint64(grids[group].wantPorts)
			}
			if p < 1 {
				return fmt.Errorf("TCP group %d: insufficient flow budget for %d source IPs", group, kIPs)
			}
			grids[group].ports = uint32(p)
			remFlows -= p * kIPs
			unset--
		}
	}
	return nil
}

func (x *Xdperf) layoutMixedGroups(plan *mixedPlan, portBase int, alloc []int, grids []mixedGrid) ([]uint64, []tcpExchangeFlow, error) {
	var targets []uint64
	var exchange []tcpExchangeFlow
	var slotCursor, flowCursor uint32
	portCursor := 0
	var sumCPS uint64
	var maxReuseDelay time.Duration
	for i := range plan.groups {
		g := &plan.groups[i]
		g.portFirst = uint16(portBase + portCursor)
		g.flowFirst = flowCursor
		x.placeMixedGroup(i, g, alloc[i], grids[i])
		plan.features.Grid2DRX = plan.features.Grid2DRX || grids[i].ips != nil
		if uint64(flowCursor)+uint64(g.flowCount) > maxTCPFlows {
			return nil, nil, fmt.Errorf("TCP flows exceed maximum capacity (%d)", maxTCPFlows)
		}
		portCursor += int(g.portCount)
		flowCursor += g.flowCount
		if g.repeat {
			plan.repeat = true
			g.reuse = g.attempts == 0 || g.attempts > uint64(g.flowCount)
			plan.reuse = plan.reuse || g.reuse
			if g.reuse && len(g.flowBytes) > int(g.flowCount) {
				g.flowBytes = g.flowBytes[:g.flowCount]
				g.exchange = g.exchange[:g.flowCount]
			}
			sumCPS += uint64(g.cps)
			if g.portReuseDelay > maxReuseDelay {
				maxReuseDelay = g.portReuseDelay
			}
		}
		g.slotFirst = slotCursor
		g.slots = uint32(len(g.flowBytes))
		g.first, g.count = g.slotFirst, g.slots
		slotCursor += g.slots
		targets = append(targets, g.flowBytes...)
		exchange = append(exchange, g.exchange...)
	}
	if slotCursor > maxTCPFlows {
		return nil, nil, fmt.Errorf("TCP slots (%d) exceed tcp_slot_map capacity (%d)", slotCursor, maxTCPFlows)
	}
	plan.cps = uint32(min(sumCPS, math.MaxUint32))
	plan.portReuseDelay = maxReuseDelay
	plan.flows, plan.connections = int(slotCursor), int(flowCursor)
	x.warnGridReuse(plan, 65536-portBase-portCursor)
	return targets, exchange, nil
}

// A grid can need more ports even when the flow cap cut only another
// grid's share. Count idle ports after the last hand-off to 1D groups.
func (x *Xdperf) warnGridReuse(plan *mixedPlan, idlePorts int) {
	if x.Logger == nil || idlePorts <= 0 {
		return
	}
	for i := range plan.groups {
		g := &plan.groups[i]
		if g.gridIPs <= 1 || g.attempts <= uint64(g.flowCount) {
			continue
		}
		x.Logger.Warn("TCP flow cap leaves ports idle. Reusing a source IP and port pair requires waiting for port_reuse_delay_ms",
			zap.Int("group", i),
			zap.Uint64("connections", g.attempts),
			zap.Uint32("unique_tuples", g.flowCount),
			zap.Uint64("reuse_attempts", g.attempts-uint64(g.flowCount)),
			zap.Int("idle_ports", idlePorts),
			zap.Int("free_flows", maxTCPFlows-plan.connections),
			zap.Int("max_flows", maxTCPFlows),
		)
	}
}

func (x *Xdperf) placeMixedGroup(group int, g *mixedGroup, ports int, grid mixedGrid) {
	g.portCount = uint32(ports)
	g.gridIPs = 1
	g.gridPorts = uint32(ports)
	g.flowCount = uint32(ports)
	if grid.ips != nil {
		kIPs := uint32(len(grid.ips))
		g.gridIPs = kIPs
		g.gridPorts = grid.ports
		g.portCount = grid.ports
		g.flowCount = kIPs * grid.ports
		g.gridSrcIPs = grid.ips
		if x.Logger != nil {
			x.Logger.Info("TCP 2D source-IP grid configured",
				zap.Int("group", group),
				zap.Uint32("grid_ips", g.gridIPs),
				zap.Uint32("grid_ports", g.gridPorts),
				zap.Uint32("flows", g.flowCount),
			)
			if grid.ports < grid.wantPorts {
				x.Logger.Warn("TCP 2D ports per source IP reduced to fit global flow cap",
					zap.Int("group", group),
					zap.Uint32("requested_ports", grid.wantPorts),
					zap.Uint32("allocated_ports", grid.ports),
					zap.Int("max_flows", maxTCPFlows),
				)
			}
		}
	} else if g.repeat && len(g.variant.Params) != 0 && x.Logger != nil {
		if rawCard, seq := tcpFlowParamRawCardinality(g.variant.Params); (seq && rawCard > uint64(len(g.flowBytes))) || (!seq && len(g.flowBytes) < maxGridIPsPerGroup) {
			x.Logger.Warn("repeating TCP group stays in 1D mode because connections <= allocated ports; only the first slots source IPs are used",
				zap.Int("group", group),
				zap.Uint64("connections", g.attempts),
				zap.Int("allocated_ports", ports),
				zap.Int("slots", len(g.flowBytes)),
			)
		}
	}
}

// mixedCountLimited reports whether the mixed TX budget enforces x.cfg.Count.
// Repeating TCP runs driven by --duration + --pps retain x.cfg.Count only as
// the packet Diff pool size when packet variants are present.
func (x *Xdperf) mixedCountLimited() bool {
	return x.mixed != nil && x.cfg.Count > 0 && !x.cfg.Infinite && (!x.mixed.repeat || !x.cfg.CountFromDuration)
}

func (x *Xdperf) initMixedMaps() error {
	if x.mixed.packetWeight != 0 {
		if err := x.initPacketGeneration(&x.mixed.packets); err != nil {
			return err
		}
	}
	if x.mixed.packetWeight == 0 {
		if err := x.initPktStateMap(make([]uint32, ebpf.MustPossibleCPU())); err != nil {
			return err
		}
	}
	cfg := coreelf.BpfMixedCfg{TotalWeight: x.mixed.totalWeight, PacketWeight: x.mixed.packetWeight, Groups: uint32(len(x.mixed.groups)), Workers: uint32(len(x.cpus))}
	if x.mixedCountLimited() {
		cfg.CountLimited = 1
		if err := x.bpfobjs.MixedBudgetMap.Put(uint32(0), int64(x.cfg.Count)); err != nil {
			return err
		}
	}
	if x.cfg.Receiver {
		cfg.Receive = 1
	}
	if err := x.bpfobjs.MixedCfgMap.Put(uint32(0), cfg); err != nil {
		return err
	}
	numCPU, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	upper := x.mixed.packetWeight
	for i, g := range x.mixed.groups {
		upper += g.weight
		entries := make([]coreelf.BpfMixedGroup, numCPU)
		for k, cpu := range x.cpus {
			// Match the global flow index modulo worker count used during drain.
			count := uint32(0)
			offset := (uint32(k) + uint32(len(x.cpus)) - g.first%uint32(len(x.cpus))) % uint32(len(x.cpus))
			if offset < g.count {
				count = (g.count-1-offset)/uint32(len(x.cpus)) + 1
			}
			entries[cpu] = coreelf.BpfMixedGroup{Upper: upper, First: g.first + offset, Count: count}
		}
		if err := x.bpfobjs.MixedGroupMap.Put(uint32(i), entries); err != nil {
			return err
		}
	}
	return nil
}

func (x *Xdperf) showMixedStats() error {
	n, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	mix := make([]coreelf.BpfMixedState, n)
	packets := make([]coreelf.BpfDatarec, n)
	if err := x.bpfobjs.MixedStateMap.Lookup(uint32(0), &mix); err != nil {
		return err
	}
	if err := x.bpfobjs.TxStatsMap.Lookup(uint32(0), &packets); err != nil {
		return err
	}
	var po, to, pn, tn, replies, dispatchErrors, packetBytes, packetErrors, rxPackets, drain uint64
	for _, s := range mix {
		po += s.PacketOpportunities
		to += s.TcpOpportunities
		drain += s.DrainOpportunities
		dispatchErrors += s.Errors
	}
	for _, s := range packets {
		pn += s.Packets
		packetBytes += s.Bytes
		packetErrors += s.DiffErrors + s.ChecksumErrors
	}
	if err := x.bpfobjs.RxStatsMap.Lookup(uint32(0), &packets); err != nil {
		return err
	}
	for _, s := range packets {
		rxPackets += s.Packets
	}
	tcp, err := x.readTCPStats(make([]coreelf.BpfTcpStats, ebpf.MustPossibleCPU()))
	if err != nil {
		return err
	}
	tn, replies = tcp.TxPkts, tcp.RxReplies
	ratio := float64(0)
	if pn+tn > 0 {
		ratio = float64(tn) / float64(pn+tn)
	}
	rx, err := x.readMixedRXStats()
	if err != nil {
		return err
	}
	if x.summary != nil {
		x.summary.Mixed = &mixedSummary{
			PacketOpportunities: po, TCPOpportunities: to, PacketTX: pn, TCPTX: tn,
			TCPRXReplies: replies, TCPTXRatio: ratio, DispatchErrors: dispatchErrors,
			PacketBytes: packetBytes, PacketErrors: packetErrors, PacketRX: rxPackets,
			PacketRXScope: "outer_udp", DrainOpportunities: drain,
			RXParseFailed: rx[0], RXPortOutside: rx[1], RXTupleMismatch: rx[2],
			RXNeighbor: rx[3], RXOther: rx[4], RXInvalidTCP: rx[5],
		}
	}
	fields := []zap.Field{}
	for i, reason := range mixedRXReasons {
		fields = append(fields, zap.Uint64("rx_"+reason, rx[i]))
	}
	if rx[2] != 0 {
		x.Logger.Warn("mixed RX packets in flow port range did not match a template; check peer addresses, ports and NAT", zap.Uint64("rx_tuple_mismatch", rx[2]))
	}
	x.Logger.With(fields...).Info("mixed final statistics", zap.Uint64("packet_opportunities", po), zap.Uint64("tcp_opportunities", to), zap.Uint64("packet_tx", pn), zap.Uint64("tcp_tx", tn), zap.Uint64("tcp_rx_replies", replies), zap.Float64("tcp_tx_ratio", ratio), zap.Uint64("dispatch_errors", dispatchErrors), zap.Uint64("packet_bytes", packetBytes), zap.Uint64("packet_errors", packetErrors), zap.Uint64("packet_rx", rxPackets), zap.String("packet_rx_scope", "outer_udp"), zap.Uint64("drain_opportunities", drain))
	if packetErrors != 0 {
		return fmt.Errorf("packet generation errors: %d", packetErrors)
	}
	if dispatchErrors != 0 {
		return fmt.Errorf("mixed dispatch errors: %d", dispatchErrors)
	}
	return nil
}

// Keep the order in sync with enum mixed_rx_reason in xdp_mixed_rx_stats.h.
var mixedRXReasons = [...]string{"parse_failed", "port_outside", "tuple_mismatch", "neighbor", "other", "invalid_tcp"}

type mixedRXTotals [6]uint64

func (x *Xdperf) readMixedRXStats() (mixedRXTotals, error) {
	recs := make([]coreelf.BpfMixedRxStats, ebpf.MustPossibleCPU())
	if err := x.bpfobjs.MixedRxStatsMap.Lookup(uint32(0), &recs); err != nil {
		return mixedRXTotals{}, err
	}
	var totals mixedRXTotals
	for _, rec := range recs {
		for i, value := range rec.Counts {
			totals[i] += value
		}
	}
	return totals, nil
}

// validateRunBounds needs the plugin response to distinguish finite TCP-only runs.
func (c *Config) validateRunBounds(mixed *mixedPlan) error {
	if c.Infinite {
		if mixed == nil || mixed.packetWeight != 0 {
			if c.Count == 0 {
				return fmt.Errorf("--infinite requires --count to be specified (used as packet pool size)")
			}
			return c.validateCountParallelism()
		}
		if c.Count > 0 {
			return fmt.Errorf("--infinite with TCP-only variants does not accept --count")
		}
		return nil
	}
	if c.DurationCountError != nil && (mixed == nil || !mixed.repeat || mixed.packetWeight != 0) {
		return c.DurationCountError
	}
	if (mixed == nil || mixed.packetWeight != 0) && c.Count == 0 && c.Duration == 0 {
		return fmt.Errorf("either --count or --duration must be specified")
	}
	if (mixed == nil || mixed.packetWeight != 0) && c.Duration > 0 && c.PPS == 0 {
		return fmt.Errorf("--duration requires --pps to be specified with packet variants")
	}
	return nil
}

func (x *Xdperf) mixedCountReached(remaining int64, states []coreelf.BpfPktState) bool {
	if !x.mixedCountLimited() || remaining > 0 {
		return false
	}
	for _, cpu := range x.cpus {
		if states[cpu].Budget != 0 {
			return false
		}
	}
	return true
}

func (x *Xdperf) warnMixedWorkers() {
	if x.mixed.packetWeight == 0 && x.mixed.flows < len(x.cpus) {
		x.Logger.Warn("fewer TCP flows than TX workers: workers without flows remain idle",
			zap.Int("flows", x.mixed.flows), zap.Int("workers", len(x.cpus)))
	}
}

// tcpRTO bounds shutdown by the slowest TCP group.
func (x *Xdperf) tcpRTO() time.Duration {
	var rto time.Duration
	for _, g := range x.mixed.groups {
		rto = max(rto, g.rto)
	}
	return rto
}

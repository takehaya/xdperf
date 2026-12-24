package xdperf

import (
	"fmt"
	"math"
	"time"
)

const (
	// tcpMinPollInterval applies per worker, i.e. all workers together make at most
	// 4000 runs per second. The kernel destroys a page pool after every run and
	// walks all pools of the host under one lock: at 60000 runs per second three
	// workers spent more time there than sending.
	tcpMinPollInterval = 250 * time.Microsecond
	tcpMaxPollInterval = 10 * time.Millisecond

	// Starts that fall due during a sleep are made up after it, even when the
	// wakeup is late by this much. Older ones are dropped, as without a poll
	// interval.
	tcpPollLateness = 5 * time.Millisecond

	tcpTxScan = 8 // TCP_TX_SCAN: flows examined per TX iteration
	// A run this long (about 25 us) often still sees the peer's reply. With 64
	// iterations connections took two to four times as long for 13% less CPU.
	tcpMinPollRepeat = 128
	// A run that needs more than this is hardly ever followed by a useful sleep.
	tcpMaxPollRepeat = tcpTxRepeatBurst
	// tcpFrameCost is a cautious guess of the time per frame, for the frames that
	// fall due during the run itself (0.4 to 0.7 us were measured on veth).
	tcpFrameCost = time.Microsecond
)

// tcpWorkerShare returns the part of the slots, and so of the starts, that the
// worker with the most slots serves.
func tcpWorkerShare(slots, workers int) float64 {
	return float64((slots+workers-1)/workers) / float64(slots)
}

// tcpStartBurst returns the due starts a worker keeps (tcp_cfg.start_burst).
func tcpStartBurst(cps uint32, slots, workers int, poll time.Duration) uint32 {
	if poll <= 0 {
		return 1
	}
	due := float64(cps) * (poll + tcpPollLateness).Seconds() * tcpWorkerShare(slots, workers)
	return 1 + uint32(min(math.Ceil(due), math.MaxUint32/2))
}

// tcpPollRepeat returns the TX iterations per wakeup, and whether they are
// enough for the frames of all cps targets. mss holds the MSS of each group.
func (p *mixedPlan) tcpPollRepeat(mss []int, workers int, poll time.Duration) (repeat uint32, enough bool) {
	var need, room float64
	for i := range p.groups {
		g := &p.groups[i]
		// An iteration serves one group, picked by weight, and sends at most one frame.
		share := float64(g.weight) / float64(p.totalWeight)
		mine := tcpWorkerShare(len(g.flowBytes), workers)
		scan := math.Ceil(float64(len(g.flowBytes)) * mine / tcpTxScan)
		perSecond := float64(g.cps) * mine * g.iterationsPerConnection(mss[i]) / share
		// The part of the time that is left while these frames are sent.
		idle := max(1-perSecond*tcpFrameCost.Seconds(), 1e-3)
		frames := perSecond * poll.Seconds() / idle
		need = max(need, frames)
		// Twice the need works off a backlog.
		room = max(room, 2*(scan/share+frames))
	}
	return uint32(min(max(math.Ceil(room), tcpMinPollRepeat), tcpMaxPollRepeat)), need <= tcpMaxPollRepeat
}

// iterationsPerConnection returns the mean TX iterations of one connection
// without loss: SYN, the iteration reserved after it, FIN and the data segments.
func (g *mixedGroup) iterationsPerConnection(mss int) float64 {
	var data float64
	for i, b := range g.flowBytes {
		data += float64(max(g.exchange[i].rounds, 1)) * math.Ceil(float64(b)/float64(mss))
	}
	return 3 + data/float64(len(g.flowBytes))
}

// checkTCPPoll rejects plans whose traffic a sleeping worker would hold back, and
// intervals too short for the worker count. Validate cannot check the latter,
// because a CPU list in --cpu-mode overrides --parallelism.
func (p *mixedPlan) checkTCPPoll(poll time.Duration, workers int) error {
	if poll == 0 {
		return nil
	}
	if shortest := tcpMinPollInterval * time.Duration(workers); poll < shortest {
		return fmt.Errorf("--tcp-poll-interval must be at least %v with %d TX workers", shortest, workers)
	}
	if p.packetWeight > 0 {
		return fmt.Errorf("--tcp-poll-interval cannot be used with packet variants")
	}
	for i := range p.groups {
		if p.groups[i].cps == 0 {
			return fmt.Errorf("--tcp-poll-interval requires a cps target in every TCP variant")
		}
	}
	return nil
}

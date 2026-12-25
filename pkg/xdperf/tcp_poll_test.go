package xdperf

import (
	"bytes"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
)

func TestTCPStartBurst(t *testing.T) {
	for _, tt := range []struct {
		cps            uint32
		slots, workers int
		poll           time.Duration
		want           uint32
	}{
		{50000, 256, 1, 0, 1},                        // continuous polling keeps only the newest start
		{1000, 256, 1, 300 * time.Microsecond, 7},    // 5.3 due in 5.3 ms
		{50000, 256, 1, 300 * time.Microsecond, 266}, // 265 due in 5.3 ms
		{50000, 256, 4, 1000 * time.Microsecond, 76}, // 75 of 300 due in 6 ms
		{50000, 1, 4, 1000 * time.Microsecond, 301},  // one worker has the only slot
	} {
		if got := tcpStartBurst(tt.cps, tt.slots, tt.workers, tt.poll); got != tt.want {
			t.Errorf("tcpStartBurst(%d, %d, %d, %v) = %d, want %d", tt.cps, tt.slots, tt.workers, tt.poll, got, tt.want)
		}
	}
}

// The run must hold every frame that falls due during one interval, whatever
// the connection size, the number of rounds and the weight of the variant.
func TestTCPPollRepeat(t *testing.T) {
	group := func(weight, cps uint32, slots int, bytes uint64, rounds uint32) mixedGroup {
		g := mixedGroup{weight: weight, cps: cps}
		for range slots {
			g.flowBytes = append(g.flowBytes, bytes)
			g.exchange = append(g.exchange, tcpExchangeFlow{rounds: rounds})
		}
		return g
	}
	for name, tt := range map[string]struct {
		groups  []mixedGroup
		mss     []int // per group
		workers int
		poll    time.Duration
		frames  uint32 // due per interval, counted by hand
		enough  bool
	}{
		"small":              {[]mixedGroup{group(1, 5000, 256, 64, 1)}, []int{1448}, 1, 300 * time.Microsecond, 5, true},
		"64 KiB uploads":     {[]mixedGroup{group(1, 5000, 256, 65536, 0)}, []int{1448}, 1, time.Millisecond, 5 * 48, true},
		"ten rounds":         {[]mixedGroup{group(1, 20000, 256, 64, 10)}, []int{1448}, 1, time.Millisecond, 20 * 12, true},
		"two workers":        {[]mixedGroup{group(1, 5000, 256, 65536, 0)}, []int{1448}, 2, time.Millisecond, 5 * 48 / 2, true},
		"low-weight variant": {[]mixedGroup{group(9, 100, 256, 64, 1), group(1, 20000, 256, 64, 1)}, []int{1448, 1448}, 1, time.Millisecond, 20 * 3 * 10, true},
		"mss per group":      {[]mixedGroup{group(1, 100, 256, 64, 1), group(1, 5000, 256, 65536, 0)}, []int{8948, 1448}, 1, time.Millisecond, 5 * 49 * 2, true},
		"one slot":           {[]mixedGroup{group(1, 50, 1, 10_000_000, 0)}, []int{1448}, 2, time.Millisecond, 50 * 6907 / 1000, true},
		"too much":           {[]mixedGroup{group(1, 5000, 256, 1<<20, 0)}, []int{1448}, 1, 10 * time.Millisecond, tcpMaxPollRepeat, false},
		"too much with run":  {[]mixedGroup{group(1, 11000, 1024, 100_000, 0)}, []int{1448}, 1, 5 * time.Millisecond, tcpMaxPollRepeat, false},
	} {
		p := mixedPlan{groups: tt.groups}
		for _, g := range tt.groups {
			p.totalWeight += g.weight
		}
		repeat, enough := p.tcpPollRepeat(tt.mss, tt.workers, tt.poll)
		if repeat < max(tt.frames, tcpMinPollRepeat) || repeat > tcpMaxPollRepeat || enough != tt.enough {
			t.Errorf("%s: repeat %d enough %v, want at least %d and %v", name, repeat, enough, tt.frames, tt.enough)
		}
	}
}

func TestCheckTCPPoll(t *testing.T) {
	poll := 300 * time.Microsecond
	rated, closed := mixedGroup{cps: 100}, mixedGroup{}
	for name, tt := range map[string]struct {
		plan    mixedPlan
		workers int
		poll    time.Duration
		ok      bool
	}{
		"two workers":      {mixedPlan{groups: []mixedGroup{rated}}, 2, 2 * tcpMinPollInterval, true},
		"too many workers": {mixedPlan{groups: []mixedGroup{rated}}, 2, 2*tcpMinPollInterval - 1, false},
		"disabled":         {mixedPlan{packetWeight: 1, groups: []mixedGroup{closed}}, 1, 0, true},
		"cps":              {mixedPlan{groups: []mixedGroup{rated, rated}}, 1, poll, true},
		"no cps":           {mixedPlan{groups: []mixedGroup{rated, closed}}, 1, poll, false},
		"packet variants":  {mixedPlan{packetWeight: 1, groups: []mixedGroup{rated}}, 1, poll, false},
		"only packet data": {mixedPlan{packetWeight: 1}, 1, poll, false},
	} {
		if err := tt.plan.checkTCPPoll(tt.poll, tt.workers); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidateTCPPollInterval(t *testing.T) {
	for name, tt := range map[string]struct {
		edit func(*Config)
		ok   bool
	}{
		"off":          {func(c *Config) { c.TCPPollInterval = 0 }, true},
		"in range":     {func(*Config) {}, true},
		"too short":    {func(c *Config) { c.TCPPollInterval = tcpMinPollInterval - 1 }, false},
		"too long":     {func(c *Config) { c.TCPPollInterval = tcpMaxPollInterval + 1 }, false},
		"negative":     {func(c *Config) { c.TCPPollInterval = -time.Millisecond }, false},
		"receive only": {func(c *Config) { c.Sender, c.Receiver = false, true }, false},
	} {
		cfg := Config{Device: "lo", Sender: true, Parallelism: 1, PluginName: "tcpflow.go", TCPPollInterval: 300 * time.Microsecond}
		tt.edit(&cfg)
		if err := cfg.Validate(); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// startGate prepares slots TCP slots of which the first busy wait for a SYN-ACK.
// One start per second has been due since 4.1 s ago: 5 are due, the next is 0.9 s
// away. The returned function runs one TX iteration and reads the counters.
func startGate(t *testing.T, slots, busy int, burst uint32, ended bool) func() coreelf.BpfTcpStats {
	t.Helper()
	pinMixedTestCPU(t)
	v := extensionVariant(false)
	v.TCPFlow.Flows = make([]guest.TCPFlow, slots)
	for i := range v.TCPFlow.Flows {
		v.TCPFlow.Flows[i].Bytes = "1000"
	}
	x := setupFlowExtensions(t, v)
	for i := range slots {
		f := lookupExtensionFlow(t, x, uint32(i))
		if i < busy {
			f.State = tcpFlowSynSent
		}
		if err := x.bpfobjs.TcpFlowMap.Put(uint32(i), f); err != nil {
			t.Fatal(err)
		}
		if err := x.bpfobjs.TcpSlotMap.Put(uint32(i), uint32(i)); err != nil {
			t.Fatal(err)
		}
	}
	cpus := make([]coreelf.BpfTcpCpuState, ebpf.MustPossibleCPU())
	mixed := make([]coreelf.BpfMixedState, len(cpus))
	for i := range cpus {
		cpus[i] = coreelf.BpfTcpCpuState{Count: uint32(slots), Stride: 1}
		mixed[i].SelectedGroup = ^uint32(0)
	}
	if err := x.bpfobjs.TcpCpuStateMap.Put(uint32(0), cpus); err != nil {
		t.Fatal(err)
	}
	if err := x.bpfobjs.MixedStateMap.Put(uint32(0), mixed); err != nil {
		t.Fatal(err)
	}
	var clock unix.Timespec
	for { // a test VM may have booted a moment ago
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
			t.Fatal(err)
		}
		if clock.Sec >= 5 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	start := uint64(clock.Nano()) - uint64(4100*time.Millisecond)
	if err := x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) {
		c.TargetCps, c.SlotCount, c.StartBurst, c.StartNs, c.RtoNs = 1, uint32(slots), burst, start, 1<<56
		if ended {
			c.EndNs = start + uint64(4050*time.Millisecond)
		}
	}); err != nil {
		t.Fatal(err)
	}
	recs := make([]coreelf.BpfTcpStats, len(cpus))
	return func() coreelf.BpfTcpStats {
		t.Helper()
		if _, _, err := x.bpfobjs.XdpTxTcpMixed.Test(bytes.Repeat([]byte{0xa5}, 2049)); err != nil {
			t.Fatal(err)
		}
		s, err := x.readTCPStats(recs)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func TestTCPStartBurstBPF(t *testing.T) {
	type counts struct{ opportunities, late, started, busy, scan, service uint64 }
	for name, tt := range map[string]struct {
		slots, busy int
		burst       uint32
		ended       bool
		want        []counts // after each iteration
	}{
		// Three starts are kept. The iteration after a SYN belongs to existing
		// connections and costs no start, then the only slot is in use.
		"burst": {1, 0, 3, false, []counts{{3, 2, 1, 0, 0, 0}, {3, 2, 1, 0, 0, 0}, {4, 2, 1, 1, 0, 0}, {5, 2, 1, 2, 0, 0}, {5, 2, 1, 2, 0, 0}}},
		// Slots 0 to 7 are in use: the start stays due and goes out in slot 8.
		"busy scan":           {17, 8, 3, false, []counts{{2, 2, 0, 0, 0, 0}, {3, 2, 1, 0, 0, 0}}},
		"busy scan, no burst": {17, 8, 1, false, []counts{{5, 4, 0, 0, 1, 0}, {5, 4, 0, 0, 1, 0}}},
		// After the end the starts of the last sleep are not counted at all.
		"ended":           {1, 0, 3, true, []counts{{2, 2, 0, 0, 0, 0}, {2, 2, 0, 0, 0, 0}}},
		"ended, no burst": {1, 0, 1, true, []counts{{5, 5, 0, 0, 0, 0}, {5, 5, 0, 0, 0, 0}}},
	} {
		t.Run(name, func(t *testing.T) {
			run := startGate(t, tt.slots, tt.busy, tt.burst, tt.ended)
			for i, want := range tt.want {
				s := run()
				got := counts{s.StartOpportunities, s.StartDroppedLate, s.Started, s.StartDroppedBusy, s.StartDroppedScan, s.StartDroppedService}
				if got != want {
					t.Fatalf("iteration %d: got %+v, want %+v", i, got, want)
				}
			}
		})
	}
}

// Every map that holds a cps target must also hold its start_burst.
func TestTCPStartBurstMapsBPF(t *testing.T) {
	pinMixedTestCPU(t)
	v := extensionVariant(false)
	x := setupFlowExtensions(t, v, v)
	x.cfg.TCPPollInterval = time.Millisecond
	x.mixed.cps = 3000
	for i := range x.mixed.groups {
		x.mixed.groups[i].repeat, x.mixed.groups[i].cps = true, uint32(1000*(i+1))
	}
	target, err := parseTCPVariant(v)
	if err != nil {
		t.Fatal(err)
	}
	target.mss = 1024
	if err := x.initTCPMaps(target, v.Base.Data); err != nil {
		t.Fatal(err)
	}
	var cfg coreelf.BpfTcpCfg
	if err := x.bpfobjs.TcpCfgMap.Lookup(uint32(0), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.StartBurst != 19 { // 18 due in 6 ms
		t.Errorf("global start_burst %d, want 19", cfg.StartBurst)
	}
	for i, want := range []uint32{7, 13} {
		var tmpl coreelf.BpfTcpTemplate
		if err := x.bpfobjs.TcpTemplateMap.Lookup(uint32(i), &tmpl); err != nil {
			t.Fatal(err)
		}
		if tmpl.Cfg.StartBurst != want {
			t.Errorf("group %d start_burst %d, want %d", i, tmpl.Cfg.StartBurst, want)
		}
	}
}

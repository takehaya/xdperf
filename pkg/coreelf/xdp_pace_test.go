package coreelf

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func loadPaced(t *testing.T, gapsPS []uint64) *BpfObjects {
	t.Helper()
	objs, spec, err := ReadBaseCollectionWithSizes(map[string]any{"swap_resp": uint32(0)}, map[string]uint32{"diff_map": 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	if err := LoadPacedProgram(objs, spec, uint32(len(gapsPS))); err != nil {
		t.Fatal(err)
	}
	for i, gap := range gapsPS {
		if err := objs.PaceGapMap.Put(uint32(i), slices.Repeat([]uint64{gap}, ebpf.MustPossibleCPU())); err != nil {
			t.Fatal(err)
		}
	}
	base := buildUDPPacketSized(t, 5678, 64)
	setupSingleBase(t, objs, base, []BpfDiffEntry{makeDiffEntry(base, 64, 8080, false)})
	return objs
}

func startPaced(t *testing.T, objs *BpfObjects, cfg BpfPaceCfg, st BpfPaceState) {
	t.Helper()
	if err := objs.PaceStateMap.Put(uint32(0), slices.Repeat([]BpfPaceState{st}, ebpf.MustPossibleCPU())); err != nil {
		t.Fatal(err)
	}
	if err := objs.PaceCfgMap.Put(uint32(0), cfg); err != nil {
		t.Fatal(err)
	}
}

func ktime(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// TestBpfTxPacedGate checks every decision without sending. Gaps are either far
// longer than the test or a nanosecond, so the result does not depend on speed.
// Schedule zero is never placed in the past: a test VM may have just booted.
func TestBpfTxPacedGate(t *testing.T) {
	const (
		tx, drop = uint32(3), uint32(1) // XDP_TX, XDP_DROP
		minute   = uint64(time.Minute)
		ps       = uint64(1000)
	)
	objs := loadPaced(t, []uint64{10 * minute * ps, 0})
	pinCPU(t)
	setFirstGap := func(ns uint64) {
		t.Helper()
		if err := objs.PaceGapMap.Put(uint32(0), slices.Repeat([]uint64{ns * ps}, ebpf.MustPossibleCPU())); err != nil {
			t.Fatal(err)
		}
	}
	run := func(want ...uint32) {
		t.Helper()
		for i, action := range want {
			got, err := objs.XdpTxPaced.Run(&ebpf.RunOptions{Data: make([]byte, 64), DataOut: make([]byte, 256)})
			if err != nil {
				t.Fatal(err)
			}
			if got != action {
				t.Fatalf("run %d: action %d, want %d", i, got, action)
			}
		}
	}
	state := func() BpfPaceState {
		t.Helper()
		var all []BpfPaceState
		if err := objs.PaceStateMap.Lookup(uint32(0), &all); err != nil {
			t.Fatal(err)
		}
		// Only the pinned CPU has sent anything.
		return slices.MaxFunc(all, func(a, b BpfPaceState) int { return int(a.Sent) - int(b.Sent) })
	}

	// Nothing leaves before schedule zero.
	startPaced(t, objs, BpfPaceCfg{StartNs: ktime(t) + minute, Limited: 1}, BpfPaceState{Remaining: 9, Count: 2})
	run(drop)

	// The next departure follows the scheduled time, not the release time.
	startPaced(t, objs, BpfPaceCfg{StartNs: ktime(t), Limited: 1}, BpfPaceState{Remaining: 9, Count: 2})
	run(tx, drop)
	if st := state(); st.NextPs != 10*minute*ps || st.Remaining != 8 || st.Sent != 1 || st.Idx != 1 ||
		st.LateMaxNs == 0 || st.LateSumNs != st.LateMaxNs {
		t.Fatalf("state = %+v", st)
	}

	// The table wraps, and the packet limit stops an overdue schedule.
	setFirstGap(1)
	startPaced(t, objs, BpfPaceCfg{StartNs: ktime(t), Limited: 1}, BpfPaceState{Remaining: 3, Count: 2})
	run(tx, tx, tx, drop)
	if st := state(); st.NextPs != 2*ps || st.Sent != 3 || st.Remaining != 0 {
		t.Fatalf("state = %+v", st)
	}
	startPaced(t, objs, BpfPaceCfg{StartNs: ktime(t)}, BpfPaceState{Count: 2})
	run(tx, tx)

	// After a stall longer than the gap, catching up sends two packets at once;
	// shifting sends one and then waits a full gap.
	setFirstGap(uint64(time.Second))
	for shift, second := range []uint32{tx, drop} {
		startPaced(t, objs, BpfPaceCfg{StartNs: ktime(t), Limited: 1, Shift: uint32(shift)}, BpfPaceState{Remaining: 9, Count: 2})
		time.Sleep(1100 * time.Millisecond)
		run(tx, second)
	}
}

// TestXdpTxPacedLiveFrames sends real frames over veth. CI machines stall, so
// only lower bounds are checked: no frame may arrive before its departure time.
func TestXdpTxPacedLiveFrames(t *testing.T) {
	const packets = 9
	gaps := []uint64{0, 0, uint64(20 * time.Millisecond)} // bursts of three
	gapsPS := make([]uint64, len(gaps))
	for i := range gaps {
		gapsPS[i] = gaps[i] * 1000
	}
	objs := loadPaced(t, gapsPS)

	name := fmt.Sprintf("xdpc%d", os.Getpid())
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}); err != nil {
		t.Fatal(err)
	}
	var ifindex [2]int
	for i, n := range []string{name, name + "p"} {
		dev, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			t.Cleanup(func() { _ = netlink.LinkDel(dev) })
		}
		ifindex[i] = dev.Attrs().Index
		if err := netlink.LinkSetUp(dev); err != nil {
			t.Fatal(err)
		}
		attached, err := link.AttachXDP(link.XDPOptions{Program: objs.XdpPassDummy, Interface: ifindex[i]})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = attached.Close() })
	}
	protocol := binary.NativeEndian.Uint16([]byte{0x08, 0x00})
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(protocol))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: ifindex[1], Protocol: protocol}); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000}); err != nil {
		t.Fatal(err)
	}

	injectStrayFrame(t, ifindex[0])
	start := ktime(t) + uint64(10*time.Millisecond)
	startPaced(t, objs, BpfPaceCfg{StartNs: start, Limited: 1}, BpfPaceState{Remaining: packets, Count: uint32(len(gaps))})
	tid := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		// The gate state is per CPU, so the sender must stay on one. The thread
		// stays locked and is discarded with its affinity.
		runtime.LockOSThread()
		var set unix.CPUSet
		set.Set(0)
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			done <- err
			return
		}
		tid <- unix.Gettid()
		interrupted, err := RunLiveUntilSignal(objs.XdpTxPaced, make([]byte, 64),
			XdpMd{DataEnd: 64, IngressIfindex: uint32(ifindex[0])}, math.MaxUint32, 1)
		if err == nil && !interrupted {
			err = fmt.Errorf("the run ended without a signal")
		}
		done <- err
	}()
	var thread int
	select {
	case thread = <-tid:
	case err := <-done:
		t.Fatal(err)
	}
	// Interrupt the sender even when a check below fails. Otherwise the run
	// keeps going and the test waits for the global timeout.
	defer func() {
		if err := interruptRun(thread, done); err != nil {
			t.Errorf("sender: %v", err)
		}
	}()
	buf := make([]byte, 2048)
	due := start
	for i := range packets {
		if _, err := recvTestFrame(fd, buf); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if at := ktime(t); at < due {
			t.Fatalf("packet %d arrived %v early", i, time.Duration(due-at))
		}
		due += gaps[i%len(gaps)]
	}
	if n, err := recvTestFrame(fd, buf); err == nil {
		t.Fatalf("received %d bytes beyond the packet limit", n)
	}
}

// interruptRun signals the sender thread until its run returns.
func interruptRun(thread int, done <-chan error) error {
	for {
		if err := unix.Tgkill(unix.Getpid(), thread, unix.SIGURG); err != nil {
			// The thread may be gone because its run returned: prefer its error.
			select {
			case runErr := <-done:
				if runErr != nil {
					return runErr
				}
			case <-time.After(time.Second):
			}
			return err
		}
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Millisecond):
		}
	}
}

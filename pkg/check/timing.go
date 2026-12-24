// Package check holds the receiver-side checks of "xdperf check": each one
// compares what arrived with what the sender was meant to send.
package check

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"golang.org/x/sys/unix"
)

const (
	pollInterval = 50 * time.Millisecond
	// settle waits for packets still in flight, and shows surplus ones.
	settle = 200 * time.Millisecond
)

// parseSchedule returns nil for an empty string.
func parseSchedule(s string) (*guest.TxSchedule, error) {
	if s == "" {
		return nil, nil
	}
	var c guest.ScheduleConfig
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		return nil, fmt.Errorf("--schedule: %w", err)
	}
	sched, err := c.Build()
	if err != nil {
		return nil, fmt.Errorf("--schedule: %w", err)
	}
	return sched, nil
}

// enableHW turns on receive timestamps for all packets; undo restores the port.
func enableHW(dev string) (undo func(), err error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	old, err := unix.IoctlGetHwTstamp(fd, dev)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("read timestamp settings: %w", err), unix.Close(fd))
	}
	want := unix.HwTstampConfig{Tx_type: old.Tx_type, Rx_filter: unix.HWTSTAMP_FILTER_ALL}
	if err := unix.IoctlSetHwTstamp(fd, dev, &want); err != nil {
		return nil, errors.Join(fmt.Errorf("enable timestamps: %w", err), unix.Close(fd))
	}
	return func() {
		if err := unix.IoctlSetHwTstamp(fd, dev, old); err != nil {
			fmt.Fprintln(os.Stderr, "check timing: restore timestamp settings:", err)
		}
		_ = unix.Close(fd)
	}, nil
}

type receiver struct {
	clock    string // "hw" or "sw"
	maps     *coreelf.GapMaps
	link     link.Link
	cleanups []func()
}

func (r *receiver) close() {
	for i := len(r.cleanups) - 1; i >= 0; i-- {
		r.cleanups[i]()
	}
}

// attach starts receiving. clock is "hw", "sw" or "auto", which prefers hw.
func attach(iface *net.Interface, port uint16, clock string, record bool) (_ *receiver, err error) {
	r := &receiver{clock: "sw"}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	var prog *ebpf.Program
	if clock != "sw" && record {
		prog, err = r.loadHW(iface, port)
		if err != nil && clock == "hw" {
			return nil, fmt.Errorf("hardware timestamps: %w", err)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "check timing: using software timestamps:", err)
		}
	}
	if prog == nil {
		var objs struct {
			coreelf.GapMaps
			XdpGapSw *ebpf.Program `ebpf:"xdp_gap_sw"`
		}
		if err := coreelf.LoadGapReceiver(&objs, port, record, 0); err != nil {
			return nil, err
		}
		r.maps, prog = &objs.GapMaps, objs.XdpGapSw
		r.cleanups = append(r.cleanups, func() { _ = objs.GapMaps.Close(); _ = objs.XdpGapSw.Close() })
	}
	r.link, err = link.AttachXDP(link.XDPOptions{Program: prog, Interface: iface.Index, Flags: link.XDPDriverMode})
	if err != nil {
		return nil, fmt.Errorf("attach XDP to %s: %w", iface.Name, err)
	}
	r.cleanups = append(r.cleanups, func() { _ = r.link.Close() })
	return r, nil
}

func (r *receiver) loadHW(iface *net.Interface, port uint16) (*ebpf.Program, error) {
	undo, err := enableHW(iface.Name)
	if err != nil {
		return nil, err
	}
	var objs struct {
		coreelf.GapMaps
		XdpGapHw *ebpf.Program `ebpf:"xdp_gap_hw"`
	}
	if err := coreelf.LoadGapReceiver(&objs, port, true, iface.Index); err != nil {
		undo()
		return nil, err
	}
	r.clock, r.maps = "hw", &objs.GapMaps
	r.cleanups = append(r.cleanups, undo, func() { _ = objs.GapMaps.Close(); _ = objs.XdpGapHw.Close() })
	return objs.XdpGapHw, nil
}

func (r *receiver) counters() (arrived, missing uint64, err error) {
	err = errors.Join(r.maps.GapCounters.Lookup(uint32(0), &arrived), r.maps.GapCounters.Lookup(uint32(1), &missing))
	return arrived, missing, err
}

// stamps returns the recorded arrival times. Call it after detaching.
func (r *receiver) stamps(n uint64) ([]uint64, error) {
	mem, err := unix.Mmap(r.maps.GapStamps.FD(), 0, coreelf.MaxGapRecords*8, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("map records: %w", err)
	}
	all := unsafe.Slice((*uint64)(unsafe.Pointer(&mem[0])), coreelf.MaxGapRecords)
	out := append([]uint64(nil), all[:min(n, coreelf.MaxGapRecords)]...)
	return out, unix.Munmap(mem)
}

// wait blocks until the run ends; count 0 disables stopping by packet count.
func (r *receiver) wait(count uint64, sig <-chan os.Signal) error {
	input := make(chan struct{})
	go func() {
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		close(input)
	}()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		select {
		case <-sig:
			return nil
		case <-input:
			time.Sleep(settle)
			return nil
		case <-tick.C:
			arrived, missing, err := r.counters()
			if err != nil {
				return err
			}
			if count > 0 && arrived+missing >= count {
				time.Sleep(settle)
				return nil
			}
		}
	}
}

func writeRaw(path string, stamps []uint64) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	return errors.Join(binary.Write(w, binary.LittleEndian, stamps), w.Flush(), f.Close())
}

// TimingOptions are the settings of Timing.
type TimingOptions struct {
	Device   string // receiving interface
	Port     uint   // UDP destination port to record; other traffic passes
	Clock    string // timestamp source: hw, sw or auto
	Count    uint64 // packets the sender sends; needed for the err_* columns
	Schedule string // intended schedule as guest.ScheduleConfig JSON
	Raw      string // also write the sorted arrival times here (little-endian uint64, ns)
	DropOnly bool   // drop matching packets without recording or counting them
	Out      io.Writer
}

// Timing receives xdperf traffic, records when each packet arrives and
// compares the arrival times with the intended schedule. It uses the NIC's
// receive timestamps where the driver offers them to XDP.
//
// It records only untagged IPv4/UDP packets without IP options whose
// destination port is Port, and drops them; all other traffic passes.
//
// It prints "ready <clock>" once it is receiving. It stops when Count packets
// have arrived, on a line or end of input on stdin, or on SIGINT, SIGTERM,
// SIGHUP or SIGQUIT, and then prints one CSV row with the columns of
// TimingHeader. Started with & in a script or under nohup, stdin is /dev/null,
// so it stops right after starting: give it a stdin that stays open, such as
// bash's `exec 3> >(xdperf check timing ...)`, and close that descriptor to
// stop it.
//
// DropOnly drops the matching packets without recording or counting them, so
// it stops only on stdin or a signal and cannot be combined with Count.
func Timing(o TimingOptions) error {
	// The deferred r.close restores the NIC, so no signal may end the process:
	// stop signals only end the wait, and a closed stdout gives a write error.
	signal.Ignore(syscall.SIGPIPE)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sig)

	if o.Port == 0 || o.Port > 65535 {
		return fmt.Errorf("--port %d is outside 1..65535", o.Port)
	}
	if o.Clock != "hw" && o.Clock != "sw" && o.Clock != "auto" {
		return fmt.Errorf("--clock must be hw, sw or auto, got %q", o.Clock)
	}
	if o.Count > coreelf.MaxGapRecords {
		return fmt.Errorf("--count %d is above the limit of %d records", o.Count, coreelf.MaxGapRecords)
	}
	if o.DropOnly && o.Count > 0 {
		return fmt.Errorf("--drop-only does not count packets, so it cannot be combined with --count")
	}
	sched, err := parseSchedule(o.Schedule)
	if err != nil {
		return err
	}
	iface, err := net.InterfaceByName(o.Device)
	if err != nil {
		return fmt.Errorf("--device %q: %w", o.Device, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock limit: %w", err)
	}

	r, err := attach(iface, uint16(o.Port), o.Clock, !o.DropOnly)
	if err != nil {
		return err
	}
	defer r.close()
	if _, err := fmt.Fprintln(o.Out, "ready", r.clock); err != nil {
		return fmt.Errorf("write the ready line: %w", err)
	}
	if err := r.wait(o.Count, sig); err != nil {
		return err
	}
	if err := r.link.Close(); err != nil {
		return fmt.Errorf("detach XDP: %w", err)
	}
	if o.DropOnly {
		return nil
	}
	arrived, missing, err := r.counters()
	if err != nil {
		return err
	}
	if missing > 0 && arrived == 0 {
		fmt.Fprintf(os.Stderr, "check timing: none of the %d packets had a NIC timestamp; the driver may not give XDP receive timestamps, rerun with --clock sw\n", missing)
	}
	stamps, err := r.stamps(arrived)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(o.Out, row(r.clock, stamps, arrived, missing, o.Count, sched)); err != nil { // sorts stamps
		return fmt.Errorf("write the result: %w", err)
	}
	if o.Raw != "" {
		return writeRaw(o.Raw, stamps)
	}
	return nil
}

package coreelf

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// progRunAttr is the BPF_PROG_RUN part of union bpf_attr.
type progRunAttr struct {
	progFD      uint32
	retval      uint32
	dataSizeIn  uint32
	dataSizeOut uint32
	dataIn      uint64
	dataOut     uint64
	repeat      uint32
	duration    uint32
	ctxSizeIn   uint32
	ctxSizeOut  uint32
	ctxIn       uint64
	ctxOut      uint64
	flags       uint32
	cpu         uint32
	batchSize   uint32
	_           uint32
}

// RunLiveUntilSignal runs an XDP program in live-frame mode until it completes
// repeat iterations (interrupted = false) or the calling thread gets a signal
// (interrupted = true). ebpf.Program.Run restarts the whole run on a signal, so
// it cannot be stopped early.
func RunLiveUntilSignal(prog *ebpf.Program, data []byte, md XdpMd, repeat, batchSize uint32) (interrupted bool, err error) {
	if len(data) == 0 {
		return false, fmt.Errorf("live run needs packet data")
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&data[0])
	pin.Pin(&md)
	attr := progRunAttr{
		progFD:     uint32(prog.FD()),
		dataSizeIn: uint32(len(data)),
		dataIn:     uint64(uintptr(unsafe.Pointer(&data[0]))),
		repeat:     repeat,
		ctxSizeIn:  uint32(unsafe.Sizeof(md)),
		ctxIn:      uint64(uintptr(unsafe.Pointer(&md))),
		flags:      unix.BPF_F_TEST_XDP_LIVE_FRAMES,
		batchSize:  batchSize,
	}
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_TEST_RUN, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	runtime.KeepAlive(prog)
	switch {
	case errno == 0:
		return false, nil
	case errors.Is(errno, unix.EINTR):
		return true, nil
	default:
		return false, fmt.Errorf("bpf_prog_run: %w", errno)
	}
}

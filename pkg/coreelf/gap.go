package coreelf

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// LoadGapReceiver loads the programs and maps named by the tags of objs from the
// "xdperf check timing" receiver. hwIfindex binds the programs to a device, which
// xdp_gap_hw needs to read NIC timestamps; 0 loads them unbound.
func LoadGapReceiver(objs any, port uint16, record bool, hwIfindex int) error {
	spec, err := LoadGap()
	if err != nil {
		return err
	}
	if hwIfindex != 0 {
		prog := spec.Programs["xdp_gap_hw"]
		prog.Ifindex = uint32(hwIfindex)
		prog.Flags |= unix.BPF_F_XDP_DEV_BOUND_ONLY
	}
	var rec uint32
	if record {
		rec = 1
	}
	if err := spec.Variables["port"].Set(port); err != nil {
		return fmt.Errorf("set port: %w", err)
	}
	if err := spec.Variables["record"].Set(rec); err != nil {
		return fmt.Errorf("set record: %w", err)
	}
	if err := spec.LoadAndAssign(objs, nil); err != nil {
		return fmt.Errorf("load gap receiver: %w", err)
	}
	return nil
}

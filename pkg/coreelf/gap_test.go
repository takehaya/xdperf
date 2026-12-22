package coreelf

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
)

// TestBpfGapReceiver checks what the receiver records, drops and lets through.
func TestBpfGapReceiver(t *testing.T) {
	const port, xdpDrop, xdpPass = 8080, 1, 2
	wanted := buildUDPPacketSized(t, port, 64)
	otherPort := buildUDPPacketSized(t, port+1, 64)
	notIP := append([]byte(nil), wanted...)
	binary.BigEndian.PutUint16(notIP[12:], 0x86dd)

	for _, tt := range []struct {
		name    string
		record  bool
		packet  []byte
		action  uint32
		arrived uint64
	}{
		{"recorded", true, wanted, xdpDrop, 3},
		{"drop only", false, wanted, xdpDrop, 0},
		{"other port", true, otherPort, xdpPass, 0},
		{"other protocol", true, notIP, xdpPass, 0},
		{"short", true, wanted[:20], xdpPass, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var objs struct {
				GapMaps
				XdpGapSw *ebpf.Program `ebpf:"xdp_gap_sw"`
			}
			if err := LoadGapReceiver(&objs, port, tt.record, 0); err != nil {
				t.Fatal(err)
			}
			defer objs.GapMaps.Close()
			defer objs.XdpGapSw.Close()
			before := ktime(t)
			for range 3 {
				action, err := objs.XdpGapSw.Run(&ebpf.RunOptions{Data: tt.packet})
				if err != nil {
					t.Fatal(err)
				}
				if action != tt.action {
					t.Fatalf("action %d, want %d", action, tt.action)
				}
			}
			var arrived uint64
			if err := objs.GapCounters.Lookup(uint32(0), &arrived); err != nil {
				t.Fatal(err)
			}
			if arrived != tt.arrived {
				t.Fatalf("counted %d packets, want %d", arrived, tt.arrived)
			}
			for i := range uint32(arrived) {
				var at uint64
				if err := objs.GapStamps.Lookup(i, &at); err != nil {
					t.Fatal(err)
				}
				if at < before || at > ktime(t) {
					t.Fatalf("record %d is outside the test run", i)
				}
				before = at
			}
		})
	}
}

package xdperf

import (
	"errors"
	"math"
	"reflect"
	"testing"

	"github.com/takehaya/xdperf/pkg/coreelf"
)

// TestTCPCountUnfinishedSlots pins the slot rules of tcpCountUnfinished: a
// retired cursor and a slot past the attempts are skipped without a lookup,
// a slot's target is ceil((attempts-s)/slots), an unstarted flow of an
// unlimited group is not counted, and the first lookup error ends the count.
func TestTCPCountUnfinishedSlots(t *testing.T) {
	retired := uint32(math.MaxUint32)
	errLookup := errors.New("lookup failed")
	for _, tc := range []struct {
		name    string
		groups  []mixedGroup
		slotCur []uint32
		flows   map[uint32]coreelf.BpfTcpFlow
		fail    uint32 // flow index whose lookup fails, 0 for none
		want    uint64
		wantErr error
		lookups []uint32
	}{
		{
			// Flows 2..4: DONE, FAILED, SYN_SENT.
			name:    "finite flows",
			groups:  []mixedGroup{{flowFirst: 2, flowCount: 3}},
			flows:   map[uint32]coreelf.BpfTcpFlow{2: {State: tcpFlowDone}, 3: {State: tcpFlowFailed}, 4: {State: tcpFlowSynSent}},
			want:    1,
			lookups: []uint32{2, 3, 4},
		},
		{
			// 3 slots, 4 attempts: targets 2, 1, 1. Slot 0 is on connection 3
			// (round 1) and still open: 2-1 = 1. Slot 1 is retired. Slot 2 is on
			// connection 2 (round 0) and DONE: 1-1 = 0.
			name:    "attempts with a retired slot",
			groups:  []mixedGroup{{repeat: true, slotFirst: 1, slots: 3, attempts: 4}},
			slotCur: []uint32{7, 10, retired, 12},
			flows:   map[uint32]coreelf.BpfTcpFlow{10: {State: tcpFlowEstablished, ConnectionId: 3}, 12: {State: tcpFlowDone, ConnectionId: 2}},
			want:    1,
			lookups: []uint32{10, 12},
		},
		{
			// 3 slots, 2 attempts: slot 2 (s == attempts) has no attempt and is
			// not looked up. Slot 0 target 1, on connection 0 SYN_SENT: 1.
			// Slot 1 target 1, on connection 1 FAILED: 0.
			name:    "slot at the attempt count",
			groups:  []mixedGroup{{repeat: true, slots: 3, attempts: 2}},
			slotCur: []uint32{20, 21, 22},
			flows:   map[uint32]coreelf.BpfTcpFlow{20: {State: tcpFlowSynSent}, 21: {State: tcpFlowFailed, ConnectionId: 1}},
			want:    1,
			lookups: []uint32{20, 21},
		},
		{
			// 2 slots, 7 attempts: targets 4 and 3. Slot 0 is on connection 6
			// (round 3) open: 4-3 = 1. Slot 1 is on connection 1 (round 0) DONE:
			// 3-1 = 2.
			name:    "several rounds left",
			groups:  []mixedGroup{{repeat: true, slots: 2, attempts: 7}},
			slotCur: []uint32{30, 31},
			flows:   map[uint32]coreelf.BpfTcpFlow{30: {State: tcpFlowFinWait1, ConnectionId: 6}, 31: {State: tcpFlowDone, ConnectionId: 1}},
			want:    3,
			lookups: []uint32{30, 31},
		},
		{
			// Unlimited: only started, non-terminal flows count; a retired
			// cursor is skipped.
			name:    "unlimited",
			groups:  []mixedGroup{{repeat: true, slots: 4}},
			slotCur: []uint32{40, 41, retired, 43},
			flows:   map[uint32]coreelf.BpfTcpFlow{40: {State: tcpFlowSynSent}, 41: {State: tcpFlowEstablished, Started: 1}, 43: {State: tcpFlowSkipped, Started: 1}},
			want:    1,
			lookups: []uint32{40, 41, 43},
		},
		{
			// The second group's error discards the first group's count.
			name:    "lookup error",
			groups:  []mixedGroup{{flowCount: 1}, {repeat: true, slots: 2}, {flowFirst: 9, flowCount: 1}},
			slotCur: []uint32{50, 51},
			flows:   map[uint32]coreelf.BpfTcpFlow{0: {State: tcpFlowSynSent}},
			fail:    50,
			wantErr: errLookup,
			lookups: []uint32{0, 50},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lookups []uint32
			got, err := tcpCountUnfinished(tc.groups, tc.slotCur, func(idx uint32) (coreelf.BpfTcpFlow, error) {
				lookups = append(lookups, idx)
				if tc.fail != 0 && idx == tc.fail {
					return coreelf.BpfTcpFlow{}, errLookup
				}
				return tc.flows[idx], nil
			})
			if !errors.Is(err, tc.wantErr) || got != tc.want {
				t.Fatalf("got %d, %v; want %d, %v", got, err, tc.want, tc.wantErr)
			}
			if !reflect.DeepEqual(lookups, tc.lookups) {
				t.Fatalf("lookups %v, want %v", lookups, tc.lookups)
			}
		})
	}
}

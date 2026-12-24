package xdperf

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

var diffMapPoison = coreelf.BpfDiffEntry{PktLen: 0xBEEF, BaseIdx: 0xEE, DiffCount: 0xDD, LenChanged: 0xCC, CsumCached: 0xBB}

func fillDiffMap(t *testing.T, m *ebpf.Map, numCpus int, v coreelf.BpfDiffEntry) {
	t.Helper()
	values := make([]coreelf.BpfDiffEntry, numCpus)
	for i := range values {
		values[i] = v
	}
	for key := uint32(0); key < m.MaxEntries(); key++ {
		if err := m.Put(&key, values); err != nil {
			t.Fatalf("fill diff_map[%d]: %v", key, err)
		}
	}
}

func readDiffMap(t *testing.T, m *ebpf.Map, numCpus int) [][]coreelf.BpfDiffEntry {
	t.Helper()
	out := make([][]coreelf.BpfDiffEntry, m.MaxEntries())
	for key := range out {
		k := uint32(key)
		out[key] = make([]coreelf.BpfDiffEntry, numCpus)
		if err := m.Lookup(&k, &out[key]); err != nil {
			t.Fatalf("read diff_map[%d]: %v", key, err)
		}
	}
	return out
}

// diffMapIPv4UDP is an Ethernet/IPv4/UDP frame: IPv4 header at 14, UDP at 34.
func diffMapIPv4UDP() []byte {
	b := make([]byte, 64)
	b[12], b[13] = 0x08, 0x00
	b[14] = 0x45
	b[23] = 17
	return b
}

func diffAt(offset uint16, size uint8, seed byte) DiffValue {
	return DiffValue{Offset: offset, Size: size, OldValue: [8]byte{seed, 1, 2, 3, 4, 5, 6, 7}, NewValue: [8]byte{seed, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7}}
}

// wantDiffEntry is the map value for e, given the affects_csum mask of each diff.
func wantDiffEntry(e DiffEntry, masks []uint8) coreelf.BpfDiffEntry {
	var v coreelf.BpfDiffEntry
	v.BaseIdx = e.BaseIdx
	v.PktLen = e.PacketLen
	v.DiffCount = uint8(len(e.Diffs))
	if e.LenChanged {
		v.LenChanged = 1
	}
	for i, d := range e.Diffs {
		v.Diffs[i].Offset = d.Offset
		v.Diffs[i].Size = d.Size
		v.Diffs[i].OldValue = d.OldValue
		v.Diffs[i].NewValue = d.NewValue
		v.Diffs[i].AffectsCsum = masks[i]
	}
	return v
}

func TestInitDiffMap(t *testing.T) {
	const mapSize = 5
	objs, spec, err := coreelf.ReadBaseCollectionWithSizes(map[string]any{"swap_resp": uint32(0)}, map[string]uint32{"diff_map": mapSize})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	numCpus := ebpf.MustPossibleCPU()
	if numCpus < 2 {
		t.Skip("needs at least two possible CPUs")
	}
	last := numCpus - 1
	newX := func() (*Xdperf, *observer.ObservedLogs) {
		fillDiffMap(t, objs.DiffMap, numCpus, diffMapPoison)
		core, logs := observer.New(zap.InfoLevel)
		return &Xdperf{bpfobjs: objs, bpfSpec: spec, Logger: zap.New(core)}, logs
	}

	ipHeader := guest.ChecksumSpec{ChecksumOffset: 24, HeaderStart: 14, IPHeaderOffset: 14}
	udp := guest.ChecksumSpec{ChecksumOffset: 40, HeaderStart: 34, IPHeaderOffset: 14}
	bases := []BasePacketInfo{
		{Base: guest.BasePacket{Data: diffMapIPv4UDP(), Length: 64}, Checksums: []guest.ChecksumSpec{ipHeader, udp}},
		// Five specs: only the first four (max_checksum_entries) get a mask bit.
		{Base: guest.BasePacket{Data: diffMapIPv4UDP(), Length: 64}, Checksums: []guest.ChecksumSpec{ipHeader, ipHeader, ipHeader, ipHeader, ipHeader}},
	}
	eight := make([]DiffValue, 8)
	for i := range eight {
		eight[i] = diffAt(34, 2, byte(i))
	}
	entries := []DiffEntry{
		// Source IP is covered by the IPv4 header and the UDP pseudo-header.
		{BaseIdx: 0, PacketLen: 64, Diffs: []DiffValue{diffAt(26, 4, 0x10), diffAt(34, 2, 0x11)}},
		// TOS only in the IPv4 header, MAC in neither, UDP checksum field only in UDP.
		{BaseIdx: 0, PacketLen: 64, Diffs: []DiffValue{diffAt(15, 1, 0x20), diffAt(6, 6, 0x21), diffAt(40, 2, 0x22)}},
		{BaseIdx: 1, PacketLen: 64, Diffs: []DiffValue{diffAt(15, 1, 0x30)}},
		// A diff past the entry's own packet length leaves the UDP checksum alone.
		{BaseIdx: 0, PacketLen: 40, LenChanged: true, Diffs: []DiffValue{diffAt(40, 2, 0x40)}},
		{BaseIdx: 0, PacketLen: 64},
		{BaseIdx: 0, PacketLen: 64, Diffs: eight},
	}
	masks := [][]uint8{{0b11, 0b10}, {0b01, 0, 0b10}, {0b1111}, {0}, nil, {2, 2, 2, 2, 2, 2, 2, 2}}

	t.Run("contents", func(t *testing.T) {
		x, logs := newX()
		counts := make([]uint32, numCpus)
		counts[0], counts[last] = 2, 4
		if err := x.initDiffMap(entries, bases, counts, numCpus); err != nil {
			t.Fatal(err)
		}
		got := readDiffMap(t, objs.DiffMap, numCpus)
		for key := range got {
			for cpu, v := range got[key] {
				var want coreelf.BpfDiffEntry
				switch {
				case key == 4:
					want = diffMapPoison
				case cpu == 0 && key < 2:
					want = wantDiffEntry(entries[key], masks[key])
				case cpu == last:
					want = wantDiffEntry(entries[2+key], masks[2+key])
				}
				if v != want {
					t.Fatalf("diff_map[%d] cpu %d = %+v, want %+v", key, cpu, v, want)
				}
			}
		}
		all := logs.All()
		if len(all) != 1 || all[0].Message != "diff map populated" {
			t.Fatalf("logs = %+v", all)
		}
		fields := all[0].ContextMap()
		if fields["num_entries"] != int64(6) || fields["num_cpus"] != int64(numCpus) || fields["max_count_per_cpu"] != uint32(4) {
			t.Fatalf("log fields = %v", fields)
		}
	})

	t.Run("errors", func(t *testing.T) {
		nine := make([]DiffValue, 9)
		cpu0 := func(n uint32) []uint32 {
			c := make([]uint32, numCpus)
			c[0] = n
			return c
		}
		split := make([]uint32, numCpus)
		split[0], split[last] = 1, 2
		for _, tt := range []struct {
			name     string
			entries  []DiffEntry
			counts   []uint32
			want     string
			wrapped  bool
			keysDone int
			// written holds the value of each CPU in every written key; other CPUs are zero.
			written map[int]coreelf.BpfDiffEntry
		}{
			{"no entries", nil, cpu0(0), "no diff entries", false, 0, nil},
			{"too many diffs", []DiffEntry{entries[0], {Diffs: nine}}, cpu0(2), "entry 1 has 9 diffs, exceeds MAX_DIFFS_PER_PACKET (8)", false, 0, nil},
			{"counts past entries", []DiffEntry{entries[0], entries[4]}, split, "globalIdx 2 out of range for entries (len=2)", false, 1,
				map[int]coreelf.BpfDiffEntry{0: wantDiffEntry(entries[0], masks[0]), last: wantDiffEntry(entries[4], nil)}},
			{"key past map", []DiffEntry{entries[4], entries[4], entries[4], entries[4], entries[4], entries[4]}, cpu0(6), "failed to put diff map at key 5: ", true, mapSize,
				map[int]coreelf.BpfDiffEntry{0: wantDiffEntry(entries[4], nil)}},
		} {
			t.Run(tt.name, func(t *testing.T) {
				x, logs := newX()
				err := x.initDiffMap(tt.entries, bases, tt.counts, numCpus)
				if err == nil || !strings.HasPrefix(err.Error(), tt.want) || (!tt.wrapped && err.Error() != tt.want) {
					t.Fatalf("error = %v, want %q", err, tt.want)
				}
				if (errors.Unwrap(err) != nil) != tt.wrapped {
					t.Fatalf("wrapped = %v, want %v", errors.Unwrap(err) != nil, tt.wrapped)
				}
				if logs.Len() != 0 {
					t.Fatalf("logs = %+v", logs.All())
				}
				got := readDiffMap(t, objs.DiffMap, numCpus)
				for key := range got {
					for cpu, v := range got[key] {
						want := diffMapPoison
						if key < tt.keysDone {
							want = tt.written[cpu]
						}
						if v != want {
							t.Fatalf("diff_map[%d] cpu %d = %+v, want %+v", key, cpu, v, want)
						}
					}
				}
			})
		}
	})
}

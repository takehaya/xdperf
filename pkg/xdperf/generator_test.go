package xdperf

import (
	"errors"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/takehaya/xdperf/pkg/guest"
)

func TestGenerateSingleEntry(t *testing.T) {
	basePacket := guest.BasePacket{
		Data:   make([]byte, 100),
		Length: 100,
	}
	// Set some initial data
	basePacket.Data[34] = 0x04 // src port high byte (1024 = 0x0400)
	basePacket.Data[35] = 0x00 // src port low byte

	tests := []struct {
		name     string
		variant  guest.PacketVariant
		baseIdx  uint8
		checkFn  func(t *testing.T, entry DiffEntry)
	}{
		{
			name: "sequential single param",
			variant: guest.PacketVariant{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34, // UDP src port
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 1024, End: 1026},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
			},
			baseIdx: 0,
			checkFn: func(t *testing.T, entry DiffEntry) {
				if entry.BaseIdx != 0 {
					t.Errorf("BaseIdx = %d, want 0", entry.BaseIdx)
				}
				if len(entry.Diffs) != 1 {
					t.Errorf("len(Diffs) = %d, want 1", len(entry.Diffs))
					return
				}
				if entry.Diffs[0].Offset != 34 {
					t.Errorf("Diffs[0].Offset = %d, want 34", entry.Diffs[0].Offset)
				}
				if entry.Diffs[0].Size != 2 {
					t.Errorf("Diffs[0].Size = %d, want 2", entry.Diffs[0].Size)
				}
				expected, _ := valueToBytes(1024, 2)
				if entry.Diffs[0].NewValue != expected {
					t.Errorf("Diffs[0].NewValue = %v, want %v", entry.Diffs[0].NewValue, expected)
				}
			},
		},
		{
			name: "packet length variation",
			variant: guest.PacketVariant{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   guest.ByteStartPacketLength,
						ByteSize:    0,
						ByteRange:   guest.TemplateRange{Start: 64, End: 84},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
			},
			baseIdx: 1,
			checkFn: func(t *testing.T, entry DiffEntry) {
				if entry.BaseIdx != 1 {
					t.Errorf("BaseIdx = %d, want 1", entry.BaseIdx)
				}
				if entry.PacketLen != 64 {
					t.Errorf("PacketLen = %d, want 64", entry.PacketLen)
				}
				if !entry.LenChanged {
					t.Errorf("LenChanged = false, want true")
				}
				if len(entry.Diffs) != 0 {
					t.Errorf("len(Diffs) = %d, want 0 (packet length is not a diff)", len(entry.Diffs))
				}
			},
		},
		{
			name: "no params",
			variant: guest.PacketVariant{
				Base:   basePacket,
				Params: []guest.VariableParams{},
			},
			baseIdx: 2,
			checkFn: func(t *testing.T, entry DiffEntry) {
				if entry.BaseIdx != 2 {
					t.Errorf("BaseIdx = %d, want 2", entry.BaseIdx)
				}
				if entry.PacketLen != 100 {
					t.Errorf("PacketLen = %d, want 100", entry.PacketLen)
				}
				if entry.LenChanged {
					t.Errorf("LenChanged = true, want false")
				}
				if len(entry.Diffs) != 0 {
					t.Errorf("len(Diffs) = %d, want 0", len(entry.Diffs))
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := newVariantState(tt.variant.Params)
			entry, err := generateSingleEntry(tt.variant, state, tt.baseIdx)
			if err != nil {
				t.Fatalf("generateSingleEntry failed: %v", err)
			}
			tt.checkFn(t, entry)
		})
	}
}

func TestGenerateSingleEntry_Errors(t *testing.T) {
	basePacket := guest.BasePacket{
		Data:   make([]byte, 100),
		Length: 100,
	}

	tests := []struct {
		name    string
		variant guest.PacketVariant
		wantErr string
	}{
		{
			name: "ByteStart exceeds MaxUint16",
			variant: guest.PacketVariant{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   1 << 17, // Exceeds math.MaxUint16
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 1000, End: 1002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
			},
			wantErr: "byte_start",
		},
		{
			name: "ByteSize exceeds 8",
			variant: guest.PacketVariant{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    9, // Exceeds max 8
						ByteRange:   guest.TemplateRange{Start: 1000, End: 1002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
			},
			wantErr: "byte_size",
		},
		{
			name: "readBytesAt failure - offset out of range",
			variant: guest.PacketVariant{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   99, // offset 99 + size 4 = 103 > 100
						ByteSize:    4,
						ByteRange:   guest.TemplateRange{Start: 1000, End: 1002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
			},
			wantErr: "failed to read bytes",
		},
		{
			name: "ByteRange Start > End for sequential pattern",
			variant: guest.PacketVariant{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 2000, End: 1000}, // Invalid: Start > End
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
			},
			wantErr: "invalid range",
		},
		{
			name: "ByteRange Start > End for packet length sequential",
			variant: guest.PacketVariant{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   guest.ByteStartPacketLength,
						ByteSize:    0,
						ByteRange:   guest.TemplateRange{Start: 200, End: 100}, // Invalid: Start > End
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
			},
			wantErr: "invalid range",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := newVariantState(tt.variant.Params)
			_, err := generateSingleEntry(tt.variant, state, 0)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want error containing %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestGenerateDiffEntriesFromVariantSet_Sequential(t *testing.T) {
	basePacket := guest.BasePacket{
		Data:   make([]byte, 100),
		Length: 100,
	}

	variantSet := guest.PacketVariantSet{
		Pattern: guest.VariantSelectionModeSequential,
		Variants: []guest.PacketVariant{
			{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 1000, End: 1002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
				Weight: 3, // 75%
			},
			{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 2000, End: 2002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
				Weight: 1, // 25%
			},
		},
	}

	bases, entries, err := generateDiffEntriesFromVariantSet(variantSet, 100, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should have 2 bases (one per variant, no deduplication)
	if len(bases) != 2 {
		t.Errorf("len(bases) = %d, want 2", len(bases))
	}

	// Should have 100 entries total
	if len(entries) != 100 {
		t.Errorf("len(entries) = %d, want 100", len(entries))
	}

	// Count entries per base
	countBase0 := 0
	countBase1 := 0
	for _, e := range entries {
		if e.BaseIdx == 0 {
			countBase0++
		} else if e.BaseIdx == 1 {
			countBase1++
		}
	}

	// In Sequential mode, first 75 entries should be base 0, last 25 should be base 1
	if countBase0 != 75 {
		t.Errorf("countBase0 = %d, want 75", countBase0)
	}
	if countBase1 != 25 {
		t.Errorf("countBase1 = %d, want 25", countBase1)
	}

	// Check that sequential values cycle correctly for first variant
	// Should cycle: 1000, 1001, 1002, 1000, 1001, ...
	for i := 0; i < 75; i++ {
		expectedVal := uint64(1000 + (i % 3))
		expected, _ := valueToBytes(expectedVal, 2)
		if entries[i].Diffs[0].NewValue != expected {
			t.Errorf("entries[%d].Diffs[0].NewValue = %v, want %v", i, entries[i].Diffs[0].NewValue, expected)
		}
	}
}

func TestGenerateDiffEntriesFromVariantSet_Default(t *testing.T) {
	basePacket := guest.BasePacket{
		Data:   make([]byte, 100),
		Length: 100,
	}

	// Use empty Pattern (unknown) to test default behavior
	variantSet := guest.PacketVariantSet{
		Pattern: guest.VariantSelectionModeUnknown, // Default/empty pattern
		Variants: []guest.PacketVariant{
			{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 1000, End: 1002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
				Weight: 1,
			},
			{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 2000, End: 2002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
				Weight: 1,
			},
		},
	}

	bases, entries, err := generateDiffEntriesFromVariantSet(variantSet, 10, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should have 2 bases (even though only first is used)
	if len(bases) != 2 {
		t.Errorf("len(bases) = %d, want 2", len(bases))
	}

	// Should have 10 entries
	if len(entries) != 10 {
		t.Errorf("len(entries) = %d, want 10", len(entries))
	}

	// In default mode, only first variant (baseIdx=0) should be used
	for i, e := range entries {
		if e.BaseIdx != 0 {
			t.Errorf("entries[%d].BaseIdx = %d, want 0 (default mode uses first variant only)", i, e.BaseIdx)
		}
	}

	// Check sequential values cycle correctly: 1000, 1001, 1002, 1000, ...
	for i := 0; i < 10; i++ {
		expectedVal := uint64(1000 + (i % 3))
		expected, _ := valueToBytes(expectedVal, 2)
		if entries[i].Diffs[0].NewValue != expected {
			t.Errorf("entries[%d].Diffs[0].NewValue = %v, want %v", i, entries[i].Diffs[0].NewValue, expected)
		}
	}
}

func TestGenerateDiffEntriesFromVariantSet_Mixed(t *testing.T) {
	basePacket := guest.BasePacket{
		Data:   make([]byte, 100),
		Length: 100,
	}

	variantSet := guest.PacketVariantSet{
		Pattern: guest.VariantSelectionModeMixed,
		Variants: []guest.PacketVariant{
			{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 1000, End: 1002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
				Weight: 1,
			},
			{
				Base: basePacket,
				Params: []guest.VariableParams{
					{
						ByteStart:   34,
						ByteSize:    2,
						ByteRange:   guest.TemplateRange{Start: 2000, End: 2002},
						PatternType: guest.ValuePatternTypeSequential,
					},
				},
				Weight: 1,
			},
		},
	}

	// Use fixed seed for reproducible test
	rng := rand.New(rand.NewSource(12345))
	bases, entries, err := generateDiffEntriesFromVariantSetWith(rng, variantSet, 100, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should have 2 bases
	if len(bases) != 2 {
		t.Errorf("len(bases) = %d, want 2", len(bases))
	}

	// Should have 100 entries
	if len(entries) != 100 {
		t.Errorf("len(entries) = %d, want 100", len(entries))
	}

	// In Mixed mode, both variants should be selected (random, but with equal weight)
	countBase0 := 0
	countBase1 := 0
	for _, e := range entries {
		if e.BaseIdx == 0 {
			countBase0++
		} else if e.BaseIdx == 1 {
			countBase1++
		}
	}

	// With equal weights and 100 entries, both should be selected at least once
	if countBase0 == 0 {
		t.Errorf("variant 0 was never selected in mixed mode")
	}
	if countBase1 == 0 {
		t.Errorf("variant 1 was never selected in mixed mode")
	}

	// Total should be 100
	if countBase0+countBase1 != 100 {
		t.Errorf("total entries = %d, want 100", countBase0+countBase1)
	}
}

func TestGenerateRawEntries(t *testing.T) {
	packets := []guest.BasePacket{
		{Data: make([]byte, 64), Length: 64},
		{Data: make([]byte, 128), Length: 128},
		{Data: make([]byte, 256), Length: 256},
	}

	bases, entries, err := GenerateRawEntries(packets, 10, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should have 3 bases (one per packet)
	if len(bases) != 3 {
		t.Errorf("len(bases) = %d, want 3", len(bases))
	}

	// Should have 10 entries
	if len(entries) != 10 {
		t.Errorf("len(entries) = %d, want 10", len(entries))
	}

	// Entries should round-robin through packets
	for i, e := range entries {
		expectedBaseIdx := uint8(i % 3)
		if e.BaseIdx != expectedBaseIdx {
			t.Errorf("entries[%d].BaseIdx = %d, want %d", i, e.BaseIdx, expectedBaseIdx)
		}
		if len(e.Diffs) != 0 {
			t.Errorf("entries[%d].Diffs should be empty for raw packets", i)
		}
		if e.LenChanged {
			t.Errorf("entries[%d].LenChanged should be false for raw packets", i)
		}
	}

	// Check packet lengths match
	expectedLengths := []uint16{64, 128, 256, 64, 128, 256, 64, 128, 256, 64}
	for i, e := range entries {
		if e.PacketLen != expectedLengths[i] {
			t.Errorf("entries[%d].PacketLen = %d, want %d", i, e.PacketLen, expectedLengths[i])
		}
	}
}

func TestGenerateRawEntries_Empty(t *testing.T) {
	bases, entries, err := GenerateRawEntries([]guest.BasePacket{}, 100, 16)

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if bases != nil {
		t.Errorf("bases should be nil for empty input")
	}
	if entries != nil {
		t.Errorf("entries should be nil for empty input")
	}
}

func TestGenerateVariableEntries(t *testing.T) {
	basePacket := guest.BasePacket{
		Data:   make([]byte, 100),
		Length: 100,
	}

	response := guest.GeneratorProcessResponse{
		TemplateType: guest.GeneratorTemplateTypeVariable,
		VariablePacketTemplate: guest.PacketVariantSet{
			Pattern: guest.VariantSelectionModeSequential,
			Variants: []guest.PacketVariant{
				{
					Base:   basePacket,
					Params: []guest.VariableParams{},
					Weight: 1,
				},
			},
		},
	}

	bases, entries, err := GenerateVariableEntries(response, 50, 16)

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(bases) != 1 {
		t.Errorf("len(bases) = %d, want 1", len(bases))
	}
	if len(entries) != 50 {
		t.Errorf("len(entries) = %d, want 50", len(entries))
	}
}

func TestGenerateDiffEntriesFromVariantSet_TooManyVariants(t *testing.T) {
	basePacket := guest.BasePacket{
		Data:   make([]byte, 100),
		Length: 100,
	}

	// Create 17 variants (exceeds maxBasePackets = 16)
	variants := make([]guest.PacketVariant, 17)
	for i := range variants {
		variants[i] = guest.PacketVariant{
			Base:   basePacket,
			Params: []guest.VariableParams{},
			Weight: 1,
		}
	}

	variantSet := guest.PacketVariantSet{
		Pattern:  guest.VariantSelectionModeSequential,
		Variants: variants,
	}

	_, _, err := generateDiffEntriesFromVariantSet(variantSet, 100, 16)
	if err == nil {
		t.Fatal("expected error for too many variants, got nil")
	}
	if !strings.Contains(err.Error(), "too many variants") {
		t.Errorf("error = %q, want error containing 'too many variants'", err.Error())
	}
}

func TestGenerateRawEntries_TooManyPackets(t *testing.T) {
	// Create 17 packets (exceeds maxBasePackets = 16)
	packets := make([]guest.BasePacket, 17)
	for i := range packets {
		packets[i] = guest.BasePacket{
			Data:   make([]byte, 100),
			Length: 100,
		}
	}

	_, _, err := GenerateRawEntries(packets, 100, 16)
	if err == nil {
		t.Fatal("expected error for too many raw packets, got nil")
	}
	if !strings.Contains(err.Error(), "too many raw packets") {
		t.Errorf("error = %q, want error containing 'too many raw packets'", err.Error())
	}
}

func TestGenerateVariableEntries_WrongType(t *testing.T) {
	response := guest.GeneratorProcessResponse{
		TemplateType: guest.GeneratorTemplateTypeRaw,
	}

	bases, entries, err := GenerateVariableEntries(response, 50, 16)

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if bases != nil || entries != nil {
		t.Errorf("should return nil for non-variable template type")
	}
}

func TestGenerateSingleEntry_ValuesAcrossEntries(t *testing.T) {
	data := make([]byte, 64)
	for i := range data {
		data[i] = byte(0xA0 + i)
	}
	variant := guest.PacketVariant{
		Base: guest.BasePacket{Data: data, Length: 64},
		Params: []guest.VariableParams{
			{ByteStart: 10, ByteSize: 1, ByteRange: guest.TemplateRange{Start: 250, End: 252}, PatternType: guest.ValuePatternTypeSequential},
			{ByteStart: guest.ByteStartPacketLength, ByteRange: guest.TemplateRange{Start: 60, End: 62}, PatternType: guest.ValuePatternTypeSequential},
			{ByteStart: 20, ByteSize: 6, ByteRange: guest.TemplateRange{Start: 0x010203040506, End: 0x0102030405FF}, PatternType: guest.ValuePatternTypeUnknown},
			{ByteStart: 30, ByteSize: 8, ByteRange: guest.TemplateRange{Start: 0x1122334455667788, End: 0x1122334455667789}, PatternType: guest.ValuePatternTypeSequential},
			{ByteStart: 40, ByteSize: 4, ByteRange: guest.TemplateRange{Start: 100, End: 100}, PatternType: guest.ValuePatternTypeMixed},
			{ByteStart: 50, ByteSize: 2, ByteRange: guest.TemplateRange{Start: 1000, End: 1003}, PatternType: guest.ValuePatternTypeMixed},
		},
	}
	state := newVariantState(variant.Params)

	wantLens := []uint16{60, 61, 62, 60}
	wantByte := []byte{250, 251, 252, 250}
	for n := range wantLens {
		entry, err := generateSingleEntry(variant, state, 7)
		if err != nil {
			t.Fatalf("entry %d: %v", n, err)
		}
		if entry.BaseIdx != 7 || entry.PacketLen != wantLens[n] || !entry.LenChanged {
			t.Fatalf("entry %d header = {BaseIdx:%d PacketLen:%d LenChanged:%v}, want {7 %d true}",
				n, entry.BaseIdx, entry.PacketLen, entry.LenChanged, wantLens[n])
		}
		if len(entry.Diffs) != 5 {
			t.Fatalf("entry %d: len(Diffs) = %d, want 5 (packet length is not a diff)", n, len(entry.Diffs))
		}
		wantOffsets := []uint16{10, 20, 30, 40, 50}
		wantSizes := []uint8{1, 6, 8, 4, 2}
		for i, d := range entry.Diffs {
			if d.Offset != wantOffsets[i] || d.Size != wantSizes[i] {
				t.Fatalf("entry %d diff %d at %d size %d, want %d size %d", n, i, d.Offset, d.Size, wantOffsets[i], wantSizes[i])
			}
			var old [8]byte
			copy(old[:d.Size], data[d.Offset:])
			if d.OldValue != old {
				t.Fatalf("entry %d diff %d OldValue = %x, want %x", n, i, d.OldValue, old)
			}
		}
		news := []([8]byte){
			{wantByte[n]},
			{0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
			{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 + byte(n%2)},
			{0, 0, 0, 100},
		}
		for i, want := range news {
			if entry.Diffs[i].NewValue != want {
				t.Fatalf("entry %d diff %d NewValue = %x, want %x", n, i, entry.Diffs[i].NewValue, want)
			}
		}
		port := uint16(entry.Diffs[4].NewValue[0])<<8 | uint16(entry.Diffs[4].NewValue[1])
		if port < 1000 || port > 1003 || entry.Diffs[4].NewValue[2] != 0 {
			t.Fatalf("entry %d mixed NewValue = %x, want 1000..1003 in two bytes", n, entry.Diffs[4].NewValue)
		}
	}
}

func TestGenerateSingleEntry_PacketLength(t *testing.T) {
	base := guest.BasePacket{Data: make([]byte, 100), Length: 100}
	param := func(pattern guest.ValuePatternType, start, end uint64) guest.PacketVariant {
		return guest.PacketVariant{Base: base, Params: []guest.VariableParams{
			{ByteStart: guest.ByteStartPacketLength, ByteRange: guest.TemplateRange{Start: start, End: end}, PatternType: pattern},
		}}
	}
	for _, tt := range []struct {
		name    string
		variant guest.PacketVariant
		wantLen uint16
		changed bool
	}{
		{"default pattern uses start", param(guest.ValuePatternTypeUnknown, 80, 90), 80, true},
		{"same length as base", param(guest.ValuePatternTypeSequential, 100, 100), 100, false},
		{"mixed single value", param(guest.ValuePatternTypeMixed, 1500, 1500), 1500, true},
		{"max uint16", param(guest.ValuePatternTypeUnknown, 65535, 65535), 65535, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entry, err := generateSingleEntry(tt.variant, newVariantState(tt.variant.Params), 0)
			if err != nil {
				t.Fatal(err)
			}
			if entry.PacketLen != tt.wantLen || entry.LenChanged != tt.changed || len(entry.Diffs) != 0 {
				t.Fatalf("entry = %+v, want PacketLen %d LenChanged %v and no diffs", entry, tt.wantLen, tt.changed)
			}
		})
	}
}

func TestGenerateSingleEntry_ErrorMessages(t *testing.T) {
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i + 1)
	}
	base := guest.BasePacket{Data: data, Length: 100}
	pl := func(pattern guest.ValuePatternType, start, end uint64) guest.VariableParams {
		return guest.VariableParams{ByteStart: guest.ByteStartPacketLength, ByteRange: guest.TemplateRange{Start: start, End: end}, PatternType: pattern}
	}
	field := func(start, size uint64, pattern guest.ValuePatternType, lo, hi uint64) guest.VariableParams {
		return guest.VariableParams{ByteStart: start, ByteSize: size, ByteRange: guest.TemplateRange{Start: lo, End: hi}, PatternType: pattern}
	}
	seq, mixed := guest.ValuePatternTypeSequential, guest.ValuePatternTypeMixed
	// none is the entry returned when the first param fails.
	none := DiffEntry{PacketLen: 100, Diffs: []DiffValue{}}
	port := func(offset uint16, value byte) DiffValue {
		return DiffValue{Offset: offset, Size: 2, OldValue: [8]byte{byte(offset + 1), byte(offset + 2)}, NewValue: [8]byte{0, value}}
	}
	for _, tt := range []struct {
		name    string
		params  []guest.VariableParams
		want    string
		wrapped bool
		// entry is returned with the error: params before the failing one are
		// applied, and LenChanged is not set yet.
		entry DiffEntry
		// short runs with a state that holds no values.
		short bool
	}{
		{"packet length over uint16", []guest.VariableParams{pl(guest.ValuePatternTypeUnknown, 65536, 70000)}, "packet length 65536 exceeds max uint16", false, none, false},
		{"packet length sequential range", []guest.VariableParams{pl(seq, 200, 100)}, "packet length: invalid range: start 200 > end 100", false, none, false},
		{"packet length mixed range", []guest.VariableParams{pl(mixed, 5, 4)}, "packet length range error: invalid range: start 5 > end 4", true, none, false},
		{"byte_start", []guest.VariableParams{pl(seq, 60, 61), field(1<<17, 2, seq, 1, 2)}, "param 1: byte_start 131072 exceeds max uint16", false,
			DiffEntry{PacketLen: 60, Diffs: []DiffValue{}}, false},
		{"byte_size", []guest.VariableParams{field(34, 3, seq, 1, 2)}, "param 0: byte_size 3 is not allowed (only 1, 2, 4, 6, 8 are supported)", false, none, false},
		{"read", []guest.VariableParams{field(99, 4, seq, 1, 2)}, "failed to read bytes at offset 99: offset 99 + size 4 exceeds data length 100", true, none, false},
		{"field sequential range", []guest.VariableParams{field(34, 2, seq, 1, 2), field(36, 2, seq, 5, 4)}, "param 1: invalid range: start 5 > end 4", false,
			DiffEntry{PacketLen: 100, Diffs: []DiffValue{port(34, 1)}}, false},
		{"field mixed range", []guest.VariableParams{field(34, 2, mixed, 5, 4)}, "param 0 range error: invalid range: start 5 > end 4", true, none, false},

		{"byte_start before byte_size", []guest.VariableParams{field(1<<17, 3, seq, 1, 2)}, "param 0: byte_start 131072 exceeds max uint16", false, none, false},
		{"byte_size before range", []guest.VariableParams{field(34, 3, seq, 5, 4)}, "param 0: byte_size 3 is not allowed (only 1, 2, 4, 6, 8 are supported)", false, none, false},
		{"read before range", []guest.VariableParams{field(99, 4, seq, 5, 4)}, "failed to read bytes at offset 99: offset 99 + size 4 exceeds data length 100", true, none, false},
		{"read before mixed range", []guest.VariableParams{field(99, 4, mixed, 5, 4)}, "failed to read bytes at offset 99: offset 99 + size 4 exceeds data length 100", true, none, false},
		{"packet length range before uint16", []guest.VariableParams{pl(seq, 70001, 70000)}, "packet length: invalid range: start 70001 > end 70000", false, none, false},
		{"partial entry", []guest.VariableParams{field(34, 2, seq, 7, 9), pl(seq, 60, 61), field(40, 9, seq, 1, 2)}, "param 2: byte_size 9 is not allowed (only 1, 2, 4, 6, 8 are supported)", false,
			DiffEntry{PacketLen: 60, Diffs: []DiffValue{port(34, 7)}}, false},

		{"short state, field sequential range", []guest.VariableParams{field(34, 2, seq, 5, 4)}, "param 0: invalid range: start 5 > end 4", false, none, true},
		{"short state, packet length sequential range", []guest.VariableParams{pl(seq, 200, 100)}, "packet length: invalid range: start 200 > end 100", false, none, true},
		{"short state, field mixed range", []guest.VariableParams{field(34, 2, mixed, 5, 4)}, "param 0 range error: invalid range: start 5 > end 4", true, none, true},
		{"short state, packet length over uint16", []guest.VariableParams{pl(guest.ValuePatternTypeUnknown, 65536, 70000)}, "packet length 65536 exceeds max uint16", false, none, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			variant := guest.PacketVariant{Base: base, Params: tt.params}
			state := newVariantState(variant.Params)
			if tt.short {
				state = &variantState{}
			}
			entry, err := generateSingleEntry(variant, state, 0)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			if (errors.Unwrap(err) != nil) != tt.wrapped {
				t.Fatalf("wrapped = %v, want %v", errors.Unwrap(err) != nil, tt.wrapped)
			}
			if !reflect.DeepEqual(entry, tt.entry) {
				t.Fatalf("entry = %+v, want %+v", entry, tt.entry)
			}
		})
	}
}

// Only sequential params read or advance the state.
func TestGenerateSingleEntry_StateOnlyForSequential(t *testing.T) {
	data := make([]byte, 64)
	for i := range data {
		data[i] = byte(i + 1)
	}
	variant := guest.PacketVariant{
		Base: guest.BasePacket{Data: data, Length: 64},
		Params: []guest.VariableParams{
			{ByteStart: 34, ByteSize: 2, ByteRange: guest.TemplateRange{Start: 7, End: 9}, PatternType: guest.ValuePatternTypeUnknown},
			{ByteStart: 36, ByteSize: 2, ByteRange: guest.TemplateRange{Start: 5, End: 5}, PatternType: guest.ValuePatternTypeMixed},
			{ByteStart: guest.ByteStartPacketLength, ByteRange: guest.TemplateRange{Start: 60, End: 70}, PatternType: guest.ValuePatternTypeUnknown},
		},
	}
	want := DiffEntry{BaseIdx: 3, PacketLen: 60, LenChanged: true, Diffs: []DiffValue{
		{Offset: 34, Size: 2, OldValue: [8]byte{35, 36}, NewValue: [8]byte{0, 7}},
		{Offset: 36, Size: 2, OldValue: [8]byte{37, 38}, NewValue: [8]byte{0, 5}},
	}}
	for name, state := range map[string]*variantState{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			entry, err := generateSingleEntry(variant, state, 3)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(entry, want) {
				t.Fatalf("entry = %+v, want %+v", entry, want)
			}
		})
	}
}

func TestGenerateDiffEntriesFromVariantSet_EmptyAndBases(t *testing.T) {
	bases, entries, err := generateDiffEntriesFromVariantSet(guest.PacketVariantSet{Pattern: guest.VariantSelectionModeSequential}, 10, 16)
	if bases != nil || entries != nil || err != nil {
		t.Fatalf("empty set = %v, %v, %v; want nil, nil, nil", bases, entries, err)
	}

	checksums := []guest.ChecksumSpec{{ChecksumOffset: 24, HeaderStart: 14, IPHeaderOffset: 14}}
	variants := []guest.PacketVariant{
		{Base: guest.BasePacket{Data: []byte{1, 2, 3}, Length: 3}, Checksums: checksums},
		{Base: guest.BasePacket{Data: []byte{4, 5}, Length: 2}},
	}
	bases, entries, err = generateDiffEntriesFromVariantSet(guest.PacketVariantSet{Pattern: guest.VariantSelectionModeSequential, Variants: variants}, 0, 16)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("len(entries) = %d, want 0", len(entries))
	}
	want := []BasePacketInfo{{Base: variants[0].Base, Checksums: checksums}, {Base: variants[1].Base}}
	if !reflect.DeepEqual(bases, want) {
		t.Fatalf("bases = %+v, want %+v", bases, want)
	}
}

func TestGenerateDiffEntriesFromVariantSet_SequentialSplit(t *testing.T) {
	variant := func(weight uint32, start uint64) guest.PacketVariant {
		return guest.PacketVariant{
			Base:   guest.BasePacket{Data: make([]byte, 64), Length: 64},
			Params: []guest.VariableParams{{ByteStart: 34, ByteSize: 2, ByteRange: guest.TemplateRange{Start: start, End: start + 1}, PatternType: guest.ValuePatternTypeSequential}},
			Weight: weight,
		}
	}
	for _, tt := range []struct {
		name      string
		variants  []guest.PacketVariant
		count     int
		wantBases []uint8
		wantPorts []uint16
	}{
		{
			name:      "zero weights default to one, remainder to last",
			variants:  []guest.PacketVariant{variant(0, 1000), variant(0, 2000)},
			count:     5,
			wantBases: []uint8{0, 0, 1, 1, 1},
			wantPorts: []uint16{1000, 1001, 2000, 2001, 2000},
		},
		{
			name:      "variant rounded to zero entries",
			variants:  []guest.PacketVariant{variant(1, 1000), variant(100, 2000), variant(1, 3000)},
			count:     10,
			wantBases: []uint8{1, 1, 1, 1, 1, 1, 1, 1, 1, 2},
			wantPorts: []uint16{2000, 2001, 2000, 2001, 2000, 2001, 2000, 2001, 2000, 3000},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, entries, err := generateDiffEntriesFromVariantSet(guest.PacketVariantSet{Pattern: guest.VariantSelectionModeSequential, Variants: tt.variants}, tt.count, 16)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != len(tt.wantBases) {
				t.Fatalf("len(entries) = %d, want %d", len(entries), len(tt.wantBases))
			}
			for i, e := range entries {
				port := uint16(e.Diffs[0].NewValue[0])<<8 | uint16(e.Diffs[0].NewValue[1])
				if e.BaseIdx != tt.wantBases[i] || port != tt.wantPorts[i] {
					t.Fatalf("entry %d = base %d port %d, want base %d port %d", i, e.BaseIdx, port, tt.wantBases[i], tt.wantPorts[i])
				}
			}
		})
	}
}

func TestGenerateDiffEntriesFromVariantSet_MixedSelection(t *testing.T) {
	weights := []uint32{3, 0, 6}
	ranges := []guest.TemplateRange{{Start: 1000, End: 1002}, {Start: 2000, End: 2001}, {Start: 3000, End: 3004}}
	variants := make([]guest.PacketVariant, len(weights))
	for i := range variants {
		variants[i] = guest.PacketVariant{
			Base:   guest.BasePacket{Data: make([]byte, 64), Length: 64},
			Params: []guest.VariableParams{{ByteStart: 34, ByteSize: 2, ByteRange: ranges[i], PatternType: guest.ValuePatternTypeSequential}},
			Weight: weights[i],
		}
	}
	const seed, count = 42, 200
	_, entries, err := generateDiffEntriesFromVariantSetWith(rand.New(rand.NewSource(seed)), guest.PacketVariantSet{Pattern: guest.VariantSelectionModeMixed, Variants: variants}, count, 16)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != count {
		t.Fatalf("len(entries) = %d, want %d", len(entries), count)
	}

	// Zero weight counts as one; a draw r in [0, 10) picks the first variant
	// whose cumulative weight exceeds r.
	cumulative := []int64{3, 4, 10}
	draws := rand.New(rand.NewSource(seed))
	selected := make([]uint64, len(variants))
	for i, e := range entries {
		r := draws.Int63n(10)
		want := 0
		for r >= cumulative[want] {
			want++
		}
		port := uint64(e.Diffs[0].NewValue[0])<<8 | uint64(e.Diffs[0].NewValue[1])
		span := ranges[want].End - ranges[want].Start + 1
		wantPort := ranges[want].Start + selected[want]%span
		selected[want]++
		if int(e.BaseIdx) != want || port != wantPort {
			t.Fatalf("entry %d = base %d port %d, want base %d port %d", i, e.BaseIdx, port, want, wantPort)
		}
	}
	for i, n := range selected {
		if n == 0 {
			t.Fatalf("variant %d never selected", i)
		}
	}
}

func TestGenerateDiffEntriesFromVariantSet_ErrorMessages(t *testing.T) {
	good := guest.PacketVariant{Base: guest.BasePacket{Data: make([]byte, 64), Length: 64}, Weight: 1}
	bad := guest.PacketVariant{
		Base:   guest.BasePacket{Data: make([]byte, 64), Length: 64},
		Params: []guest.VariableParams{{ByteStart: 34, ByteSize: 3, PatternType: guest.ValuePatternTypeSequential}},
		Weight: 1,
	}
	const cause = "param 0: byte_size 3 is not allowed (only 1, 2, 4, 6, 8 are supported)"
	for _, tt := range []struct {
		name    string
		set     guest.PacketVariantSet
		max     int
		want    string
		wrapped bool
	}{
		{"too many variants", guest.PacketVariantSet{Variants: []guest.PacketVariant{good, good, good}}, 2, "too many variants: 3 (max 2)", false},
		{"sequential", guest.PacketVariantSet{Pattern: guest.VariantSelectionModeSequential, Variants: []guest.PacketVariant{good, bad}}, 16, "variant 1 entry 0: " + cause, true},
		{"mixed", guest.PacketVariantSet{Pattern: guest.VariantSelectionModeMixed, Variants: []guest.PacketVariant{bad}}, 16, "mixed mode entry 0 (variant 0): " + cause, true},
		{"default", guest.PacketVariantSet{Pattern: "roundrobin", Variants: []guest.PacketVariant{bad, good}}, 16, "default mode entry 0: " + cause, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bases, entries, err := generateDiffEntriesFromVariantSetWith(rand.New(rand.NewSource(1)), tt.set, 4, tt.max)
			if bases != nil || entries != nil {
				t.Fatalf("got bases %v entries %v with error", bases, entries)
			}
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			if (errors.Unwrap(err) != nil) != tt.wrapped {
				t.Fatalf("wrapped = %v, want %v", errors.Unwrap(err) != nil, tt.wrapped)
			}
		})
	}
}

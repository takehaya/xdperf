package xdperf

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"

	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
)

const (
	maxTCPFlows        = 2097152
	maxGridIPsPerGroup = 256
)

func gcdUint64(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// tcpFlowParamRawCardinality returns the exact sequential step count before
// repeating (or (0, false) if any parameter uses mixed/random selection).
func tcpFlowParamRawCardinality(params []guest.VariableParams) (uint64, bool) {
	if len(params) == 0 {
		return 0, true
	}
	lcm := uint64(1)
	for _, p := range params {
		if p.PatternType != guest.ValuePatternTypeSequential {
			return 0, false
		}
		if p.ByteRange.End < p.ByteRange.Start {
			return 0, true
		}
		diff := p.ByteRange.End - p.ByteRange.Start
		if diff == math.MaxUint64 {
			return math.MaxUint64, true
		}
		span := diff + 1
		g := gcdUint64(lcm, span)
		q := lcm / g
		if q > math.MaxUint64/span {
			return math.MaxUint64, true
		}
		lcm = q * span
	}
	return lcm, true
}

// tcpFlowParamCardinality returns how many source IP steps the variant's
// variable_params can generate before repeating, clamped to maxGridIPsPerGroup.
func tcpFlowParamCardinality(params []guest.VariableParams, fallback int) int {
	if len(params) == 0 {
		return 0
	}
	raw, seq := tcpFlowParamRawCardinality(params)
	if !seq {
		return min(max(fallback, 64), maxGridIPsPerGroup)
	}
	if raw > maxGridIPsPerGroup {
		return maxGridIPsPerGroup
	}
	return int(raw)
}

// collectTCPGroupSourceIPs steps a TCP variant's variable_params and returns the
// deduplicated inner source IPs in first-seen order (up to maxCount).
func collectTCPGroupSourceIPs(v guest.PacketVariant, maxCount int) ([]net.IP, error) {
	if len(v.Params) == 0 {
		return nil, nil
	}
	steps := tcpFlowParamCardinality(v.Params, len(v.TCPFlow.Flows))
	if steps < len(v.TCPFlow.Flows) {
		steps = len(v.TCPFlow.Flows)
	}
	if steps > maxCount {
		steps = maxCount
	}
	state := newVariantState(v.Params)
	seen := make(map[[4]uint32]bool, steps)
	ips := make([]net.IP, 0, steps)
	for n := 0; n < steps; n++ {
		gv, err := nextTCPFlowVariant(v, state)
		if err != nil {
			return nil, err
		}
		ft, err := parseTCPVariant(gv)
		if err != nil {
			return nil, err
		}
		w := ipTo4Words(ft.srcIP)
		if !seen[w] {
			seen[w] = true
			ips = append(ips, ft.srcIP)
			if len(ips) >= maxCount {
				break
			}
		}
	}
	return ips, nil
}

// Flow parameters deliberately allow only bytes of the inner source address.
// This keeps structural fields, engine fields and outer checksum inputs fixed.
func validateTCPFlowParams(v guest.PacketVariant) error {
	if len(v.Params) == 0 {
		return nil
	}
	if len(v.Base.Data) == 0 {
		return fmt.Errorf("TCP variable_params require base_packet")
	}
	t, err := parseTCPVariant(v)
	if err != nil {
		return err
	}
	start, size := uint64(t.l3Off)+12, uint64(4)
	if t.ipVersion == 6 {
		start, size = uint64(t.l3Off)+8, 16
	}
	used := make(map[uint64]bool)
	for _, p := range v.Params {
		if !isAllowedByteSize(int(p.ByteSize)) || p.ByteSize > 8 || p.ByteStart < start || p.ByteStart > start+size || p.ByteSize > start+size-p.ByteStart {
			return fmt.Errorf("TCP variable_params support only inner source IP bytes (offset %d, length %d)", start, size)
		}
		if p.ByteRange.Start > p.ByteRange.End || (p.ByteSize < 8 && p.ByteRange.End >= uint64(1)<<(8*p.ByteSize)) {
			return fmt.Errorf("TCP variable_params value range does not fit byte_size")
		}
		if p.PatternType != guest.ValuePatternTypeSequential && p.PatternType != guest.ValuePatternTypeMixed {
			return fmt.Errorf("TCP variable_params require sequential or mixed pattern_type")
		}
		for i := p.ByteStart; i < p.ByteStart+p.ByteSize; i++ {
			if used[i] {
				return fmt.Errorf("overlapping TCP variable_params")
			}
			used[i] = true
		}
	}
	return nil
}

func nextTCPFlowVariant(v guest.PacketVariant, state *variantState) (guest.PacketVariant, error) {
	v.Base.Data = append([]byte(nil), v.Base.Data...)
	for j, p := range v.Params {
		value := state.currentValues[j]
		if p.PatternType == guest.ValuePatternTypeMixed {
			var err error
			value, err = randomInRange(p.ByteRange.Start, p.ByteRange.End)
			if err != nil {
				return v, err
			}
		} else if value == p.ByteRange.End || value == math.MaxUint64 {
			state.currentValues[j] = p.ByteRange.Start
		} else {
			state.currentValues[j]++
		}
		b, err := valueToBytes(value, uint8(p.ByteSize))
		if err != nil {
			return v, err
		}
		copy(v.Base.Data[int(p.ByteStart):int(p.ByteStart+p.ByteSize)], b[:p.ByteSize])
	}
	// Validate the actual address, including unspecified/multicast results.
	if _, err := parseTCPVariant(v); err != nil {
		return v, err
	}
	return v, nil
}

func tcpFlowOptions(f *guest.TCPFlowVariant, syn bool) ([]byte, error) {
	input := f.DataOptions
	if syn {
		input = f.SynOptions
	}
	b, err := tcpStaticOptions(input, syn)
	if err != nil {
		return nil, err
	}
	limit := 40
	if syn {
		limit -= tcpSynOptLen
	}
	if f.Timestamps {
		limit -= 12
	}
	if len(b) > limit {
		return nil, fmt.Errorf("TCP options including timestamps exceed 40 bytes")
	}
	return b, nil
}

func tcpPayload(pattern []byte) (coreelf.BpfTcpPayload, error) {
	var p coreelf.BpfTcpPayload
	if len(pattern) > 256 {
		return p, fmt.Errorf("TCP payload_pattern exceeds 256 bytes")
	}
	nonzero := false
	for _, b := range pattern {
		nonzero = nonzero || b != 0
	}
	if !nonzero {
		return p, nil
	}
	n := len(pattern)
	if n%2 != 0 {
		n *= 2
	}
	p.Period = uint16(n)
	for i := 0; i < n; i++ {
		p.Bytes[i] = pattern[i%len(pattern)]
	}
	for i := 0; i < n/2; i++ {
		p.Sums[i+1] = p.Sums[i] + uint32(binary.BigEndian.Uint16(p.Bytes[2*i:]))
	}
	return p, nil
}

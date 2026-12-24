package xdperf

import (
	"fmt"
	"math"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
)

// IPv4/IPv6 header layout constants (matching kernel struct offsets)
const (
	ipv4HeaderSize          = 20
	ipv4ChecksumFieldOffset = 10 // offsetof(struct iphdr, check)
	ipv4SaddrOffset         = 12 // offsetof(struct iphdr, saddr)
	ipv4ProtocolOffset      = 9  // offsetof(struct iphdr, protocol)
	ipv4TotLenOffset        = 2  // offsetof(struct iphdr, tot_len)

	ipv6HeaderSize       = 40
	ipv6SaddrOffset      = 8 // offsetof(struct ipv6hdr, saddr)
	ipv6NextHeaderOffset = 6 // offsetof(struct ipv6hdr, nexthdr)
	ipv6PayloadLenOffset = 4 // offsetof(struct ipv6hdr, payload_len)

	// Legacy initial value for the reserved pkt_state.last_base_idx field
	lastBaseIdxSentinel = math.MaxUint32
)

// getBpfConstant reads a BPF constant value from spec.Variables
func (x *Xdperf) getBpfConstant(name string) int {
	if varSpec, ok := x.bpfSpec.Variables[name]; ok {
		var val uint32
		if err := varSpec.Get(&val); err == nil {
			return int(val)
		}
	}
	return 0
}

// DiffEntry represents a single packet entry with optional modifications
type DiffEntry struct {
	BaseIdx    uint8 // Index into base_packet_map (which base to use)
	PacketLen  uint16
	LenChanged bool // True if packet length differs from base (requires full checksum recalculation)
	Diffs      []DiffValue
}

// BasePacketInfo contains base packet and its checksums
type BasePacketInfo struct {
	Base      guest.BasePacket
	Checksums []guest.ChecksumSpec
}

// DiffValue represents a single diff value
// Values are stored in network byte order (big-endian)
type DiffValue struct {
	OldValue [8]byte // Original value from base packet (network byte order)
	NewValue [8]byte // New value to write (network byte order)
	Offset   uint16
	Size     uint8
}

// initBasePacketMaps initializes the base packet map with multiple base packets
func (x *Xdperf) initBasePacketMaps(bases []BasePacketInfo, numCpus int) error {
	maxPacketSize := x.getBpfConstant("max_packet_size")
	minPacketSize := x.getBpfConstant("min_packet_size")
	for baseIdx, info := range bases {
		// Validate packet size bounds
		if int(info.Base.Length) < minPacketSize {
			return fmt.Errorf("base packet %d too small: %d bytes (minimum %d)",
				baseIdx, info.Base.Length, minPacketSize)
		}
		if int(info.Base.Length) > len(info.Base.Data) {
			return fmt.Errorf("base packet %d: length %d exceeds data size %d",
				baseIdx, info.Base.Length, len(info.Base.Data))
		}
		if int(info.Base.Length) > maxPacketSize {
			return fmt.Errorf("base packet %d: length %d exceeds max template size %d",
				baseIdx, info.Base.Length, maxPacketSize)
		}

		key := uint32(baseIdx)

		// Create base packet template once
		base := coreelf.BpfBasePacket{
			Len:           info.Base.Length,
			ChecksumCount: uint8(len(info.Checksums)),
		}
		copy(base.Data[:], info.Base.Data[:info.Base.Length])

		// Replicate to all CPUs (all CPUs get the same base packet)
		basePackets := make([]coreelf.BpfBasePacket, numCpus)
		for i := range basePackets {
			basePackets[i] = base
		}

		if err := x.bpfobjs.BpfMaps.BasePacketMap.Put(&key, basePackets); err != nil {
			return fmt.Errorf("failed to put base packet map at key %d: %w", baseIdx, err)
		}
	}

	x.Logger.Info("base packet maps initialized",
		zap.Int("num_bases", len(bases)),
	)

	return nil
}

// diffAffectsChecksum checks if a diff value overlaps with a checksum's coverage area.
// This replicates the BPF-side logic but runs once at init time.
func diffAffectsChecksum(dv DiffValue, cs guest.ChecksumSpec, pktData []byte, pktLen uint16) bool {
	diffStart := dv.Offset
	diffEnd := dv.Offset + uint16(dv.Size)

	ipOff := int(cs.IPHeaderOffset)
	if ipOff >= len(pktData) {
		return true // conservative
	}
	ipVersion := (pktData[ipOff] >> 4) & 0x0F

	if ipVersion == 4 {
		if cs.ChecksumOffset == cs.IPHeaderOffset+ipv4ChecksumFieldOffset {
			ipStart := cs.IPHeaderOffset
			ipEnd := ipStart + ipv4HeaderSize
			return diffStart < ipEnd && diffEnd > ipStart
		}
		var proto uint8
		if ipOff+ipv4ProtocolOffset+1 <= len(pktData) {
			proto = pktData[ipOff+ipv4ProtocolOffset]
		}
		if proto != syscall.IPPROTO_ICMP {
			srcIP := cs.IPHeaderOffset + ipv4SaddrOffset
			dstIPEnd := cs.IPHeaderOffset + ipv4HeaderSize
			if diffStart < dstIPEnd && diffEnd > srcIP {
				return true
			}
		}
	} else if ipVersion == 6 {
		srcIP := cs.IPHeaderOffset + ipv6SaddrOffset
		dstIPEnd := cs.IPHeaderOffset + ipv6HeaderSize
		if diffStart < dstIPEnd && diffEnd > srcIP {
			return true
		}
	}

	return diffStart < pktLen && diffEnd > cs.HeaderStart
}

func bpfDiffEntry(e DiffEntry, baseInfo BasePacketInfo, maxDiffsPerPacket, maxChecksumEntriesPerBase int) coreelf.BpfDiffEntry {
	var lenChanged uint8
	if e.LenChanged {
		lenChanged = 1
	}
	entry := coreelf.BpfDiffEntry{
		BaseIdx:    e.BaseIdx,
		DiffCount:  uint8(len(e.Diffs)),
		PktLen:     e.PacketLen,
		LenChanged: lenChanged,
	}

	// Copy diff values (up to maxDiffsPerPacket)
	// Pre-compute affects_csum bitmask for each diff
	for i, dv := range e.Diffs {
		if i >= maxDiffsPerPacket {
			break
		}
		entry.Diffs[i].Offset = dv.Offset
		entry.Diffs[i].Size = dv.Size
		entry.Diffs[i].OldValue = dv.OldValue
		entry.Diffs[i].NewValue = dv.NewValue

		// Compute which checksums this diff affects
		var affectsCsum uint8
		for csIdx, cs := range baseInfo.Checksums {
			if csIdx >= maxChecksumEntriesPerBase {
				break
			}
			if diffAffectsChecksum(dv, cs, baseInfo.Base.Data, e.PacketLen) {
				affectsCsum |= 1 << csIdx
			}
		}
		entry.Diffs[i].AffectsCsum = affectsCsum
	}
	return entry
}

// initDiffMap initializes the diff map with pre-computed diff entries
func (x *Xdperf) initDiffMap(entries []DiffEntry, bases []BasePacketInfo, countsPerCPU []uint32, numCpus int) error {
	if len(entries) == 0 {
		return fmt.Errorf("no diff entries")
	}

	maxDiffsPerPacket := x.getBpfConstant("max_diffs_per_packet")
	maxChecksumEntriesPerBase := x.getBpfConstant("max_checksum_entries")

	// Check if any entry exceeds max diffs
	for i, e := range entries {
		if len(e.Diffs) > maxDiffsPerPacket {
			return fmt.Errorf("entry %d has %d diffs, exceeds MAX_DIFFS_PER_PACKET (%d)", i, len(e.Diffs), maxDiffsPerPacket)
		}
	}

	// Calculate starting offset for each CPU in the entries slice
	cpuOffsets := make([]uint32, numCpus)
	for cpu := 1; cpu < numCpus; cpu++ {
		cpuOffsets[cpu] = cpuOffsets[cpu-1] + countsPerCPU[cpu-1]
	}

	// Find maximum count across all CPUs
	var maxCount uint32
	for _, c := range countsPerCPU {
		if c > maxCount {
			maxCount = c
		}
	}

	// For each local index, store the appropriate diff entry for each CPU
	for localIdx := uint32(0); localIdx < maxCount; localIdx++ {
		entrylist := make([]coreelf.BpfDiffEntry, numCpus)

		for cpu := 0; cpu < numCpus; cpu++ {
			if localIdx < countsPerCPU[cpu] {
				globalIdx := cpuOffsets[cpu] + localIdx
				if int(globalIdx) >= len(entries) {
					return fmt.Errorf("globalIdx %d out of range for entries (len=%d)", globalIdx, len(entries))
				}

				e := entries[globalIdx]
				entrylist[cpu] = bpfDiffEntry(e, bases[e.BaseIdx], maxDiffsPerPacket, maxChecksumEntriesPerBase)
			}
			// else: CPU not using this index, leave as zero value
		}

		key := localIdx
		if err := x.bpfobjs.BpfMaps.DiffMap.Put(&key, entrylist); err != nil {
			return fmt.Errorf("failed to put diff map at key %d: %w", localIdx, err)
		}
	}

	x.Logger.Info("diff map populated",
		zap.Int("num_entries", len(entries)),
		zap.Int("num_cpus", numCpus),
		zap.Uint32("max_count_per_cpu", maxCount),
	)

	return nil
}

// validateChecksumSpec ensures a plugin-supplied checksum spec stays within the
// base packet. The data plane bounds-checks every access, so a bad offset cannot
// corrupt memory — but it would silently emit wrong checksums and inflate
// csum_err, so reject it loudly at init instead.
func validateChecksumSpec(cs guest.ChecksumSpec, dataLen int) error {
	if int(cs.IPHeaderOffset) >= dataLen ||
		int(cs.ChecksumOffset)+2 > dataLen ||
		int(cs.HeaderStart) > dataLen ||
		int(cs.HeaderStart)+int(cs.HeaderLen) > dataLen {
		return fmt.Errorf("checksum spec out of range: ip_header_offset=%d checksum_offset=%d header_start=%d header_len=%d (base packet length=%d)",
			cs.IPHeaderOffset, cs.ChecksumOffset, cs.HeaderStart, cs.HeaderLen, dataLen)
	}
	return nil
}

// initChecksumMetaMaps initializes the checksum metadata map for all bases
// Key format: base_idx * MAX_CHECKSUM_ENTRIES + checksum_idx
func (x *Xdperf) initChecksumMetaMaps(bases []BasePacketInfo, numCpus int) error {
	maxChecksumEntriesPerBase := x.getBpfConstant("max_checksum_entries")

	totalChecksums := 0
	for baseIdx, info := range bases {
		// Warn if checksums exceed limit
		if len(info.Checksums) > maxChecksumEntriesPerBase {
			x.Logger.Warn("checksum count exceeds limit, truncating",
				zap.Int("base_idx", baseIdx),
				zap.Int("total_checksums", len(info.Checksums)),
				zap.Int("max_checksums", maxChecksumEntriesPerBase))
		}

		for csIdx, cs := range info.Checksums {
			if csIdx >= maxChecksumEntriesPerBase {
				break
			}

			// Validate plugin-supplied checksum offsets against the base packet
			// before they drive kernel map writes (see validateChecksumSpec).
			if err := validateChecksumSpec(cs, len(info.Base.Data)); err != nil {
				return fmt.Errorf("base %d, checksum %d: %w", baseIdx, csIdx, err)
			}

			key := uint32(baseIdx*maxChecksumEntriesPerBase + csIdx)

			// Cache IP version and protocol from base packet to avoid
			// per-packet bpf_xdp_load_bytes in checksum functions.
			var ipVersion, ipProtocol uint8
			pktData := info.Base.Data
			ipOff := int(cs.IPHeaderOffset)
			if ipOff < len(pktData) {
				ipVersion = (pktData[ipOff] >> 4) & 0x0F
				if ipVersion == 4 && ipOff+ipv4ProtocolOffset+1 <= len(pktData) {
					ipProtocol = pktData[ipOff+ipv4ProtocolOffset]
				} else if ipVersion == 6 && ipOff+ipv6NextHeaderOffset+1 <= len(pktData) {
					ipProtocol = pktData[ipOff+ipv6NextHeaderOffset]
				}
			}

			meta := coreelf.BpfChecksumMeta{
				CsumOffset:     cs.ChecksumOffset,
				HeaderStart:    cs.HeaderStart,
				HeaderLen:      cs.HeaderLen,
				IpHeaderOffset: cs.IPHeaderOffset,
				IpVersion:      ipVersion,
				IpProtocol:     ipProtocol,
			}

			// Replicate to all CPUs (all CPUs get the same checksum metadata)
			metas := make([]coreelf.BpfChecksumMeta, numCpus)
			for i := range metas {
				metas[i] = meta
			}

			if err := x.bpfobjs.BpfMaps.ChecksumMetaMap.Put(&key, metas); err != nil {
				return fmt.Errorf("failed to put checksum meta map at key %d (base=%d, cs=%d): %w", key, baseIdx, csIdx, err)
			}
			totalChecksums++
		}
	}

	x.Logger.Info("checksum meta maps initialized",
		zap.Int("num_bases", len(bases)),
		zap.Int("total_checksums", totalChecksums),
	)

	return nil
}

// initPktStateMap initializes the packet state map
func (x *Xdperf) initPktStateMap(countsPerCPU []uint32) error {
	key := uint32(0)
	states := make([]coreelf.BpfPktState, len(countsPerCPU))
	for i, count := range countsPerCPU {
		states[i] = coreelf.BpfPktState{Count: count, Idx: 0, LastBaseIdx: lastBaseIdxSentinel}
	}
	if err := x.bpfobjs.BpfMaps.PktStateMap.Put(&key, states); err != nil {
		return fmt.Errorf("failed to put pkt state map: %w", err)
	}
	return nil
}

// initBpfMaps initializes all BPF maps for packet generation
func (x *Xdperf) initBpfMaps(bases []BasePacketInfo, diffEntries []DiffEntry) error {
	numCpus, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("failed to get possible CPU: %w", err)
	}

	parallelism := x.cfg.Parallelism
	if parallelism <= 0 {
		x.Logger.Warn("invalid parallelism config, defaulting to 1", zap.Int("configured_parallelism", parallelism))
		parallelism = 1
	}
	if parallelism > numCpus {
		parallelism = numCpus
	}

	// Cap the diff-entry pool to the data-plane per-CPU limit. The kernel hard-caps
	// the round-robin pool to coreelf.MaxDiffEntries per CPU (see src/xdp_prog.c);
	// entries beyond parallelism*MaxDiffEntries are written to the map but never
	// transmitted. Truncate loudly here instead of letting the variant tail vanish
	// silently — a measurement tool must not under-report what it actually sends.
	totalEntries := len(diffEntries)
	maxPoolEntries := int(coreelf.MaxDiffEntries) * parallelism
	if totalEntries > maxPoolEntries {
		x.Logger.Warn("diff entry pool exceeds data-plane capacity, truncating variant pool",
			zap.Int("requested_entries", totalEntries),
			zap.Int("max_entries", maxPoolEntries),
			zap.Uint32("max_per_cpu", coreelf.MaxDiffEntries),
			zap.Int("parallelism", parallelism),
		)
		diffEntries = diffEntries[:maxPoolEntries]
		totalEntries = maxPoolEntries
	}

	// Distribute diff entries across selected CPUs (NUMA-aware)
	entriesPerCPU := totalEntries / parallelism
	remainder := totalEntries % parallelism

	// countsPerCPU is indexed by CPU number for the BPF per-CPU maps; cpuCounts
	// is the same data keyed by CPU for logging (the used CPUs may not be 0..N-1).
	countsPerCPU := make([]uint32, numCpus)
	cpuCounts := make(map[int]uint32, len(x.cpus))
	for i, cpu := range x.cpus {
		count := uint32(entriesPerCPU)
		if i < remainder {
			count++
		}
		countsPerCPU[cpu] = count
		cpuCounts[cpu] = count
	}
	x.Logger.Info("packet distribution calculated",
		zap.Int("total_entries", totalEntries),
		zap.Int("num_bases", len(bases)),
		zap.Int("parallelism", parallelism),
		zap.Int("num_cpus", numCpus),
		zap.Any("counts_per_cpu", cpuCounts),
	)

	// Initialize BPF maps in order of dependency.
	// If initialization fails, this function returns an error and the BPF program
	// will not be executed. Maps are not pinned, so each run starts fresh.
	steps := []struct {
		name string
		fn   func() error
	}{
		{"base_packet_maps", func() error { return x.initBasePacketMaps(bases, numCpus) }},
		{"diff_map", func() error { return x.initDiffMap(diffEntries, bases, countsPerCPU, numCpus) }},
		{"checksum_meta_maps", func() error { return x.initChecksumMetaMaps(bases, numCpus) }},
		{"pkt_state_map", func() error { return x.initPktStateMap(countsPerCPU) }},
	}

	var completed []string
	for _, step := range steps {
		if err := step.fn(); err != nil {
			if len(completed) > 0 {
				x.Logger.Warn("BPF map initialization failed after partial setup",
					zap.String("failed_at", step.name),
					zap.String("completed", strings.Join(completed, ", ")))
			}
			return fmt.Errorf("failed to init %s: %w", step.name, err)
		}
		completed = append(completed, step.name)
	}

	x.Logger.Info("BPF maps initialized")
	return nil
}

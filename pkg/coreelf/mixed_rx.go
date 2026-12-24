package coreelf

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// PrepareMixedRXDiagnostics redirects only the existing invalid-header edges.
// Adding a C call there changes LLVM's allocation throughout the normal RX path.
// Call this before manually loading mixed programs obtained from LoadBpf; the
// collection readers and LoadMixedProgramsWithFeatures already do so.
func PrepareMixedRXDiagnostics(spec *ebpf.CollectionSpec) error {
	for _, name := range []string{"xdp_rx_tcp_mixed", "xdp_rx_tcp_mixed_ext"} {
		p, ok := spec.Programs[name]
		if !ok && name == "xdp_rx_tcp_mixed_ext" {
			continue
		}
		if name == "xdp_rx_tcp_mixed_ext" && p != nil {
			if err := prepareExtendedRXUnmatched(p, spec.Programs["xdp_rx_tcp_mixed"]); err != nil {
				return err
			}
		}
		if err := prepareMixedRXProgram(p); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return prepareMixedRXDispatcher(spec)
}

func prepareMixedRXProgram(p *ebpf.ProgramSpec) error {
	if p == nil {
		return fmt.Errorf("mixed RX program missing")
	}
	const label = "mixed_rx_invalid_count"
	if hasSymbol(p.Instructions, label) {
		return nil
	}
	layout := scanRXLayout(p.Instructions)
	found, err := findInvalidHeaderEdges(layout.mainScope(p.Instructions), layout.offsets)
	if err != nil {
		return err
	}
	mainEnd := layout.mainEnd
	countFound := hasSymbol(p.Instructions, "mixed_rx_count")
	if len(found.edges)-found.timestampEdges != 3 || mainEnd == 0 || !countFound || (found.timestampCall && found.timestampEdges != 1) || (!found.timestampCall && found.timestampEdges != 0) {
		return fmt.Errorf("mixed RX diagnostic shape changed: branches=%d main=%d counter=%v", len(found.edges), mainEnd, countFound)
	}
	// The old shared return must copy the preselected verdict to r0 and exit.
	returnIndex := slices.Index(layout.offsets[:mainEnd], found.target)
	if returnIndex < 0 || returnIndex+1 >= mainEnd || p.Instructions[returnIndex].OpCode != asm.Mov.Op32(asm.RegSource) || p.Instructions[returnIndex].Dst != asm.R0 || p.Instructions[returnIndex+1].OpCode != asm.Exit.Op(asm.ImmSource) {
		return fmt.Errorf("mixed RX invalid-header return changed")
	}
	// All subprogram calls must retain symbolic references so cilium/ebpf can
	// relocate them after insertion. Numeric branches stay inside each function.
	for _, ins := range p.Instructions {
		if ins.IsFunctionCall() && ins.Reference() == "" {
			return fmt.Errorf("mixed RX has an unrelocatable subprogram call")
		}
	}
	block := asm.Instructions{
		asm.Mov.Imm(asm.R1, 5).WithSymbol(label), // MIXED_RX_INVALID_TCP
		asm.Call.Label("mixed_rx_count"),
		asm.Mov.Imm(asm.R0, 1), // XDP_DROP
		asm.Return(),
	}
	updated := make(asm.Instructions, 0, len(p.Instructions)+len(block))
	updated = append(updated, p.Instructions[:mainEnd]...)
	updated = append(updated, block...)
	updated = append(updated, p.Instructions[mainEnd:]...)
	for _, i := range found.edges {
		distance := layout.mainSlots - layout.offsets[i] - 1
		if distance < 0 || distance > 32767 {
			return fmt.Errorf("mixed RX diagnostic branch out of range")
		}
		updated[i].Offset = int16(distance)
	}
	p.Instructions = updated
	return nil
}

func hasSymbol(insns asm.Instructions, symbol string) bool {
	for _, ins := range insns {
		if ins.Symbol() == symbol {
			return true
		}
	}
	return false
}

// rxLayout locates instructions by slot. Branch offsets count slots, and a
// 64-bit immediate load takes two.
type rxLayout struct {
	offsets   []int
	mainEnd   int // first subprogram instruction, or 0 when there is none
	mainSlots int
}

func scanRXLayout(insns asm.Instructions) rxLayout {
	layout := rxLayout{offsets: make([]int, len(insns))}
	offset := 0
	for i, ins := range insns {
		layout.offsets[i] = offset
		if i > 0 && layout.mainEnd == 0 && btf.FuncMetadata(&ins) != nil {
			layout.mainEnd = i
			layout.mainSlots = offset
		}
		offset += int(ins.Size() / asm.InstructionSize)
	}
	return layout
}

// mainScope returns the instructions searched for main-function branches.
// Without a subprogram that is the whole program, which callers then reject.
func (l rxLayout) mainScope(insns asm.Instructions) asm.Instructions {
	if l.mainEnd == 0 {
		return insns
	}
	return insns[:l.mainEnd]
}

// invalidHeaderEdges are the main-function branches to the shared
// invalid-header return: three length checks and, when timestamps are
// parsed, the negative tcp_parse_timestamp result.
type invalidHeaderEdges struct {
	edges          []int
	timestampEdges int
	timestampCall  bool
	target         int
}

func findInvalidHeaderEdges(insns asm.Instructions, offsets []int) (invalidHeaderEdges, error) {
	// BTF source lines survive bpf2go's debug stripping. Fail closed if compiler
	// changes invalidate this shape, rather than silently leaving drops uncounted.
	const condition = "if (hl < 20 || ip_end < l4 + hl || ip_end > inner.limit)"
	found := invalidHeaderEdges{target: -1}
	source := ""
	for i, ins := range insns {
		if ins.Source() != nil {
			source = strings.TrimSpace(ins.Source().String())
		}
		if source == condition && ins.OpCode.Class().IsJump() {
			if err := found.addLengthBranch(i, offsets[i], ins); err != nil {
				return found, err
			}
		}
		if ins.IsFunctionCall() && ins.Reference() == "tcp_parse_timestamp" {
			found.timestampCall = true
		}
		if strings.Contains(source, "tcp_parse_timestamp(ctx") && ins.OpCode == asm.JSLT.Imm32(asm.R0, 0, "").OpCode && ins.Dst == asm.R0 && ins.Constant == 0 {
			if found.target != offsets[i]+1+int(ins.Offset) {
				return found, fmt.Errorf("mixed RX timestamp return changed")
			}
			found.edges = append(found.edges, i)
			found.timestampEdges++
		}
	}
	return found, nil
}

func (e *invalidHeaderEdges) addLengthBranch(i, offset int, ins asm.Instruction) error {
	expected := []asm.OpCode{asm.JLT.Imm32(asm.R0, 0, "").OpCode, asm.JLT.Reg32(asm.R0, asm.R1, "").OpCode, asm.JGT.Reg32(asm.R0, asm.R1, "").OpCode}
	if len(e.edges) >= len(expected) || ins.OpCode != expected[len(e.edges)] || (len(e.edges) == 0 && ins.Constant != 20) {
		return fmt.Errorf("unexpected mixed RX length branch: %s", ins.OpCode)
	}
	dest := offset + 1 + int(ins.Offset)
	if e.target != -1 && e.target != dest {
		return fmt.Errorf("mixed RX length branches have different targets")
	}
	e.target = dest
	e.edges = append(e.edges, i)
	return nil
}

// Dispatcher PASS edges share an exit with the tail-call failure (ABORTED)
// fallthrough. Redirect only the explicit PASS jumps, preserving that fallthrough.
func prepareMixedRXDispatcher(spec *ebpf.CollectionSpec) error {
	p, account := spec.Programs["xdp_rx_mixed"], spec.Programs["xdp_mixed_rx_account"]
	if p == nil || account == nil || len(p.Instructions) == 0 {
		return fmt.Errorf("mixed RX dispatcher accounting programs missing")
	}
	const label = "mixed_rx_outer_pass"
	for _, ins := range p.Instructions {
		if ins.Symbol() == label {
			return nil
		}
	}
	if p.Instructions[0].OpCode != asm.Mov.Op32(asm.ImmSource) || p.Instructions[0].Dst != asm.R0 || p.Instructions[0].Constant != 2 {
		return fmt.Errorf("mixed RX dispatcher PASS verdict changed")
	}
	offset, target, slots := 0, -1, 0
	offsets := make([]int, len(p.Instructions))
	for i, ins := range p.Instructions {
		offsets[i] = offset
		if target < 0 && ins.OpCode == asm.JGT.Op(asm.RegSource) {
			target = offset + 1 + int(ins.Offset)
		}
		offset += int(ins.Size() / asm.InstructionSize)
	}
	slots = offset
	if target < 0 {
		return fmt.Errorf("mixed RX dispatcher PASS edge missing")
	}
	exitFound := false
	for i, off := range offsets {
		if off == target {
			exitFound = p.Instructions[i].OpCode == asm.Exit.Op(asm.ImmSource)
		}
	}
	if !exitFound {
		return fmt.Errorf("mixed RX dispatcher shared exit changed")
	}
	firstSub := 0
	for i, ins := range account.Instructions {
		if i > 0 && ins.Symbol() != "" {
			firstSub = i
			break
		}
	}
	if firstSub == 0 {
		return fmt.Errorf("mixed RX dispatcher accounting subprograms missing")
	}
	updated := append(asm.Instructions(nil), p.Instructions...)
	edges := 0
	for i, ins := range updated {
		if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() != asm.Call && ins.OpCode.JumpOp() != asm.Exit && offsets[i]+1+int(ins.Offset) == target {
			distance := slots - offsets[i] - 1
			if distance < 0 || distance > 32767 {
				return fmt.Errorf("mixed RX dispatcher branch out of range")
			}
			updated[i].Offset = int16(distance)
			edges++
		}
	}
	if edges < 1 {
		return fmt.Errorf("mixed RX dispatcher PASS jumps missing")
	}
	updated = append(updated, asm.Call.Label("mixed_rx_outer").WithSymbol(label), asm.Mov.Imm(asm.R0, 2), asm.Return())
	updated = append(updated, account.Instructions[firstSub:]...)
	p.Instructions = updated
	return nil
}

// The extended entry point keeps its original C instructions. Recover ctx from
// its existing UDP tail-call argument, then return to the original unmatched
// block after diagnostics. No normal-path instruction or stack slot is added.
func prepareExtendedRXUnmatched(p, legacy *ebpf.ProgramSpec) error {
	const label = "mixed_rx_unmatched_count"
	if hasSymbol(p.Instructions, label) {
		return nil
	}
	layout := scanRXLayout(p.Instructions)
	mainEnd := layout.mainEnd
	scope := layout.mainScope(p.Instructions)
	target := unmatchedTarget(scope, layout.offsets)
	context, tailCalls := tailCallContext(scope)
	if target < 0 || mainEnd == 0 || tailCalls != 1 || !validContext(context) {
		return fmt.Errorf("extended RX unmatched/context shape changed")
	}
	targetIndex := slices.Index(layout.offsets[:mainEnd], target)
	if targetIndex < 0 {
		return fmt.Errorf("extended RX unmatched target missing")
	}
	neighborCheck := false
	for i := targetIndex; i < targetIndex+3 && i < mainEnd; i++ {
		if p.Instructions[i].Source() != nil && strings.TrimSpace(p.Instructions[i].Source().String()) == "if (inner.neighbor)" {
			neighborCheck = true
		}
	}
	if !neighborCheck {
		return fmt.Errorf("extended RX unmatched neighbor check changed")
	}
	context.Metadata = asm.Metadata{}
	updated := append(asm.Instructions(nil), p.Instructions[:mainEnd]...)
	updated[targetIndex] = updated[targetIndex].WithSymbol("mixed_rx_original_unmatched")
	edges := 0
	for i, ins := range updated {
		if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() != asm.Call && ins.OpCode.JumpOp() != asm.Exit && layout.offsets[i]+1+int(ins.Offset) == target {
			distance := layout.mainSlots - layout.offsets[i] - 1
			if distance < 0 || distance > 32767 {
				return fmt.Errorf("extended RX unmatched branch out of range")
			}
			updated[i].Offset = int16(distance)
			edges++
		}
	}
	if edges == 0 {
		return fmt.Errorf("extended RX unmatched edges missing")
	}
	updated = append(updated, context.WithSymbol(label), asm.Call.Label("mixed_rx_unmatched"), asm.Ja.Label("mixed_rx_original_unmatched"))
	updated = append(updated, p.Instructions[mainEnd:]...)
	for _, name := range []string{"mixed_rx_unmatched", "mixed_rx_terminal", "mixed_rx_count"} {
		fn, ok := subprogram(legacy.Instructions, name)
		if !ok {
			return fmt.Errorf("legacy RX diagnostic function %s missing", name)
		}
		updated = append(updated, fn...)
	}
	p.Instructions = updated
	return nil
}

func unmatchedTarget(insns asm.Instructions, offsets []int) int {
	target, source := -1, ""
	for i, ins := range insns {
		if ins.Source() != nil {
			source = strings.TrimSpace(ins.Source().String())
		}
		if source == "if (!parsed)" && ins.OpCode == asm.JEq.Imm32(asm.R0, 0, "").OpCode && ins.Constant == 0 {
			target = offsets[i] + 1 + int(ins.Offset)
		}
	}
	return target
}

func tailCallContext(insns asm.Instructions) (asm.Instruction, int) {
	var context asm.Instruction
	tailCalls := 0
	for i, ins := range insns {
		if ins.OpCode == asm.Call.Op(asm.ImmSource) && ins.Constant == int64(asm.FnTailCall) {
			tailCalls++
			for j := i - 1; j >= 0; j-- {
				if insns[j].Dst == asm.R1 {
					context = insns[j]
					break
				}
			}
		}
	}
	return context, tailCalls
}

func validContext(ins asm.Instruction) bool {
	valid := ins.OpCode == asm.LoadMemOp(asm.DWord) && ins.Dst == asm.R1 && ins.Src == asm.RFP
	return valid || (ins.OpCode == asm.Mov.Op(asm.RegSource) && ins.Dst == asm.R1 && ins.Src >= asm.R6 && ins.Src <= asm.R9)
}

func subprogram(insns asm.Instructions, name string) (asm.Instructions, bool) {
	first, last := -1, len(insns)
	for i, ins := range insns {
		if ins.Symbol() == name {
			first = i
			continue
		}
		if first >= 0 && i > first && btf.FuncMetadata(&ins) != nil {
			last = i
			break
		}
	}
	if first < 0 {
		return nil, false
	}
	return insns[first:last], true
}

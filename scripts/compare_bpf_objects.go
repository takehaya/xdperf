//go:build ignore

// Compares the programs and maps of two BPF object files.
// Run from the repository root:
//
//	go run scripts/compare_bpf_objects.go old.o new.o
//
// Build both objects with the same toolchain, such as make bpf-gen. For each
// program it compares the type, attach type, attach target, section, license
// and every instruction's opcode, registers, offset, constant, call target
// and subprogram name, and the BTF of each function: name, linkage (global or
// static), the full prototype and the declaration tags of its parameters.
// For each map it compares the type, sizes, flags, pinning, NUMA node, extra
// value, contents, inner map and the full BTF of the key and the value. BTF
// is compared type by type, so renaming a parameter or a typedef counts as a
// difference. Line info and CO-RE relocations are not compared. It exits 1
// when anything differs.
package main

import (
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run scripts/compare_bpf_objects.go old.o new.o")
		os.Exit(2)
	}
	a := load(os.Args[1])
	b := load(os.Args[2])
	differ := comparePrograms(a.Programs, b.Programs) + compareMaps(a.Maps, b.Maps)
	if differ > 0 {
		fmt.Printf("%d differences\n", differ)
		os.Exit(1)
	}
	fmt.Println("identical")
}

func load(path string) *ebpf.CollectionSpec {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return spec
}

func comparePrograms(a, b map[string]*ebpf.ProgramSpec) int {
	differ := 0
	for _, name := range names(a, b) {
		pa, pb := a[name], b[name]
		if pa == nil || pb == nil {
			fmt.Printf("program %s: only in one object\n", name)
			differ++
			continue
		}
		if pa.Type != pb.Type || pa.AttachType != pb.AttachType || pa.AttachTo != pb.AttachTo ||
			pa.SectionName != pb.SectionName || pa.License != pb.License {
			fmt.Printf("program %s: type, attach or section differs\n", name)
			differ++
			continue
		}
		if msg := compareInstructions(pa.Instructions, pb.Instructions); msg != "" {
			fmt.Printf("program %s: %s\n", name, msg)
			differ++
			continue
		}
		fmt.Printf("program %s: identical, %d instructions\n", name, len(pa.Instructions))
	}
	return differ
}

func compareInstructions(a, b asm.Instructions) string {
	first, count := -1, 0
	for i := range min(len(a), len(b)) {
		x, y := a[i], b[i]
		if x.OpCode != y.OpCode || x.Dst != y.Dst || x.Src != y.Src || x.Offset != y.Offset ||
			x.Constant != y.Constant || x.Reference() != y.Reference() || x.Symbol() != y.Symbol() ||
			!reflect.DeepEqual(btf.FuncMetadata(&x), btf.FuncMetadata(&y)) {
			if first < 0 {
				first = i
			}
			count++
		}
	}
	if first < 0 && len(a) == len(b) {
		return ""
	}
	msg := fmt.Sprintf("%d -> %d instructions, %d differ at the same index", len(a), len(b), count)
	if first >= 0 {
		msg += fmt.Sprintf("; first at %d: %v -> %v (new source: %v)", first, a[first], b[first], b[first].Source())
	}
	for i := range min(len(a), len(b)) {
		if !reflect.DeepEqual(btf.FuncMetadata(&a[i]), btf.FuncMetadata(&b[i])) {
			msg += fmt.Sprintf("; function BTF at %d: %s -> %s", i, funcSignature(a[i]), funcSignature(b[i]))
			break
		}
	}
	return msg
}

// funcSignature describes the BTF function that starts at ins for a message:
// name, linkage, prototype, parameters and their tags, a few levels deep. It
// returns "none" when ins starts no function. The verifier checks a global
// function once, against the types of its prototype, and a static one again
// for each call, so the function BTF matters even when the instructions are
// the same.
func funcSignature(ins asm.Instruction) string {
	fn := btf.FuncMetadata(&ins)
	if fn == nil {
		return "none"
	}
	sig := fmt.Sprintf("%s %v %10v", fn.Name, fn.Linkage, fn.Type)
	if proto, ok := fn.Type.(*btf.FuncProto); ok {
		for _, p := range proto.Params {
			sig += fmt.Sprintf(" %s:%10v", p.Name, p.Type)
		}
	}
	if len(fn.ParamTags) > 0 {
		sig += fmt.Sprintf(" tags:%v", fn.ParamTags)
	}
	return sig
}

func compareMaps(a, b map[string]*ebpf.MapSpec) int {
	differ := 0
	for _, name := range names(a, b) {
		ma, mb := a[name], b[name]
		switch {
		case ma == nil || mb == nil:
			fmt.Printf("map %s: only in one object\n", name)
		case ma.Type != mb.Type || ma.KeySize != mb.KeySize || ma.ValueSize != mb.ValueSize ||
			ma.MaxEntries != mb.MaxEntries || ma.Flags != mb.Flags || ma.Pinning != mb.Pinning ||
			ma.NumaNode != mb.NumaNode || ma.MapExtra != mb.MapExtra || !reflect.DeepEqual(ma.Contents, mb.Contents) ||
			!reflect.DeepEqual(ma.InnerMap, mb.InnerMap) || !reflect.DeepEqual(ma.Key, mb.Key) ||
			!reflect.DeepEqual(ma.Value, mb.Value):
			fmt.Printf("map %s: differs\n", name)
		default:
			continue
		}
		differ++
	}
	return differ
}

func names[V any](a, b map[string]V) []string {
	var all []string
	for name := range a {
		all = append(all, name)
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			all = append(all, name)
		}
	}
	slices.Sort(all)
	return all
}

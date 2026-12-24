//go:build ignore

// Compares the programs and maps of two BPF object files.
// Run from the repository root:
//
//	go run scripts/compare_bpf_objects.go old.o new.o
//
// Build both objects with the same toolchain, such as make bpf-gen. Every
// instruction field is compared, including call targets and the names of
// BPF subprograms. Line info is not. It exits 1 when anything differs.
package main

import (
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
	for i := range min(len(a), len(b)) {
		x, y := a[i], b[i]
		if x.OpCode != y.OpCode || x.Dst != y.Dst || x.Src != y.Src || x.Offset != y.Offset ||
			x.Constant != y.Constant || x.Reference() != y.Reference() || x.Symbol() != y.Symbol() {
			return fmt.Sprintf("instruction %d differs: %v -> %v (new source: %v)", i, x, y, y.Source())
		}
	}
	if len(a) != len(b) {
		return fmt.Sprintf("length differs: %d -> %d instructions", len(a), len(b))
	}
	return ""
}

func compareMaps(a, b map[string]*ebpf.MapSpec) int {
	differ := 0
	for _, name := range names(a, b) {
		ma, mb := a[name], b[name]
		switch {
		case ma == nil || mb == nil:
			fmt.Printf("map %s: only in one object\n", name)
		case ma.Type != mb.Type || ma.KeySize != mb.KeySize || ma.ValueSize != mb.ValueSize ||
			ma.MaxEntries != mb.MaxEntries || ma.Flags != mb.Flags || !reflect.DeepEqual(ma.Contents, mb.Contents):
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

package xdperf

import (
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

func TestPinInDispatcher(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.XDP,
		License:      "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	before, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	open := netnsFiles(t)
	for range 3 {
		release, err := pinInDispatcher(prog)
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.Readlink("/proc/thread-self/ns/net")
		if err != nil || after != before {
			t.Fatalf("network namespace changed from %s to %s: %v", before, after, err)
		}
		if n := xdpLinks(t, prog); n != 1 {
			t.Fatalf("%d XDP links hold the program, want 1", n)
		}
		release()
		if n := xdpLinks(t, prog); n != 0 {
			t.Fatalf("%d XDP links hold the program after release", n)
		}
		if n := netnsFiles(t); n != open {
			t.Fatalf("%d open network namespaces after release, want %d", n, open)
		}
	}
}

// netnsFiles counts the open network namespace files of this process.
func netnsFiles(t *testing.T) (n int) {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if target, _ := os.Readlink("/proc/self/fd/" + fd.Name()); strings.HasPrefix(target, "net:[") {
			n++
		}
	}
	return n
}

// xdpLinks counts the XDP links on the host that hold prog.
func xdpLinks(t *testing.T, prog *ebpf.Program) (n int) {
	t.Helper()
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	it := new(link.Iterator)
	defer it.Close()
	for it.Next() {
		if li, err := it.Link.Info(); err == nil && li.Type == link.XDPType && li.Program == id {
			n++
		}
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTCPTxRepeat(t *testing.T) {
	for _, tt := range []struct {
		workers int
		pinned  bool
		want    uint32
	}{{1, true, 4096}, {1, false, 65536}, {3, true, 12288}, {3, false, 65536}, {64, true, 65536}} {
		if got := tcpTxRepeat(tt.workers, tt.pinned); got != tt.want {
			t.Errorf("tcpTxRepeat(%d, %v) = %d, want %d", tt.workers, tt.pinned, got, tt.want)
		}
	}
}

func TestTCPBatchSize(t *testing.T) {
	rated, closed := mixedGroup{cps: 1}, mixedGroup{}
	for name, tt := range map[string]struct {
		cfg  Config
		plan mixedPlan
		veth bool
		want uint32
	}{
		"cps":             {Config{BatchSize: 256}, mixedPlan{groups: []mixedGroup{rated, rated}}, true, 8},
		"not veth":        {Config{BatchSize: 256}, mixedPlan{groups: []mixedGroup{rated}}, false, 256},
		"given by user":   {Config{BatchSize: 256, BatchSizeSet: true}, mixedPlan{groups: []mixedGroup{rated}}, true, 256},
		"closed loop":     {Config{BatchSize: 256}, mixedPlan{groups: []mixedGroup{closed}}, true, 256},
		"one without cps": {Config{BatchSize: 256}, mixedPlan{groups: []mixedGroup{rated, closed}}, true, 256},
		"with packets":    {Config{BatchSize: 256}, mixedPlan{packetWeight: 1, groups: []mixedGroup{rated}}, true, 256},
	} {
		x := &Xdperf{cfg: tt.cfg, mixed: &tt.plan}
		if got := x.tcpBatchSize(tt.veth); got != tt.want {
			t.Errorf("%s: %d, want %d", name, got, tt.want)
		}
	}
}

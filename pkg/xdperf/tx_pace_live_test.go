package xdperf

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// pacedClient returns a client that sends simple UDP packets over a veth pair,
// and the receiving end's count of them.
func pacedClient(t *testing.T, cfg Config, schedule *guest.TxSchedule) (*Xdperf, func() uint64) {
	t.Helper()
	name := fmt.Sprintf("xdpp%d", os.Getpid())
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	var ends [2]*net.Interface
	for i, n := range []string{name, name + "p"} {
		dev, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(dev); err != nil {
			t.Fatal(err)
		}
		if ends[i], err = net.InterfaceByName(n); err != nil {
			t.Fatal(err)
		}
	}

	const port = 5678
	var rx struct {
		coreelf.GapMaps
		XdpGapSw *ebpf.Program `ebpf:"xdp_gap_sw"`
	}
	if err := coreelf.LoadGapReceiver(&rx, port, true, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rx.GapMaps.Close(); _ = rx.XdpGapSw.Close() })
	l, err := link.AttachXDP(link.XDPOptions{Program: rx.XdpGapSw, Interface: ends[1].Index})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	cfg.Sender = true
	cfg.Parallelism = 1
	cfg.BatchSize = 64
	objs, spec, err := coreelf.ReadBaseCollectionWithSizes(map[string]any{"swap_resp": uint32(0)}, map[string]uint32{"diff_map": 128})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	packet := make([]byte, 64)
	copy(packet, "\xff\xff\xff\xff\xff\xff\x02\x00\x00\x00\x00\x01\x08\x00\x45\x00\x00\x32\x00\x00\x00\x00\x40\x11")
	copy(packet[36:], []byte{port >> 8, port & 0xff, 0, 30})
	return &Xdperf{
		Logger: zap.NewNop(), bpfobjs: objs, bpfSpec: spec, cfg: cfg, Device: ends[0], RxDevice: ends[0], cpus: []int{0},
		pluginResponse: &guest.GeneratorProcessResponse{
			TemplateType:      guest.GeneratorTemplateTypeRaw,
			RawPacketTemplate: []guest.BasePacket{{Data: packet, Length: uint16(len(packet))}},
			Schedule:          schedule,
		},
	}, func() uint64 {
		var n uint64
		if err := rx.GapCounters.Lookup(uint32(0), &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
}

func TestStartClientPaced(t *testing.T) {
	burst, err := guest.BurstSchedule(4, 1000, uint64(5*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	shifted := *burst
	shifted.LatePolicy = guest.LatePolicyShift
	for _, tt := range []struct {
		name     string
		cfg      Config
		schedule *guest.TxSchedule
		packets  uint64
		atLeast  time.Duration
	}{
		{"pps", Config{Count: 100, PPS: 1000}, nil, 100, 99 * time.Millisecond},
		{"sparse pps", Config{Count: 3, PPS: 4}, nil, 3, 500 * time.Millisecond},
		{"schedule", Config{Count: 40}, burst, 40, 45 * time.Millisecond},
		{"shifting schedule", Config{Count: 40}, &shifted, 40, 45 * time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			x, received := pacedClient(t, tt.cfg, tt.schedule)
			x.cfg.SummaryJSON = filepath.Join(t.TempDir(), "summary.json")
			start := time.Now()
			if err := x.StartClient(t.Context()); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took < tt.atLeast {
				t.Errorf("finished after %v, want at least %v", took, tt.atLeast)
			}
			if got := received(); got != tt.packets {
				t.Errorf("received %d packets, want %d", got, tt.packets)
			}
			if p := x.summary.Pacing; p == nil || p.Packets != tt.packets || p.LateMeanNS <= 0 || p.LateMaxNS == 0 {
				t.Errorf("pacing summary = %+v", p)
			}
		})
	}
}

func TestStartClientPacedInfiniteStops(t *testing.T) {
	x, received := pacedClient(t, Config{Count: 1, Infinite: true}, guest.ConstantSchedule(uint64(time.Millisecond)))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := x.StartClient(ctx); err != nil {
		t.Fatal(err)
	}
	if received() == 0 {
		t.Error("nothing was sent before the cancellation")
	}
}

func TestStartClientScheduleErrors(t *testing.T) {
	for want, tt := range map[string]struct {
		cfg      Config
		schedule *guest.TxSchedule
	}{
		"cannot be combined with --pps": {Config{Count: 1, PPS: 1}, guest.ConstantSchedule(1)},
		"late_policy":                   {Config{Count: 1}, &guest.TxSchedule{GapsNS: []uint64{1}, LatePolicy: "typo"}},
		"above the limit":               {Config{Count: 1}, guest.ConstantSchedule(math.MaxUint64)},
	} {
		t.Run(want, func(t *testing.T) {
			x, received := pacedClient(t, tt.cfg, tt.schedule)
			if err := x.StartClient(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want %q", err, want)
			}
			if n := received(); n != 0 {
				t.Errorf("sent %d packets", n)
			}
		})
	}
}

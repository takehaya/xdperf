package coreelf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Verify actual veth frames: BPF_PROG_RUN's returned buffer alone cannot
// detect stale xdp_frame lengths when live pages are recycled.
func TestXdpTxLiveFrames(t *testing.T) {
	objs := loadWithDiffMap(t, 2)
	name := fmt.Sprintf("xd64b%d", os.Getpid())
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	tx, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := netlink.LinkByName(name + "p")
	if err != nil {
		t.Fatal(err)
	}
	for _, dev := range []netlink.Link{tx, rx} {
		if err := netlink.LinkSetUp(dev); err != nil {
			t.Fatal(err)
		}
		attachment, err := link.AttachXDP(link.XDPOptions{Program: objs.XdpPassDummy, Interface: dev.Attrs().Index})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = attachment.Close() })
	}

	for _, tt := range []struct {
		name    string
		initial int
		sizes   []int
	}{
		{"64B", 64, []int{64}},
		{"1500B", 1500, []int{1500}},
		{"variable", 1500, []int{64, 1500}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := buildUDPPacketSized(t, 5678, 1500)
			entries := make([]BpfDiffEntry, len(tt.sizes))
			want := make([][]byte, len(tt.sizes))
			for i, size := range tt.sizes {
				entries[i] = makeDiffEntry(base, uint16(size), 8080, size != len(base))
				want[i] = buildUDPPacketSized(t, 8080, size)
			}
			setupSingleBase(t, objs, base, entries)
			protocol := binary.NativeEndian.Uint16([]byte{0x08, 0x00})
			fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(protocol))
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: rx.Attrs().Index, Protocol: protocol}); err != nil {
				t.Fatal(err)
			}
			if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
				t.Fatal(err)
			}
			injectStrayFrame(t, tx.Attrs().Index)
			// Multiple batches exercise both first-pass checksums and cached diffs.
			const packets = 32
			_, err = objs.XdpTx.Run(&ebpf.RunOptions{
				Data: make([]byte, tt.initial), Repeat: packets, BatchSize: 16,
				Flags:   unix.BPF_F_TEST_XDP_LIVE_FRAMES,
				Context: XdpMd{DataEnd: uint32(tt.initial), IngressIfindex: uint32(tx.Attrs().Index)},
			})
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 2048)
			for i := 0; i < packets; i++ {
				n, err := recvTestFrame(fd, buf)
				if err != nil {
					t.Fatalf("packet %d: %v", i, err)
				}
				if expected := want[i%len(want)]; !bytes.Equal(buf[:n], expected) {
					t.Fatalf("packet %d: got %d bytes, want %d; payload, length, port or checksum differs", i, n, len(expected))
				}
			}
		})
	}
}

// testSrcMAC is the source MAC of the frames the test packet builders make.
// Diffs rewrite lengths, ports and checksums, never this address.
var testSrcMAC = []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}

// recvTestFrame returns the next frame from testSrcMAC. A fresh veth also
// carries frames the host sends on its own, such as resolver multicast,
// which always have the device's own nonzero MAC. A zero source MAC is kept:
// it is how a frame without the base packet copy looks. The socket's receive
// timeout bounds each read.
func recvTestFrame(fd int, buf []byte) (int, error) {
	var last []byte
	for skipped := 0; ; skipped++ {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if skipped > 0 {
				return 0, fmt.Errorf("%w after skipping %d frames from other sources (last header %x)", err, skipped, last)
			}
			return 0, err
		}
		if n < 12 || bytes.Equal(buf[6:12], testSrcMAC) || bytes.Equal(buf[6:12], make([]byte, 6)) {
			return n, nil
		}
		last = append(last[:0], buf[:min(n, 14)]...)
		if skipped == 64 {
			return 0, fmt.Errorf("skipped %d frames from other sources (last header %x)", skipped+1, last)
		}
	}
}

// injectStrayFrame sends an IPv4 frame from another MAC, as the host itself
// may do on a fresh veth, so receive loops must skip it.
func injectStrayFrame(t *testing.T, ifindex int) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	frame := buildUDPPacketSized(t, 5353, 85)
	copy(frame[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x99})
	addr := &unix.SockaddrLinklayer{Ifindex: ifindex, Halen: 6, Addr: [8]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}}
	if err := unix.Sendto(fd, frame, 0, addr); err != nil {
		t.Fatal(err)
	}
}

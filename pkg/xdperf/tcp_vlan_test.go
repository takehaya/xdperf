package xdperf

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func TestTCPQinQInference(t *testing.T) {
	for _, proto := range []string{"802.1q", "802.1ad"} {
		if on, reason := linkQinQInference(&netlink.Veth{}, proto); !on || reason != "veth" {
			t.Errorf("veth %s: enabled=%v reason=%q", proto, on, reason)
		}
	}
	x := &Xdperf{Device: &net.Interface{Name: noSuchLink}}
	for _, tc := range []struct {
		tunnel bool
		vid    int
		reason string
	}{
		{false, 100, "requires"},
		{true, 0, "requires"},
		{true, 100, "link lookup failed"},
	} {
		x.cfg.TCPTunnel, x.cfg.TCPVlanID = tc.tunnel, tc.vid
		if on, reason := x.tcpQinQInference(); on || !strings.Contains(reason, tc.reason) {
			t.Errorf("%+v: enabled=%v reason=%q", tc, on, reason)
		}
	}
}

func TestActiveRXVLANFeature(t *testing.T) {
	const ctag, stag = "rx-vlan-hw-parse", "rx-vlan-stag-hw-parse"
	feature := func(attr int, noMask, value bool, names ...string) []byte {
		a := nl.NewRtAttr(attr|unix.NLA_F_NESTED, nil)
		if noMask {
			a.AddRtAttr(unix.ETHTOOL_A_BITSET_NOMASK, nil)
		}
		bits := a.AddRtAttr(unix.ETHTOOL_A_BITSET_BITS|unix.NLA_F_NESTED, nil)
		for _, name := range names {
			bit := bits.AddRtAttr(unix.ETHTOOL_A_BITSET_BITS_BIT|unix.NLA_F_NESTED, nil)
			bit.AddRtAttr(unix.ETHTOOL_A_BITSET_BIT_NAME, nl.ZeroTerminated(name))
			if value {
				bit.AddRtAttr(unix.ETHTOOL_A_BITSET_BIT_VALUE, nil)
			}
		}
		return a.Serialize()
	}
	other := append(feature(unix.ETHTOOL_A_FEATURES_HW, true, false, ctag),
		feature(unix.ETHTOOL_A_FEATURES_WANTED, true, false, stag)...)
	for _, tc := range []struct {
		names         []string
		noMask, value bool
		wantQ, wantAD string
	}{
		{[]string{ctag}, true, false, ctag, ""},
		{[]string{stag}, true, false, "", stag},
		{[]string{ctag, stag}, true, false, ctag, stag},
		{[]string{stag, ctag}, false, true, ctag, stag},
		{[]string{ctag, stag}, false, false, "", ""},
		{[]string{"rx-vlan-filter", "tx-vlan-hw-insert"}, true, false, "", ""},
	} {
		msg := append(other, feature(unix.ETHTOOL_A_FEATURES_ACTIVE, tc.noMask, tc.value, tc.names...)...)
		for proto, want := range map[string]string{"802.1q": tc.wantQ, "802.1ad": tc.wantAD} {
			if got, err := activeRXVLANFeature(msg, proto); err != nil || got != want {
				t.Errorf("%s %+v: got %q, err %v, want %q", proto, tc, got, err, want)
			}
		}
	}
	if _, err := activeRXVLANFeature(other, "802.1q"); err == nil {
		t.Error("missing active feature set went undetected")
	}
}

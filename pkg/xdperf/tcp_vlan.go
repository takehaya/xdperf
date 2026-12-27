package xdperf

import (
	"fmt"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// A single different VID can belong to another VLAN. Only interpret it as
// the inner tag when the receive path can remove the configured outer tag.
func (x *Xdperf) tcpQinQInference() (bool, string) {
	if !x.cfg.TCPTunnel || x.cfg.TCPVlanID == 0 {
		return false, "requires --tcp-tunnel and a nonzero --tcp-vlan-id"
	}
	link, err := netlink.LinkByName(x.Device.Name)
	if err != nil {
		return false, "link lookup failed: " + err.Error()
	}
	return linkQinQInference(link, x.cfg.tcpVlanProto())
}

func linkQinQInference(link netlink.Link, proto string) (bool, string) {
	if isVeth(link) {
		return true, "veth"
	}
	feature, err := rxVLANFeature(link.Attrs().Index, proto)
	if err != nil {
		return false, "ethtool feature lookup failed: " + err.Error()
	}
	if feature == "" {
		return false, "RX VLAN offload disabled for " + proto
	}
	return true, feature
}

// Request named features so the kernel's internal feature bit numbers do
// not become part of the responder's ABI.
func rxVLANFeature(index int, proto string) (string, error) {
	family, err := netlink.GenlFamilyGet("ethtool")
	if err != nil {
		return "", err
	}
	req := nl.NewNetlinkRequest(int(family.ID), 0)
	req.AddData(&nl.Genlmsg{Command: unix.ETHTOOL_MSG_FEATURES_GET, Version: uint8(family.Version)})
	header := nl.NewRtAttr(unix.ETHTOOL_A_FEATURES_HEADER|unix.NLA_F_NESTED, nil)
	header.AddRtAttr(unix.ETHTOOL_A_HEADER_DEV_INDEX, nl.Uint32Attr(uint32(index)))
	req.AddData(header)
	msgs, err := req.Execute(unix.NETLINK_GENERIC, family.ID)
	if err != nil {
		return "", err
	}
	if len(msgs) != 1 || len(msgs[0]) < nl.SizeofGenlmsg || msgs[0][0] != unix.ETHTOOL_MSG_FEATURES_GET_REPLY {
		return "", fmt.Errorf("unexpected ETHTOOL_MSG_FEATURES_GET reply")
	}
	return activeRXVLANFeature(msgs[0][nl.SizeofGenlmsg:], proto)
}

func activeRXVLANFeature(data []byte, proto string) (string, error) {
	// NICs can strip C-tags and S-tags independently.
	want := "rx-vlan-hw-parse"
	if proto == "802.1ad" {
		want = "rx-vlan-stag-hw-parse"
	}
	// HW and WANTED can include offloads that are currently disabled.
	attrs, err := nl.ParseRouteAttrAsMap(data)
	if err != nil {
		return "", err
	}
	active, err := nl.ParseRouteAttrAsMap(attrs[unix.ETHTOOL_A_FEATURES_ACTIVE|unix.NLA_F_NESTED].Value)
	if err != nil {
		return "", err
	}
	bits, ok := active[unix.ETHTOOL_A_BITSET_BITS|unix.NLA_F_NESTED]
	if !ok {
		return "", fmt.Errorf("missing active ethtool feature list")
	}
	entries, err := nl.ParseRouteAttr(bits.Value)
	if err != nil {
		return "", err
	}
	// An unmasked list contains only set bits. A masked list has a
	// separate VALUE flag on each bit that is set.
	_, noMask := active[unix.ETHTOOL_A_BITSET_NOMASK]
	for _, entry := range entries {
		if entry.Attr.Type != unix.ETHTOOL_A_BITSET_BITS_BIT|unix.NLA_F_NESTED {
			continue
		}
		bit, err := nl.ParseRouteAttrAsMap(entry.Value)
		if err != nil {
			return "", err
		}
		if _, set := bit[unix.ETHTOOL_A_BITSET_BIT_VALUE]; !noMask && !set {
			continue
		}
		name := strings.TrimRight(string(bit[unix.ETHTOOL_A_BITSET_BIT_NAME].Value), "\x00")
		if name == want {
			return name, nil
		}
	}
	return "", nil
}

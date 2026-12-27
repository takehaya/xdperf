package xdperf

import (
	"encoding/binary"
	"math"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// pseudoHeaderAddrSum must equal the address part of the RFC 793 pseudo
// header, i.e. what gopacket folds into a correct TCP checksum.
func TestPseudoHeaderAddrSum(t *testing.T) {
	src := net.ParseIP("192.168.1.10").To4()
	dst := net.ParseIP("10.0.0.1").To4()
	want := uint32(0xc0a8) + 0x010a + 0x0a00 + 0x0001
	if got := pseudoHeaderAddrSum(src, dst); got != want {
		t.Fatalf("v4 sum = %#x, want %#x", got, want)
	}
	src6 := net.ParseIP("fd00::1")
	dst6 := net.ParseIP("fd00::2")
	want6 := uint32(0xfd00) + 0x0001 + 0xfd00 + 0x0002
	if got := pseudoHeaderAddrSum(src6, dst6); got != want6 {
		t.Fatalf("v6 sum = %#x, want %#x", got, want6)
	}
}

func TestIPTo4Words(t *testing.T) {
	ip := net.ParseIP("10.1.2.3").To4()
	w := ipTo4Words(ip)
	if got := binary.NativeEndian.Uint32(ip); w[0] != got || w[1] != 0 {
		t.Fatalf("v4 words = %v", w)
	}
	ip6 := net.ParseIP("2001:db8::1")
	w6 := ipTo4Words(ip6)
	for i := 0; i < 4; i++ {
		if w6[i] != binary.NativeEndian.Uint32(ip6[i*4:]) {
			t.Fatalf("v6 word %d mismatch", i)
		}
	}
}

func TestBuildTCPTemplate(t *testing.T) {
	mac := func(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }
	cases := []struct {
		name string
		t    tcpTarget
	}{
		{"v4", tcpTarget{ipVersion: 4, srcIP: net.ParseIP("192.168.1.1").To4(), dstIP: net.ParseIP("192.168.1.2").To4(), dstPort: 5201, l3Off: 14, l4Off: 34, hdrLen: 54, mss: 100}},
		{"v6", tcpTarget{ipVersion: 6, srcIP: net.ParseIP("fd00::1"), dstIP: net.ParseIP("fd00::2"), dstPort: 5201, l3Off: 14, l4Off: 54, hdrLen: 74, mss: 100}},
		{"v4 vlan", tcpTarget{ipVersion: 4, srcIP: net.ParseIP("192.168.1.1").To4(), dstIP: net.ParseIP("192.168.1.2").To4(), dstPort: 5201, vlanID: 100, vlanPCP: 3, l3Off: 18, l4Off: 38, hdrLen: 58, mss: 100}},
		{"v6 vlan", tcpTarget{ipVersion: 6, srcIP: net.ParseIP("fd00::1"), dstIP: net.ParseIP("fd00::2"), dstPort: 5201, vlanID: 7, l3Off: 18, l4Off: 58, hdrLen: 78, mss: 7}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.t.srcMAC = mac("02:00:00:00:00:01")
			tc.t.dstMAC = mac("02:00:00:00:00:02")
			frame, err := buildTCPTemplate(&tc.t, 40000)
			if err != nil {
				t.Fatal(err)
			}
			if len(frame) != int(tc.t.hdrLen)+int(tc.t.mss) {
				t.Fatalf("len = %d, want %d", len(frame), int(tc.t.hdrLen)+int(tc.t.mss))
			}
			pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
			if el := pkt.ErrorLayer(); el != nil {
				t.Fatalf("decode error: %v", el.Error())
			}
			tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
			if !ok {
				t.Fatal("no TCP layer")
			}
			if tcp.DataOffset != 5 || uint16(tcp.DstPort) != tc.t.dstPort || uint16(tcp.SrcPort) != 40000 {
				t.Fatalf("unexpected TCP header: %+v", tcp)
			}
			// the TCP header must start at l4Off: check the dst port bytes there
			if binary.BigEndian.Uint16(frame[tc.t.l4Off+2:]) != tc.t.dstPort {
				t.Fatalf("dst port not at l4Off %d", tc.t.l4Off)
			}
			if tc.t.vlanID != 0 {
				d, ok := pkt.Layer(layers.LayerTypeDot1Q).(*layers.Dot1Q)
				if !ok || d.VLANIdentifier != tc.t.vlanID || d.Priority != tc.t.vlanPCP {
					t.Fatalf("unexpected VLAN layer: %+v", d)
				}
			} else if pkt.Layer(layers.LayerTypeDot1Q) != nil {
				t.Fatal("unexpected VLAN tag")
			}
			for _, b := range frame[tc.t.hdrLen:] {
				if b != 0 {
					t.Fatal("payload must be all-zero (the data plane assumes it for checksums)")
				}
			}
		})
	}
}

func tcpServerTestConfig() Config {
	return Config{
		Device:      "lo",
		TCPServer:   true,
		TCPListen:   ":5201",
		TCPMaxConns: 1024,
		TCPAckEvery: 1,
		TCPRTO:      200 * time.Millisecond,
		Parallelism: 1,
		XDPMode:     "auto",
	}
}

func TestValidateTCPServer(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{"ok", func(*Config) {}, false},
		{"ipv4 address", func(c *Config) { c.TCPListen = "10.0.0.2:5201" }, false},
		{"ipv4 multiport", func(c *Config) { c.TCPListen = "10.0.0.2:80,443,5201-5216" }, false},
		{"ipv6 any", func(c *Config) { c.TCPListen = "[::]:5201" }, false},
		{"ipv6 multiport", func(c *Config) { c.TCPListen = "[::]:80,443,8080-8083" }, false},
		{"with duration", func(c *Config) { c.Duration = time.Second }, false},
		{"with tunnel", func(c *Config) { c.TCPTunnel = true }, false},
		{"with respond", func(c *Config) { c.TCPRespond = "64:256" }, false},
		{"with respond and close-after", func(c *Config) { c.TCPRespond = "1:512"; c.TCPCloseAfter = 1 }, false},
		{"close-after without respond", func(c *Config) { c.TCPCloseAfter = 1 }, true},
		{"respond-file without respond", func(c *Config) { c.TCPRespondFile = "resp.bin" }, true},
		{"bad respond", func(c *Config) { c.TCPRespond = "64:2049" }, true},
		{"swap-resp", func(c *Config) { c.SwapResp = true }, true},
		{"flow report needs TCP variants", func(c *Config) { c.TCPFlowReport = "flows.csv" }, true},
		{"rx-device", func(c *Config) { c.RxDevice = "eth1" }, true},
		{"count", func(c *Config) { c.Count = 10 }, true},
		{"infinite", func(c *Config) { c.Infinite = true }, true},
		{"bad listen", func(c *Config) { c.TCPListen = "5201" }, true},
		{"bad host", func(c *Config) { c.TCPListen = "example.com:5201" }, true},
		{"port zero", func(c *Config) { c.TCPListen = ":0" }, true},
		{"inverted range", func(c *Config) { c.TCPListen = ":5216-5201" }, true},
		{"trailing comma", func(c *Config) { c.TCPListen = ":80," }, true},
		{"zero max conns", func(c *Config) { c.TCPMaxConns = 0 }, true},
		{"ack every too large", func(c *Config) { c.TCPAckEvery = 256 }, true},
		{"zero rto", func(c *Config) { c.TCPRTO = 0 }, true},
		{"mss below minimum", func(c *Config) { c.TCPMSS = 5 }, true},
		{"mss at minimum", func(c *Config) { c.TCPMSS = tcpMinMSS }, false},
		{"vlan id too large", func(c *Config) { c.TCPVlanID = 4095 }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tcpServerTestConfig()
			tc.mutate(&c)
			c.Normalize()
			err := c.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestNormalizeTCPServerImpliesReceiver(t *testing.T) {
	c := Config{TCPServer: true, Sender: true, PluginName: "ignored.go"}
	c.Normalize()
	if !c.Receiver || c.Sender {
		t.Fatalf("--tcp-server must imply receive-only mode, got sender=%v receiver=%v", c.Sender, c.Receiver)
	}
	if c.PluginLanguage != "" {
		t.Fatalf("plugin language must not be derived in TCP server mode, got %q", c.PluginLanguage)
	}
}

func TestParseTCPListen(t *testing.T) {
	cases := []struct {
		in      string
		wantIP  string
		wantAny bool
		wantV4  bool
		port    uint16
		wantErr bool
	}{
		{":5201", "0.0.0.0", true, true, 5201, false},
		{"0.0.0.0:80", "0.0.0.0", true, true, 80, false},
		{"10.1.2.3:5201", "10.1.2.3", false, true, 5201, false},
		{"[::]:5201", "::", true, false, 5201, false},
		{"[fd00::2]:5201", "fd00::2", false, false, 5201, false},
		{"fd00::2:5201", "", false, false, 0, true},
		{"10.1.2.3", "", false, false, 0, true},
		{":65536", "", false, false, 0, true},
		{"host:5201", "", false, false, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			ip, port, err := ParseTCPListen(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if ip.String() != tc.wantIP || port != tc.port || ip.IsUnspecified() != tc.wantAny || (ip.To4() != nil) != tc.wantV4 {
				t.Fatalf("got ip=%s port=%d any=%v v4=%v", ip, port, ip.IsUnspecified(), ip.To4() != nil)
			}
		})
	}
}

func TestParseTCPListenSpec(t *testing.T) {
	hasPort := func(bm [2048]uint32, p uint16) bool {
		return bm[p>>5]&(1<<(p&31)) != 0
	}
	cases := []struct {
		in        string
		wantIP    string
		wantCount int
		wantHas   []uint16
		wantNot   []uint16
		wantErr   string
	}{
		{":5201", "0.0.0.0", 1, []uint16{5201}, []uint16{5200, 5202}, ""},
		{"0.0.0.0:80", "0.0.0.0", 1, []uint16{80}, []uint16{79, 81}, ""},
		{":80,443,5201-5216", "0.0.0.0", 18, []uint16{80, 443, 5201, 5216}, []uint16{81, 5200, 5217}, ""},
		{"10.0.0.2:80,80-82", "10.0.0.2", 3, []uint16{80, 81, 82}, []uint16{79, 83}, ""},
		{"10.0.0.2:80-80", "10.0.0.2", 1, []uint16{80}, []uint16{79, 81}, ""},
		{"[::ffff:10.0.0.2]:80,443", "10.0.0.2", 2, []uint16{80, 443}, []uint16{81}, ""},
		{"[::]:1-65535", "::", 65535, []uint16{1, 80, 65535}, []uint16{0}, ""},
		{"[fd00::2]:443,8443", "fd00::2", 2, []uint16{443, 8443}, []uint16{80}, ""},
		{"5201", "", 0, nil, nil, "address 5201: missing port in address"},
		{"fd00::2:80", "", 0, nil, nil, "address fd00::2:80: too many colons in address"},
		{"host:80,443", "", 0, nil, nil, `not an IP address: "host"`},
		{":", "", 0, nil, nil, "empty port specification"},
		{"10.0.0.2:", "", 0, nil, nil, "empty port specification"},
		{":80,", "", 0, nil, nil, `empty port entry in "80,"`},
		{":,80", "", 0, nil, nil, `empty port entry in ",80"`},
		{":80,,443", "", 0, nil, nil, `empty port entry in "80,,443"`},
		{":80-90-100", "", 0, nil, nil, `invalid port range "80-90-100"`},
		{":0-10", "", 0, nil, nil, `port must be in 1..65535 in "0-10": "0"`},
		{":-10", "", 0, nil, nil, `port must be in 1..65535 in "-10": ""`},
		{":65536-65537", "", 0, nil, nil, `port must be in 1..65535 in "65536-65537": "65536"`},
		{":abc-90", "", 0, nil, nil, `port must be in 1..65535 in "abc-90": "abc"`},
		{":1-0", "", 0, nil, nil, `port must be in 1..65535 in "1-0": "0"`},
		{":80-", "", 0, nil, nil, `port must be in 1..65535 in "80-": ""`},
		{":80-65536", "", 0, nil, nil, `port must be in 1..65535 in "80-65536": "65536"`},
		{":80-xyz", "", 0, nil, nil, `port must be in 1..65535 in "80-xyz": "xyz"`},
		{":5216-5201", "", 0, nil, nil, `inverted port range "5216-5201"`},
		{":0", "", 0, nil, nil, `port must be in 1..65535: "0"`},
		{":65536", "", 0, nil, nil, `port must be in 1..65535: "65536"`},
		{":http", "", 0, nil, nil, `port must be in 1..65535: "http"`},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			ip, bm, count, err := ParseTCPListenSpec(tc.in)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err = %v", err)
			}
			if ip.String() != tc.wantIP || count != tc.wantCount {
				t.Fatalf("got ip=%s count=%d, want ip=%s count=%d", ip, count, tc.wantIP, tc.wantCount)
			}
			for _, p := range tc.wantHas {
				if !hasPort(bm, p) {
					t.Errorf("expected port %d in bitmap", p)
				}
			}
			for _, p := range tc.wantNot {
				if hasPort(bm, p) {
					t.Errorf("did not expect port %d in bitmap", p)
				}
			}
		})
	}
}

func TestParseTCPRespond(t *testing.T) {
	cases := []struct {
		name       string
		spec       string
		closeAfter int
		file       string
		wantQ      uint32
		wantR      uint16
		wantErr    bool
	}{
		{"empty", "", 0, "", 0, 0, false},
		{"plain", "64:256", 0, "", 64, 256, false},
		{"lower_k", "1k:2048", 2, "resp.bin", 1000, 2048, false},
		{"one_one", "1:1", 1, "", 1, 1, false},
		{"lower_m", "1m:137", 0, "", 1000000, 137, false},
		{"lower_g", "4g:64", 0, "", 4000000000, 64, false},
		{"upper_K", "1K:2K", 0, "", 1000, 2000, false},
		{"upper_M", "2M:1K", 0, "", 2000000, 1000, false},
		{"upper_G", "1G:64", 0, "", 1000000000, 64, false},
		{"max_close_after", "64:256", math.MaxUint32, "", 64, 256, false},
		{"close_after_overflow", "64:256", math.MaxUint32 + 1, "", 0, 0, true},
		{"close_after_without_respond", "", 1, "", 0, 0, true},
		{"neg_close_after_empty", "", -1, "", 0, 0, true},
		{"file_without_respond", "", 0, "resp.bin", 0, 0, true},
		{"neg_close_after", "64:256", -1, "", 0, 0, true},
		{"no_colon", "64", 0, "", 0, 0, true},
		{"extra_colon", "1:2:3", 0, "", 0, 0, true},
		{"empty_q", ":256", 0, "", 0, 0, true},
		{"empty_r", "64:", 0, "", 0, 0, true},
		{"zero_q", "0:256", 0, "", 0, 0, true},
		{"zero_r", "64:0", 0, "", 0, 0, true},
		{"q_overflow_u32", "5g:64", 0, "", 0, 0, true},
		{"r_over_2048", "64:2049", 0, "", 0, 0, true},
		{"bad_q", "abc:256", 0, "", 0, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, r, err := ParseTCPRespond(tc.spec, tc.closeAfter, tc.file)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseTCPRespond(%q, %d, %q) err = %v, wantErr %v", tc.spec, tc.closeAfter, tc.file, err, tc.wantErr)
			}
			if err == nil && (q != tc.wantQ || r != tc.wantR) {
				t.Fatalf("got Q=%d R=%d, want Q=%d R=%d", q, r, tc.wantQ, tc.wantR)
			}
		})
	}
}

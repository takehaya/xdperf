package main

import (
	"encoding/binary"
	"net"
	"strconv"

	"github.com/takehaya/xdperf/pkg/guest"
	"github.com/takehaya/xdperf/pkg/guest/goshim"
)

func buildTCPBasePacket(srcMAC, dstMAC []byte, srcIP, dstIP net.IP, dstPort uint16) ([]byte, uint64, error) {
	if v4s, v4d := srcIP.To4(), dstIP.To4(); v4s != nil && v4d != nil {
		b := make([]byte, 14+20+20)
		copy(b[0:6], dstMAC)
		copy(b[6:12], srcMAC)
		binary.BigEndian.PutUint16(b[12:14], 0x0800)
		b[14] = 0x45
		b[14+8] = 64
		b[14+9] = 6
		copy(b[14+12:14+16], v4s)
		copy(b[14+16:14+20], v4d)
		binary.BigEndian.PutUint16(b[34+2:34+4], dstPort)
		b[34+12] = 5 << 4
		binary.BigEndian.PutUint16(b[34+14:34+16], 65535)
		return b, 14 + 12, nil
	}
	v6s, v6d := srcIP.To16(), dstIP.To16()
	if v6s == nil || v6d == nil || srcIP.To4() != nil || dstIP.To4() != nil {
		return nil, 0, net.InvalidAddrError("mismatched IP address families")
	}
	b := make([]byte, 14+40+20)
	copy(b[0:6], dstMAC)
	copy(b[6:12], srcMAC)
	binary.BigEndian.PutUint16(b[12:14], 0x86dd)
	b[14] = 6 << 4
	b[14+6] = 6
	b[14+7] = 64
	copy(b[14+8:14+24], v6s)
	copy(b[14+24:14+40], v6d)
	binary.BigEndian.PutUint16(b[54+2:54+4], dstPort)
	b[54+12] = 5 << 4
	binary.BigEndian.PutUint16(b[54+14:54+16], 65535)
	return b, 14 + 8 + 12, nil
}

func main() {}

//go:wasmexport plugin_init
func plugin_init(_, _, _, _ uint32) int32 {
	goshim.PluginGeneratorInitResponse(guest.GeneratorInitResponse{Success: true})
	return 1
}

//go:wasmexport plugin_process
func plugin_process(_, _, _, _ uint32) int32 {
	req := goshim.PluginGeneratorProcessRequest[struct {
		guest.BaseGeneratorRequest
		Connections          *uint32 `json:"connections"`
		CPS                  uint32  `json:"cps"`
		PortReuseDelayMillis uint32  `json:"port_reuse_delay_ms"`
		WindowSegs           uint32  `json:"window_segs"`
		MSS                  uint16  `json:"mss"`
		RTOMillis            uint32  `json:"rto_ms"`
		IPID                 string  `json:"ip_id"`
		PortBase             uint16  `json:"port_base"`
		SrcIP                string  `json:"src_ip"`
		SrcIPCount           uint32  `json:"src_ip_count"`
		DstMAC               string  `json:"dst_mac"`
		DstIP                string  `json:"dst_ip" default:"192.168.110.2"`
		TCPPort              uint16  `json:"tcp_port" default:"5201"`
		Flows                uint16  `json:"flows" default:"4"`
		Bytes                string  `json:"bytes" default:"65536"`
		// Request/response rounds: bytes is then the request size.
		ResponseBytes         string  `json:"response_bytes"`
		Rounds                *uint32 `json:"rounds"`
		Close                 string  `json:"close"`
		ResponseUntilFin      bool    `json:"response_until_fin"`
		ResponseTimeoutMillis uint32  `json:"response_timeout_ms"`
	}]()
	flows := make([]guest.TCPFlow, req.Flows)
	for i := range flows {
		flows[i] = guest.TCPFlow{Bytes: req.Bytes, ResponseBytes: req.ResponseBytes, Rounds: req.Rounds}
	}
	variant := guest.PacketVariant{
		Kind: "tcp_flow", Weight: 1,
		TCPFlow: &guest.TCPFlowVariant{
			Destination: net.JoinHostPort(req.DstIP, strconv.Itoa(int(req.TCPPort))),
			Flows:       flows,
			Connections: req.Connections,
			CPS:         req.CPS, PortReuseDelayMillis: req.PortReuseDelayMillis,
			WindowSegs: req.WindowSegs, MSS: req.MSS, RTOMillis: req.RTOMillis, IPID: req.IPID,
			Close: req.Close, ResponseUntilFin: req.ResponseUntilFin, ResponseTimeoutMillis: req.ResponseTimeoutMillis,
		},
	}
	if req.SrcIP != "" || req.SrcIPCount > 0 || req.DstMAC != "" {
		srcIP := net.ParseIP(req.SrcIP)
		if srcIP == nil {
			guest.Log(3, "tcpflow.go: src_ip must be a valid IP literal when src_ip or src_ip_count is set")
			return -1
		}
		dstIP := net.ParseIP(req.DstIP)
		if dstIP == nil {
			guest.Log(3, "tcpflow.go: dst_ip must be a valid IP literal")
			return -1
		}
		dstMAC, err := net.ParseMAC(req.DstMAC)
		if err != nil || len(dstMAC) != 6 {
			guest.Log(3, "tcpflow.go: dst_mac must be a valid 6-byte MAC address when src_ip or src_ip_count is set")
			return -1
		}
		if len(req.DeviceMacAddr) != 6 {
			guest.Log(3, "tcpflow.go: missing 6-byte device MAC address")
			return -1
		}
		base, srcOff, err := buildTCPBasePacket(req.DeviceMacAddr, dstMAC, srcIP, dstIP, req.TCPPort)
		if err != nil {
			guest.Log(3, "tcpflow.go: "+err.Error())
			return -1
		}
		variant.Base = guest.BasePacket{Data: base, Length: uint16(len(base))}
		if req.SrcIPCount > 1 {
			start := uint64(binary.BigEndian.Uint32(base[srcOff : srcOff+4]))
			end := start + uint64(req.SrcIPCount) - 1
			if end > 0xffffffff {
				guest.Log(3, "tcpflow.go: src_ip_count overflows the 32-bit source IP sweep range")
				return -1
			}
			variant.Params = []guest.VariableParams{{
				ByteStart:   srcOff,
				ByteSize:    4,
				ByteRange:   guest.TemplateRange{Start: start, End: end},
				PatternType: guest.ValuePatternTypeSequential,
			}}
		}
	}
	// Without base_packet, the host resolves the route and neighbor for TCP.
	goshim.PluginGeneratorProcessResponse(guest.GeneratorProcessResponse{
		TemplateType: guest.GeneratorTemplateTypeVariable,
		VariablePacketTemplate: guest.PacketVariantSet{
			Pattern:     guest.VariantSelectionModeMixed,
			TCPPortBase: req.PortBase,
			Variants:    []guest.PacketVariant{variant},
		},
	})
	return 1
}

//go:wasmexport plugin_cleanup
func plugin_cleanup(_, _, _, _ uint32) int32 {
	goshim.PluginGeneratorCleanupResponse(guest.GeneratorCleanupResponse{Success: true})
	return 0
}

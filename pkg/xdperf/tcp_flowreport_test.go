package xdperf

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"github.com/takehaya/xdperf/pkg/guest"
	"go.uber.org/zap"
)

func TestWriteTCPFlowLedger(t *testing.T) {
	flows := []coreelf.BpfTcpFlow{
		{SrcPort: 20000, State: tcpFlowDone, TxPkts: 102, TxData: 100, RxPkts: 104, RxReplies: 2, BytesAcked: 144800},
		{SrcPort: 20001, State: tcpFlowFailed, TxPkts: 7, RxPkts: 0},
		{SrcPort: 20002, State: 42, TxPkts: 3, TxData: 1, TxRtx: 1},
	}
	var buf bytes.Buffer
	if err := writeTCPFlowLedger(&buf, flows, false); err != nil {
		t.Fatal(err)
	}
	want := "flow,src_port,state,tx_pkts,tx_data,tx_rtx,rx_pkts,rx_replies,bytes_acked\n" +
		"0,20000,done,102,100,0,104,2,144800\n" +
		"1,20001,failed,7,0,0,0,0,0\n" +
		"2,20002,42,3,1,1,0,0,0\n"
	if got := buf.String(); got != want {
		t.Fatalf("csv =\n%s\nwant\n%s", got, want)
	}
}

func TestWriteTCPConnectionsLedger(t *testing.T) {
	flows := []coreelf.BpfTcpFlow{{SrcPort: 10000}, {SrcPort: 10001, Started: 1, State: tcpFlowDone}, {SrcPort: 10002, State: tcpFlowSkipped}}
	var buf bytes.Buffer
	if err := writeTCPFlowLedger(&buf, flows, true); err != nil {
		t.Fatal(err)
	}
	want := "flow,src_port,state,tx_pkts,tx_data,tx_rtx,rx_pkts,rx_replies,bytes_acked\n1,10001,done,0,0,0,0,0,0\n"
	if buf.String() != want {
		t.Fatal(buf.String())
	}
}

func TestTCPFlowReportRingbufBPF(t *testing.T) {
	cpu := pinMixedTestCPU(t)
	// 3 ports (65533..65535), 2 slots, 10 attempts -> 7 ringbuf evictions + 3 swept entries = 10 rows.
	resp := mixedResponse()
	resp.VariablePacketTemplate.TCPPortBase = 65533
	base := tcpTestBase(false, 0)
	v := guest.PacketVariant{
		Kind:   "tcp_flow",
		Weight: 1,
		Base:   base,
		TCPFlow: &guest.TCPFlowVariant{
			Flows:                []guest.TCPFlow{{Bytes: "1024"}, {Bytes: "1024"}},
			Connections:          ptrConnections(10),
			PortReuseDelayMillis: 1000,
		},
	}
	resp.VariablePacketTemplate.Variants = []guest.PacketVariant{v}
	reportPath := filepath.Join(t.TempDir(), "flows.csv")
	cfg := mixedConfig()
	cfg.Count = 0
	cfg.TCPFlowReport = reportPath
	spec, err := coreelf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	x := &Xdperf{bpfSpec: spec, cfg: cfg, Device: &net.Interface{MTU: 1500}, cpus: []int{cpu}, Logger: zap.NewNop()}
	if err := x.prepareMixed(resp); err != nil {
		t.Fatal(err)
	}
	if !x.mixed.features.FlowReport {
		t.Fatal("expected FlowReport feature for reused --tcp-flow-report")
	}
	x.bpfobjs = loadMixedTestObjects(t, x.mixed.features)
	target, err := parseTCPBase(base)
	if err != nil {
		t.Fatal(err)
	}
	target.mss = 1024
	if err := x.initTCPMaps(target, base.Data); err != nil {
		t.Fatal(err)
	}
	if err := x.initMixedMaps(); err != nil {
		t.Fatal(err)
	}
	if err := x.updateTCPCfg(func(c *coreelf.BpfTcpCfg) { c.ReuseDelayNs = 1 }); err != nil {
		t.Fatal(err)
	}
	streamer, err := x.startTCPFlowReportStreamer()
	if err != nil {
		t.Fatal(err)
	}

	tx := func() uint32 {
		t.Helper()
		a, _, err := x.bpfobjs.XdpTxTcpMixed.Test(bytes.Repeat([]byte{0xa5}, 2049))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	for slot := uint32(0); slot < 2; slot++ {
		selectMixedTestFlow(t, x.bpfobjs, slot)
		for id := uint64(slot); id < 10; id += 2 {
			if a := tx(); a != 3 {
				t.Fatalf("slot %d attempt %d: action=%d", slot, id, a)
			}
			var idx uint32
			if err := x.bpfobjs.TcpSlotMap.Lookup(slot, &idx); err != nil {
				t.Fatal(err)
			}
			f := lookupExtensionFlow(t, x, idx)
			f.State = tcpFlowDone
			if id == 3 {
				f.State = tcpFlowFailed
			}
			f.BytesAcked = 1000 + id
			f.ClosedNs = 1
			if err := x.bpfobjs.TcpFlowMap.Put(idx, f); err != nil {
				t.Fatal(err)
			}
		}
		if a := tx(); a != 1 {
			t.Fatalf("slot %d retire action=%d", slot, a)
		}
	}
	if err := streamer.finish(x); err != nil {
		t.Fatal(err)
	}
	if streamer.evicted != 7 {
		t.Fatalf("ringbuf_evicted = %d, want 7", streamer.evicted)
	}
	stats, err := x.readTCPStats(make([]coreelf.BpfTcpStats, ebpf.MustPossibleCPU()))
	if err != nil || stats.Started != 10 || stats.PortReuses != 7 || stats.RingbufDrops != 0 {
		t.Fatalf("stats = %+v err=%v", stats, err)
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 11 {
		t.Fatalf("csv rows (including header) = %d, want 11:\n%s", len(recs), string(raw))
	}
	seenIDs := make(map[uint64]string)
	var sumAcked uint64
	for _, row := range recs[1:] {
		id, err := strconv.ParseUint(row[0], 10, 64)
		if err != nil {
			t.Fatalf("invalid flow id %q: %v", row[0], err)
		}
		if _, dup := seenIDs[id]; dup {
			t.Fatalf("duplicate connection id %d in CSV", id)
		}
		seenIDs[id] = row[2]
		acked, err := strconv.ParseUint(row[8], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if acked != 1000+id {
			t.Fatalf("conn %d bytes_acked=%d want=%d", id, acked, 1000+id)
		}
		sumAcked += acked
	}
	if len(seenIDs) != 10 || seenIDs[3] != "failed" || seenIDs[9] != "done" || sumAcked != 10045 {
		t.Fatalf("unexpected CSV summary: seen=%v sumAcked=%d", seenIDs, sumAcked)
	}

	// Verify tcpRunError reports ringbuf drops with non-zero error.
	if err := x.tcpRunError(coreelf.BpfTcpStats{RingbufDrops: 2}); err == nil {
		t.Fatal("tcpRunError ignored RingbufDrops")
	}
}

func TestTCPFlowRecordLayout(t *testing.T) {
	want := tcpFlowRecord{ConnectionID: 1<<40 + 1, TxPkts: 2, TxData: 3, TxRtx: 4, RxPkts: 5, RxReplies: 6,
		BytesAcked: 7, FlowIdx: 0x12345678, SrcPort: 0xabcd, State: 8, TemplateID: 9}
	raw, err := binary.Append(nil, binary.NativeEndian, want)
	if err != nil || len(raw) != 64 || tcpFlowRecordSize != 64 {
		t.Fatalf("record size %d, decoder size %d: %v", len(raw), tcpFlowRecordSize, err)
	}
	if got, err := decodeTCPFlowRecord(raw); err != nil || got != want {
		t.Fatalf("decoded %+v, want %+v: %v", got, want, err)
	}
	if _, err := decodeTCPFlowRecord(raw[:63]); err == nil {
		t.Fatal("accepted a truncated flow record")
	}
}

// tcp_flow_record has no BTF type. Check the bytes emitted by the program
// before CSV formatting discards the flow index and merges the two IDs.
func checkTCPFlowRecords(t *testing.T, rd *ringbuf.Reader) {
	t.Helper()
	if err := rd.Flush(); err != nil {
		t.Fatal(err)
	}
	// Slot 1 wraps from flow 3 to 1. Slot 2 recycles flow 2 twice.
	evicted := map[uint64]uint32{0: 1, 1: 2, 3: 2}
	for range 3 {
		sample, err := rd.Read()
		if err != nil || len(sample.RawSample) != 64 {
			t.Fatalf("expected a 64-byte tcp_flow_record, got %d bytes: %v", len(sample.RawSample), err)
		}
		got, err := decodeTCPFlowRecord(sample.RawSample)
		idx, ok := evicted[got.ConnectionID]
		want := tcpFlowRecord{ConnectionID: got.ConnectionID, TxPkts: 11, TxData: 12, TxRtx: 13, RxPkts: 14, RxReplies: 15,
			BytesAcked: 1<<40 + 16, FlowIdx: idx, SrcPort: 65530 + uint16(idx), State: tcpFlowDone, TemplateID: 1}
		if err != nil || !ok || got != want {
			t.Fatalf("evicted record %+v, want %+v (remaining IDs %v): %v", got, want, evicted, err)
		}
		delete(evicted, got.ConnectionID)
	}
	if n := rd.AvailableBytes(); n != 0 {
		t.Fatalf("unexpected %d bytes after three evictions", n)
	}
}

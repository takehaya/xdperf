package xdperf

import (
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"go.uber.org/zap"
)

var tcpFlowStateNames = map[uint8]string{
	tcpFlowClosed:      "closed",
	tcpFlowSynSent:     "syn_sent",
	tcpFlowEstablished: "established",
	tcpFlowFinWait1:    "fin_wait_1",
	tcpFlowFinWait2:    "fin_wait_2",
	tcpFlowDone:        "done",
	tcpFlowFailed:      "failed",
	tcpFlowSkipped:     "skipped",
}

func tcpFlowStateName(s uint8) string {
	if n, ok := tcpFlowStateNames[s]; ok {
		return n
	}
	return strconv.Itoa(int(s))
}

var tcpFlowReportHeader = []string{
	"flow", "src_port", "state", "tx_pkts", "tx_data", "tx_rtx", "rx_pkts", "rx_replies", "bytes_acked",
}

// tcpFlowRecord mirrors struct tcp_flow_record (64 bytes, zero padding) in src/xdp_tcp.h.
const tcpFlowRecordSize = 64

type tcpFlowRecord struct {
	ConnectionID uint64
	TxPkts       uint64
	TxData       uint64
	TxRtx        uint64
	RxPkts       uint64
	RxReplies    uint64
	BytesAcked   uint64
	FlowIdx      uint32
	SrcPort      uint16
	State        uint8
	TemplateID   uint8
}

func decodeTCPFlowRecord(raw []byte) (tcpFlowRecord, error) {
	if len(raw) < tcpFlowRecordSize {
		return tcpFlowRecord{}, fmt.Errorf("short tcp_flow_record (%d bytes < %d)", len(raw), tcpFlowRecordSize)
	}
	return tcpFlowRecord{
		ConnectionID: binary.NativeEndian.Uint64(raw[0:8]),
		TxPkts:       binary.NativeEndian.Uint64(raw[8:16]),
		TxData:       binary.NativeEndian.Uint64(raw[16:24]),
		TxRtx:        binary.NativeEndian.Uint64(raw[24:32]),
		RxPkts:       binary.NativeEndian.Uint64(raw[32:40]),
		RxReplies:    binary.NativeEndian.Uint64(raw[40:48]),
		BytesAcked:   binary.NativeEndian.Uint64(raw[48:56]),
		FlowIdx:      binary.NativeEndian.Uint32(raw[56:60]),
		SrcPort:      binary.NativeEndian.Uint16(raw[60:62]),
		State:        raw[62],
		TemplateID:   raw[63],
	}, nil
}

func formatTCPFlowID(numGroups int, templateID uint32, connID uint64) string {
	if numGroups <= 1 {
		return strconv.FormatUint(connID, 10)
	}
	return fmt.Sprintf("%d:%d", templateID, connID)
}

func writeTCPFlowCSVRow(cw *csv.Writer, flowLabel string, srcPort uint16, state uint8, txPkts, txData, txRtx, rxPkts, rxReplies, bytesAcked uint64) error {
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	return cw.Write([]string{
		flowLabel, strconv.Itoa(int(srcPort)), tcpFlowStateName(state),
		u(txPkts), u(txData), u(txRtx), u(rxPkts), u(rxReplies), u(bytesAcked),
	})
}

// writeTCPFlowLedger writes one CSV row per flow. tx_pkts + rx_replies is
// every frame the flow put on the wire; tx_data + tx_rtx are its data
// segments (first transmissions and retransmissions).
func writeTCPFlowLedger(w io.Writer, flows []coreelf.BpfTcpFlow, onlyStarted bool) error {
	return writeTCPFlowLedgerFiltered(w, flows, func(coreelf.BpfTcpFlow) bool { return onlyStarted }, nil)
}

func writeTCPFlowLedgerFiltered(w io.Writer, flows []coreelf.BpfTcpFlow, onlyStarted func(coreelf.BpfTcpFlow) bool, flowLabel func(int, coreelf.BpfTcpFlow) string) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(tcpFlowReportHeader); err != nil {
		return err
	}
	for i, f := range flows {
		if onlyStarted(f) && f.Started == 0 {
			continue
		}
		label := strconv.Itoa(i)
		if flowLabel != nil {
			label = flowLabel(i, f)
		}
		if err := writeTCPFlowCSVRow(cw, label, f.SrcPort, f.State, f.TxPkts, f.TxData, f.TxRtx, f.RxPkts, f.RxReplies, f.BytesAcked); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// readTCPFlows reads the first n entries of tcp_flow_map.
func (x *Xdperf) readTCPFlows(n int) ([]coreelf.BpfTcpFlow, error) {
	flows := make([]coreelf.BpfTcpFlow, n)
	for i := range flows {
		k := uint32(i)
		if err := x.bpfobjs.TcpFlowMap.Lookup(&k, &flows[i]); err != nil {
			return nil, fmt.Errorf("tcp_flow_map[%d]: %w", i, err)
		}
	}
	return flows, nil
}

func (x *Xdperf) flowReportOnlyStarted(fl coreelf.BpfTcpFlow) bool {
	if x.mixed != nil && int(fl.TemplateId) < len(x.mixed.groups) {
		return x.mixed.groups[fl.TemplateId].repeat
	}
	return x.mixed.repeat
}

// writeTCPFlowReport writes the per-flow ledger to --tcp-flow-report for runs
// without port reuse (streaming runs use tcpFlowReportStreamer instead).
func (x *Xdperf) writeTCPFlowReport() error {
	if x.cfg.TCPFlowReport == "" {
		return nil
	}
	flows, err := x.readTCPFlows(x.mixed.connections)
	if err != nil {
		return err
	}
	f, err := os.Create(x.cfg.TCPFlowReport)
	if err != nil {
		return fmt.Errorf("failed to create flow report: %w", err)
	}
	var labelFn func(int, coreelf.BpfTcpFlow) string
	if x.mixed.features.Grid2DRX {
		numGroups := len(x.mixed.groups)
		labelFn = func(_ int, fl coreelf.BpfTcpFlow) string {
			return formatTCPFlowID(numGroups, fl.TemplateId, fl.ConnectionId)
		}
	}
	if err := writeTCPFlowLedgerFiltered(f, flows, x.flowReportOnlyStarted, labelFn); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write flow report: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to write flow report: %w", err)
	}
	var tx, data, rtx, rx, replies uint64
	rows := 0
	for _, fl := range flows {
		if x.flowReportOnlyStarted(fl) && fl.Started == 0 {
			continue
		}
		rows++
		tx += fl.TxPkts
		data += fl.TxData
		rtx += fl.TxRtx
		rx += fl.RxPkts
		replies += fl.RxReplies
	}
	x.Logger.Info("tcp flow report written",
		zap.String("path", x.cfg.TCPFlowReport),
		zap.Int("flows", rows),
		zap.Uint64("tx_pkts", tx),
		zap.Uint64("tx_data", data),
		zap.Uint64("tx_rtx", rtx),
		zap.Uint64("rx_pkts", rx),
		zap.Uint64("rx_replies", replies),
	)
	return nil
}

// tcpFlowReportStreamer drains evicted flow ledgers from tcp_flow_rb into the
// CSV report during a port-reusing run, then sweeps remaining entries at stop.
type tcpFlowReportStreamer struct {
	path      string
	file      *os.File
	cw        *csv.Writer
	rd        *ringbuf.Reader
	numGroups int
	done      chan struct{}

	err     error
	evicted int
	tx      uint64
	data    uint64
	rtx     uint64
	rx      uint64
	replies uint64
}

func (x *Xdperf) startTCPFlowReportStreamer() (*tcpFlowReportStreamer, error) {
	if x.cfg.TCPFlowReport == "" || !x.mixed.features.FlowReport {
		return nil, nil
	}
	f, err := os.Create(x.cfg.TCPFlowReport)
	if err != nil {
		return nil, fmt.Errorf("failed to create flow report: %w", err)
	}
	cw := csv.NewWriter(f)
	if err := cw.Write(tcpFlowReportHeader); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("failed to write flow report header: %w", err)
	}
	rd, err := ringbuf.NewReader(x.bpfobjs.TcpFlowRb)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("failed to open tcp_flow_rb reader: %w", err)
	}
	s := &tcpFlowReportStreamer{
		path:      x.cfg.TCPFlowReport,
		file:      f,
		cw:        cw,
		rd:        rd,
		numGroups: len(x.mixed.groups),
		done:      make(chan struct{}),
	}
	go s.run()
	return s, nil
}

func (s *tcpFlowReportStreamer) run() {
	defer close(s.done)
	var sample ringbuf.Record
	for {
		if err := s.rd.ReadInto(&sample); err != nil {
			if errors.Is(err, ringbuf.ErrFlushed) || errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
				return
			}
			s.err = fmt.Errorf("read tcp_flow_rb: %w", err)
			return
		}
		rec, err := decodeTCPFlowRecord(sample.RawSample)
		if err != nil {
			s.err = err
			return
		}
		label := formatTCPFlowID(s.numGroups, uint32(rec.TemplateID), rec.ConnectionID)
		if err := writeTCPFlowCSVRow(s.cw, label, rec.SrcPort, rec.State, rec.TxPkts, rec.TxData, rec.TxRtx, rec.RxPkts, rec.RxReplies, rec.BytesAcked); err != nil {
			s.err = fmt.Errorf("write flow report row: %w", err)
			return
		}
		s.evicted++
		s.tx += rec.TxPkts
		s.data += rec.TxData
		s.rtx += rec.TxRtx
		s.rx += rec.RxPkts
		s.replies += rec.RxReplies
	}
}

func (s *tcpFlowReportStreamer) abort() {
	if s == nil {
		return
	}
	_ = s.rd.Close()
	<-s.done
	_ = s.file.Close()
}

// finish flushes remaining ringbuf records (without discarding tail records),
// sweeps final entries from tcp_flow_map, and flushes/closes the CSV file.
// Caller must stop TX workers and detach RX first.
func (s *tcpFlowReportStreamer) finish(x *Xdperf) error {
	flushRdErr := s.rd.Flush()
	if flushRdErr != nil {
		_ = s.rd.Close()
	}
	<-s.done
	closeRdErr := s.rd.Close()

	var sweepErr error
	rows := s.evicted
	tx, data, rtx, rx, replies := s.tx, s.data, s.rtx, s.rx, s.replies
	if s.err == nil && flushRdErr == nil {
		flows, err := x.readTCPFlows(x.mixed.connections)
		if err != nil {
			sweepErr = err
		} else {
			for _, fl := range flows {
				if x.flowReportOnlyStarted(fl) && fl.Started == 0 {
					continue
				}
				label := formatTCPFlowID(s.numGroups, fl.TemplateId, fl.ConnectionId)
				if err := writeTCPFlowCSVRow(s.cw, label, fl.SrcPort, fl.State, fl.TxPkts, fl.TxData, fl.TxRtx, fl.RxPkts, fl.RxReplies, fl.BytesAcked); err != nil {
					sweepErr = fmt.Errorf("failed to write flow report: %w", err)
					break
				}
				rows++
				tx += fl.TxPkts
				data += fl.TxData
				rtx += fl.TxRtx
				rx += fl.RxPkts
				replies += fl.RxReplies
			}
		}
	}
	s.cw.Flush()
	flushErr := s.cw.Error()
	closeFileErr := s.file.Close()
	if err := errors.Join(s.err, flushRdErr, sweepErr, flushErr, closeFileErr, closeRdErr); err != nil {
		return err
	}
	x.Logger.Info("tcp flow report written",
		zap.String("path", s.path),
		zap.Int("flows", rows),
		zap.Int("ringbuf_evicted", s.evicted),
		zap.Uint64("tx_pkts", tx),
		zap.Uint64("tx_data", data),
		zap.Uint64("tx_rtx", rtx),
		zap.Uint64("rx_pkts", rx),
		zap.Uint64("rx_replies", replies),
	)
	return nil
}

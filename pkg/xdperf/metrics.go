package xdperf

import (
	"context"
	"math"

	"github.com/cilium/ebpf"
	"github.com/takehaya/xdperf/pkg/coreelf"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"
)

// statsTotals is a cumulative snapshot of one BPF stats map summed over CPUs.
type statsTotals struct {
	packets        uint64
	bytes          uint64
	diffErrors     uint64
	checksumErrors uint64
}

// metricsSource supplies the values observed by the OTLP export callback.
// A nil reader disables that group of instruments (e.g. rx is nil in
// client-only mode where the RX map is never updated).
type metricsSource struct {
	tx  func() (statsTotals, error)
	rx  func() (statsTotals, error)
	nic func() (NICStats, error)
}

// registerMetrics wires the BPF stats maps and NIC sysfs counters into
// ObservableCounters on meter. The SDK's PeriodicReader drives collection;
// no extra polling loop is needed, and nothing here is shared with the
// ShowStats display path.
func (x *Xdperf) registerMetrics(meter metric.Meter, ty TrafficType) error {
	src := metricsSource{}
	// The responder has its own map and registers it with the sweeper
	// before attach so closed includes implicit closes.
	if !x.cfg.TCPServer {
		if ty == TrafficTypeTX || ty == TrafficTypeBoth {
			src.tx = x.statsReader(x.bpfobjs.TxStatsMap)
		}
		if ty == TrafficTypeRX || ty == TrafficTypeBoth {
			src.rx = x.statsReader(x.bpfobjs.RxStatsMap)
		}
	}
	src.nic = func() (NICStats, error) {
		txPackets, err := x.readNICCounter("tx_packets")
		if err != nil {
			return NICStats{}, err
		}
		txDropped, err := x.readNICCounter("tx_dropped")
		if err != nil {
			return NICStats{}, err
		}
		return NICStats{TxXdpPackets: txPackets, TxXdpDropped: txDropped}, nil
	}
	return registerMetricsSource(meter, src, x.Logger)
}

func (x *Xdperf) statsReader(statMap *ebpf.Map) func() (statsTotals, error) {
	return func() (statsTotals, error) {
		// Buffer is local to each collection so it never races with the
		// ShowStats ticker; ebpf.Map.Lookup itself is concurrency-safe.
		recs := make([]coreelf.BpfDatarec, ebpf.MustPossibleCPU())
		packets, bytes, diffErrors, checksumErrors, err := sumStats(statMap, recs)
		if err != nil {
			return statsTotals{}, err
		}
		return statsTotals{packets: packets, bytes: bytes, diffErrors: diffErrors, checksumErrors: checksumErrors}, nil
	}
}

func registerMetricsSource(meter metric.Meter, src metricsSource, log *zap.Logger) error {
	if src.tx != nil || src.rx != nil {
		if err := registerPacketMetricsSource(meter, src, log); err != nil {
			return err
		}
	}
	if src.nic != nil {
		return registerNICMetricsSource(meter, src.nic, log)
	}
	return nil
}

func registerPacketMetricsSource(meter metric.Meter, src metricsSource, log *zap.Logger) error {
	packets, err := meter.Int64ObservableCounter("xdperf.packets",
		metric.WithUnit("{packet}"),
		metric.WithDescription("Packets processed by the XDP data plane"))
	if err != nil {
		return err
	}
	bytes, err := meter.Int64ObservableCounter("xdperf.bytes",
		metric.WithUnit("By"),
		metric.WithDescription("Bytes processed by the XDP data plane"))
	if err != nil {
		return err
	}
	errCounter, err := meter.Int64ObservableCounter("xdperf.errors",
		metric.WithUnit("{error}"),
		metric.WithDescription("Packet generation errors in the XDP data plane"))
	if err != nil {
		return err
	}

	transmit := metric.WithAttributes(attribute.String("network.io.direction", "transmit"))
	receive := metric.WithAttributes(attribute.String("network.io.direction", "receive"))
	diffErr := metric.WithAttributes(attribute.String("error.type", "diff"))
	csumErr := metric.WithAttributes(attribute.String("error.type", "checksum"))

	_, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		if src.tx != nil {
			if t, err := src.tx(); err != nil {
				log.Warn("failed to read TX stats for otlp metrics", zap.Error(err))
			} else {
				o.ObserveInt64(packets, clampToInt64(t.packets), transmit)
				o.ObserveInt64(bytes, clampToInt64(t.bytes), transmit)
				o.ObserveInt64(errCounter, clampToInt64(t.diffErrors), diffErr)
				o.ObserveInt64(errCounter, clampToInt64(t.checksumErrors), csumErr)
			}
		}
		if src.rx != nil {
			if r, err := src.rx(); err != nil {
				log.Warn("failed to read RX stats for otlp metrics", zap.Error(err))
			} else {
				o.ObserveInt64(packets, clampToInt64(r.packets), receive)
				o.ObserveInt64(bytes, clampToInt64(r.bytes), receive)
			}
		}
		return nil
	}, packets, bytes, errCounter)
	return err
}

func registerNICMetricsSource(meter metric.Meter, read func() (NICStats, error), log *zap.Logger) error {
	nicPackets, err := meter.Int64ObservableCounter("xdperf.nic.packets",
		metric.WithUnit("{packet}"),
		metric.WithDescription("NIC-level transmitted packets (may include other traffic on the same interface)"))
	if err != nil {
		return err
	}
	nicDropped, err := meter.Int64ObservableCounter("xdperf.nic.dropped",
		metric.WithUnit("{packet}"),
		metric.WithDescription("NIC-level dropped TX packets (may include other traffic on the same interface)"))
	if err != nil {
		return err
	}
	transmit := metric.WithAttributes(attribute.String("network.io.direction", "transmit"))
	_, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		n, err := read()
		if err != nil {
			// Some drivers omit these counters. A zero would look like a reset.
			log.Debug("failed to read NIC stats for otlp metrics", zap.Error(err))
			return nil
		}
		o.ObserveInt64(nicPackets, clampToInt64(n.TxXdpPackets), transmit)
		o.ObserveInt64(nicDropped, clampToInt64(n.TxXdpDropped), transmit)
		return nil
	}, nicPackets, nicDropped)
	return err
}

func (x *Xdperf) registerTCPServerMetrics(sw *tcpServerSweep, respond bool) error {
	read := func() (coreelf.BpfTcpSrvStats, error) {
		return x.readTCPServerStats(make([]coreelf.BpfTcpSrvStats, ebpf.MustPossibleCPU()))
	}
	return registerTCPServerMetricsSource(x.otlpMeter, read, sw, respond, x.Logger)
}

func registerTCPServerMetricsSource(meter metric.Meter, read func() (coreelf.BpfTcpSrvStats, error), sw *tcpServerSweep, respond bool, log *zap.Logger) error {
	connections, err := meter.Int64ObservableCounter("xdperf.tcp_server.connections",
		metric.WithUnit("{event}"), metric.WithDescription("TCP connection accepts and closes"))
	if err != nil {
		return err
	}
	errCounter, err := meter.Int64ObservableCounter("xdperf.tcp_server.errors",
		metric.WithUnit("{error}"), metric.WithDescription("TCP responder drops due to MTU limits or missing timestamps, reply build failures, oversized responses and window-blocked retransmissions"))
	if err != nil {
		return err
	}
	bytes, err := meter.Int64ObservableCounter("xdperf.tcp_server.bytes",
		metric.WithUnit("By"), metric.WithDescription("TCP responder payload bytes excluding retransmissions"))
	if err != nil {
		return err
	}
	instruments := []metric.Observable{connections, errCounter, bytes}
	var responses, retransmits metric.Int64ObservableCounter
	if respond {
		responses, err = meter.Int64ObservableCounter("xdperf.tcp_server.responses",
			metric.WithUnit("{response}"), metric.WithDescription("TCP responses sent excluding retransmissions"))
		if err != nil {
			return err
		}
		retransmits, err = meter.Int64ObservableCounter("xdperf.tcp_server.retransmits",
			metric.WithUnit("{segment}"), metric.WithDescription("Retransmitted TCP response segments"))
		if err != nil {
			return err
		}
		instruments = append(instruments, responses, retransmits)
	}
	accepted := metric.WithAttributes(attribute.String("event", "accepted"))
	closed := metric.WithAttributes(attribute.String("event", "closed"))
	buildErr := metric.WithAttributes(attribute.String("error.type", "build_errors"))
	mtuDrops := metric.WithAttributes(attribute.String("error.type", "mtu_drops"))
	tsMissing := metric.WithAttributes(attribute.String("error.type", "ts_missing"))
	suppressed := metric.WithAttributes(attribute.String("error.type", "resp_wnd_suppressed"))
	tooLarge := metric.WithAttributes(attribute.String("error.type", "resp_too_large"))
	receive := metric.WithAttributes(attribute.String("network.io.direction", "receive"))
	transmit := metric.WithAttributes(attribute.String("network.io.direction", "transmit"))
	_, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		s, err := read()
		if err != nil {
			log.Warn("failed to read TCP server stats for otlp metrics", zap.Error(err))
			return nil
		}
		o.ObserveInt64(connections, clampToInt64(s.Accepted), accepted)
		o.ObserveInt64(connections, clampToInt64(s.Closed+sw.closedImplicit.Load()), closed)
		// SYN-ACKs and bare ACKs use the same reply builder as responses.
		o.ObserveInt64(errCounter, clampToInt64(s.BuildErrors), buildErr)
		o.ObserveInt64(errCounter, clampToInt64(s.MtuDrops), mtuDrops)
		o.ObserveInt64(errCounter, clampToInt64(s.TsMissing), tsMissing)
		o.ObserveInt64(bytes, clampToInt64(s.BytesRcvd), receive)
		if respond {
			o.ObserveInt64(responses, clampToInt64(s.ResponsesSent))
			o.ObserveInt64(retransmits, clampToInt64(s.RespRetransmits))
			o.ObserveInt64(errCounter, clampToInt64(s.RespTooLarge), tooLarge)
			o.ObserveInt64(errCounter, clampToInt64(s.RespWndSuppressed), suppressed)
			o.ObserveInt64(bytes, clampToInt64(s.BytesSent), transmit)
		}
		return nil
	}, instruments...)
	return err
}

// maxObservable is the saturation point for counter observations. The OTel
// API only accepts int64, and the SDK's sum aggregator additionally
// round-trips the value through float64 (atomicCounter.load), where a bare
// MaxInt64 rounds up to 2^63 and wraps to MinInt64. 2^63-1024 is the largest
// integer below MaxInt64 that float64 represents exactly.
const maxObservable = int64(math.MaxInt64) - 1023

// clampToInt64 saturates a uint64 counter at maxObservable so an
// (unrealistically) large counter can never surface as a negative value and
// break the monotonic sum.
func clampToInt64(v uint64) int64 {
	if v >= uint64(maxObservable) {
		return maxObservable
	}
	return int64(v)
}

// Registered after plugin validation selects mixed mode, before RX is attached.
func (x *Xdperf) registerMixedRXMetrics(meter metric.Meter) error {
	return registerMixedRXMetricsSource(meter, x.readMixedRXStats, x.Logger)
}

func registerMixedRXMetricsSource(meter metric.Meter, read func() (mixedRXTotals, error), log *zap.Logger) error {
	counter, err := meter.Int64ObservableCounter("xdperf.mixed.rx", metric.WithUnit("{packet}"),
		metric.WithDescription("Mixed TCP RX diagnostics by reason"))
	if err != nil {
		return err
	}
	_, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		totals, err := read()
		if err != nil {
			log.Warn("failed to read mixed RX stats for otlp metrics", zap.Error(err))
			return nil
		}
		for i, reason := range mixedRXReasons {
			o.ObserveInt64(counter, clampToInt64(totals[i]), metric.WithAttributes(attribute.String("reason", reason)))
		}
		return nil
	}, counter)
	return err
}

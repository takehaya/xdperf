package xdperf

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"strings"
	"testing"

	"github.com/takehaya/xdperf/pkg/coreelf"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/metric/metricdata/metricdatatest"
	"go.uber.org/zap"
)

func collectMetrics(t *testing.T, src metricsSource) metricdata.ScopeMetrics {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	meter := provider.Meter("test")
	if err := registerMetricsSource(meter, src, zap.NewNop()); err != nil {
		t.Fatalf("registerMetricsSource() error = %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(rm.ScopeMetrics) != 1 {
		t.Fatalf("got %d scope metrics, want 1", len(rm.ScopeMetrics))
	}
	return rm.ScopeMetrics[0]
}

func findMetric(t *testing.T, sm metricdata.ScopeMetrics, name string) (metricdata.Metrics, bool) {
	t.Helper()
	for _, m := range sm.Metrics {
		if m.Name == name {
			return m, true
		}
	}
	return metricdata.Metrics{}, false
}

func transmitAttr() attribute.Set {
	return attribute.NewSet(attribute.String("network.io.direction", "transmit"))
}

func receiveAttr() attribute.Set {
	return attribute.NewSet(attribute.String("network.io.direction", "receive"))
}

func TestRegisterMetricsSourceBothMode(t *testing.T) {
	src := metricsSource{
		tx: func() (statsTotals, error) {
			return statsTotals{packets: 1000, bytes: 64000, diffErrors: 3, checksumErrors: 1}, nil
		},
		rx: func() (statsTotals, error) {
			return statsTotals{packets: 900, bytes: 57600}, nil
		},
		nic: func() (NICStats, error) {
			return NICStats{TxXdpPackets: 990, TxXdpDropped: 10}, nil
		},
	}
	sm := collectMetrics(t, src)
	for _, m := range sm.Metrics {
		if strings.HasPrefix(m.Name, "xdperf.tcp_server") {
			t.Errorf("packet mode exported %s", m.Name)
		}
	}

	wantPackets := metricdata.Metrics{
		Name:        "xdperf.packets",
		Unit:        "{packet}",
		Description: "Packets processed by the XDP data plane",
		Data: metricdata.Sum[int64]{
			Temporality: metricdata.CumulativeTemporality,
			IsMonotonic: true,
			DataPoints: []metricdata.DataPoint[int64]{
				{Attributes: transmitAttr(), Value: 1000},
				{Attributes: receiveAttr(), Value: 900},
			},
		},
	}
	got, ok := findMetric(t, sm, "xdperf.packets")
	if !ok {
		t.Fatal("xdperf.packets not found")
	}
	metricdatatest.AssertEqual(t, wantPackets, got, metricdatatest.IgnoreTimestamp())

	wantErrors := metricdata.Metrics{
		Name:        "xdperf.errors",
		Unit:        "{error}",
		Description: "Packet generation errors in the XDP data plane",
		Data: metricdata.Sum[int64]{
			Temporality: metricdata.CumulativeTemporality,
			IsMonotonic: true,
			DataPoints: []metricdata.DataPoint[int64]{
				{Attributes: attribute.NewSet(attribute.String("error.type", "diff")), Value: 3},
				{Attributes: attribute.NewSet(attribute.String("error.type", "checksum")), Value: 1},
			},
		},
	}
	got, ok = findMetric(t, sm, "xdperf.errors")
	if !ok {
		t.Fatal("xdperf.errors not found")
	}
	metricdatatest.AssertEqual(t, wantErrors, got, metricdatatest.IgnoreTimestamp())

	wantNicDropped := metricdata.Metrics{
		Name:        "xdperf.nic.dropped",
		Unit:        "{packet}",
		Description: "NIC-level dropped TX packets (may include other traffic on the same interface)",
		Data: metricdata.Sum[int64]{
			Temporality: metricdata.CumulativeTemporality,
			IsMonotonic: true,
			DataPoints: []metricdata.DataPoint[int64]{
				{Attributes: transmitAttr(), Value: 10},
			},
		},
	}
	got, ok = findMetric(t, sm, "xdperf.nic.dropped")
	if !ok {
		t.Fatal("xdperf.nic.dropped not found")
	}
	metricdatatest.AssertEqual(t, wantNicDropped, got, metricdatatest.IgnoreTimestamp())

	if _, ok := findMetric(t, sm, "xdperf.bytes"); !ok {
		t.Error("xdperf.bytes not found")
	}
	if _, ok := findMetric(t, sm, "xdperf.nic.packets"); !ok {
		t.Error("xdperf.nic.packets not found")
	}
}

func TestRegisterMetricsSourceRXOnly(t *testing.T) {
	src := metricsSource{
		rx: func() (statsTotals, error) {
			return statsTotals{packets: 42, bytes: 2688}, nil
		},
	}
	sm := collectMetrics(t, src)

	got, ok := findMetric(t, sm, "xdperf.packets")
	if !ok {
		t.Fatal("xdperf.packets not found")
	}
	sum, ok := got.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("xdperf.packets data type = %T, want Sum[int64]", got.Data)
	}
	if len(sum.DataPoints) != 1 {
		t.Fatalf("got %d data points, want 1 (receive only)", len(sum.DataPoints))
	}
	if dir, _ := sum.DataPoints[0].Attributes.Value("network.io.direction"); dir.AsString() != "receive" {
		t.Errorf("direction = %q, want receive", dir.AsString())
	}

	// TX-only instruments must have no data points when tx is nil.
	if m, ok := findMetric(t, sm, "xdperf.errors"); ok {
		if sum, ok := m.Data.(metricdata.Sum[int64]); ok && len(sum.DataPoints) > 0 {
			t.Errorf("xdperf.errors has %d data points, want 0 in RX-only mode", len(sum.DataPoints))
		}
	}
}

func TestRegisterMetricsSourceClampsOverflow(t *testing.T) {
	src := metricsSource{
		tx: func() (statsTotals, error) {
			// A counter past the int64 range must saturate, not wrap negative.
			return statsTotals{packets: math.MaxInt64 + 42, bytes: math.MaxUint64}, nil
		},
	}
	sm := collectMetrics(t, src)

	for _, name := range []string{"xdperf.packets", "xdperf.bytes"} {
		m, ok := findMetric(t, sm, name)
		if !ok {
			t.Fatalf("%s not found", name)
		}
		sum := m.Data.(metricdata.Sum[int64])
		if len(sum.DataPoints) != 1 || sum.DataPoints[0].Value != maxObservable {
			t.Errorf("%s = %+v, want single data point saturated at %d", name, sum.DataPoints, maxObservable)
		}
	}
}

func TestRegisterMetricsSourceSkipsFailedReads(t *testing.T) {
	src := metricsSource{
		tx: func() (statsTotals, error) {
			return statsTotals{packets: 10, bytes: 640}, nil
		},
		nic: func() (NICStats, error) {
			return NICStats{}, errors.New("sysfs not available")
		},
	}
	sm := collectMetrics(t, src)

	// TX observations must survive a failing NIC reader.
	got, ok := findMetric(t, sm, "xdperf.packets")
	if !ok {
		t.Fatal("xdperf.packets not found")
	}
	sum := got.Data.(metricdata.Sum[int64])
	if len(sum.DataPoints) != 1 || sum.DataPoints[0].Value != 10 {
		t.Errorf("unexpected xdperf.packets data points: %+v", sum.DataPoints)
	}

	// NIC metrics must not report a bogus zero on read failure.
	if m, ok := findMetric(t, sm, "xdperf.nic.packets"); ok {
		if sum, ok := m.Data.(metricdata.Sum[int64]); ok && len(sum.DataPoints) > 0 {
			t.Errorf("xdperf.nic.packets has %d data points, want 0 on read failure", len(sum.DataPoints))
		}
	}
}

func TestRegisterMetricsTCPServer(t *testing.T) {
	// Inspect registration so missing sysfs counters cannot mask an unused
	// packet instrument or make the test depend on the host's NICs.
	registered := make(map[string]bool)
	provider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewManualReader()),
		sdkmetric.WithView(func(i sdkmetric.Instrument) (sdkmetric.Stream, bool) {
			registered[i.Name] = true
			return sdkmetric.Stream{}, false
		}),
	)
	defer func() { _ = provider.Shutdown(context.Background()) }()
	x := &Xdperf{cfg: Config{TCPServer: true}, Device: &net.Interface{Name: "lo"}, Logger: zap.NewNop()}
	if err := x.registerMetrics(provider.Meter("test"), TrafficTypeRX); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"xdperf.nic.packets": true, "xdperf.nic.dropped": true}
	if !maps.Equal(registered, want) {
		t.Errorf("registered %v, want only %v before responder setup", registered, want)
	}
}

func TestTCPServerMetrics(t *testing.T) {
	for _, tc := range []struct {
		name    string
		respond bool
		fail    bool
	}{
		{"receive", false, false},
		{"respond", true, false},
		{"failed read", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			defer func() { _ = provider.Shutdown(context.Background()) }()
			meter := provider.Meter("test")
			nic := func() (NICStats, error) { return NICStats{TxXdpPackets: 42}, nil }
			if err := registerMetricsSource(meter, metricsSource{nic: nic}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			reads := 0
			read := func() (coreelf.BpfTcpSrvStats, error) {
				reads++
				if tc.fail {
					return coreelf.BpfTcpSrvStats{}, errors.New("unavailable")
				}
				return sumPerCPU([]coreelf.BpfTcpSrvStats{
					{Accepted: 7, Closed: 2, BytesRcvd: 320, ResponsesSent: 5, BytesSent: 1280},
					{Accepted: 3, Closed: 1, BytesRcvd: 128, ResponsesSent: 2, BytesSent: 512,
						MtuDrops: 3, TsMissing: 4, RespWndSuppressed: 5, RespRetransmits: 1, BuildErrors: math.MaxUint64},
				}), nil
			}
			sw := &tcpServerSweep{}
			if err := registerTCPServerMetricsSource(meter, read, sw, tc.respond, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			sw.closedImplicit.Add(2)
			var rm metricdata.ResourceMetrics
			if err := reader.Collect(context.Background(), &rm); err != nil {
				t.Fatal(err)
			}
			if reads != 1 || len(rm.ScopeMetrics) != 1 {
				t.Fatalf("got %d reads and %d scopes, want one of each", reads, len(rm.ScopeMetrics))
			}
			sm := rm.ScopeMetrics[0]
			for _, name := range []string{"xdperf.nic.packets", "xdperf.nic.dropped"} {
				if _, ok := findMetric(t, sm, name); !ok {
					t.Errorf("missing %s", name)
				}
			}
			if tc.fail {
				if len(sm.Metrics) != 2 {
					t.Errorf("failed read should leave only NIC metrics: %+v", sm)
				}
				return
			}
			point := func(key, name string, value int64) metricdata.DataPoint[int64] {
				return metricdata.DataPoint[int64]{Attributes: attribute.NewSet(attribute.String(key, name)), Value: value}
			}
			connections := []metricdata.DataPoint[int64]{point("event", "accepted", 10), point("event", "closed", 5)}
			failures := []metricdata.DataPoint[int64]{point("error.type", "build_errors", maxObservable),
				point("error.type", "mtu_drops", 3), point("error.type", "ts_missing", 4)}
			bytes := []metricdata.DataPoint[int64]{{Attributes: receiveAttr(), Value: 448}}
			checked := 2 // NIC metrics
			check := func(name, unit string, points []metricdata.DataPoint[int64]) {
				t.Helper()
				checked++
				m, ok := findMetric(t, sm, name)
				if !ok || m.Unit != unit {
					t.Fatalf("want %s in %s, got %+v", name, unit, m)
				}
				want := metricdata.Sum[int64]{Temporality: metricdata.CumulativeTemporality, IsMonotonic: true, DataPoints: points}
				metricdatatest.AssertEqual(t, want, m.Data.(metricdata.Sum[int64]), metricdatatest.IgnoreTimestamp())
			}
			if tc.respond {
				check("xdperf.tcp_server.responses", "{response}", []metricdata.DataPoint[int64]{{Value: 7}})
				check("xdperf.tcp_server.retransmits", "{segment}", []metricdata.DataPoint[int64]{{Value: 1}})
				failures = append(failures, point("error.type", "resp_too_large", 0), point("error.type", "resp_wnd_suppressed", 5))
				bytes = append(bytes, metricdata.DataPoint[int64]{Attributes: transmitAttr(), Value: 1792})
			}
			check("xdperf.tcp_server.connections", "{event}", connections)
			check("xdperf.tcp_server.errors", "{error}", failures)
			check("xdperf.tcp_server.bytes", "By", bytes)
			if len(sm.Metrics) != checked {
				t.Errorf("unexpected extra metrics: %+v", sm.Metrics)
			}
		})
	}
}

func TestMixedRXMetrics(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			defer func() { _ = provider.Shutdown(context.Background()) }()
			if err := registerMixedRXMetricsSource(provider.Meter("test"), func() (mixedRXTotals, error) {
				if fail {
					return mixedRXTotals{}, errors.New("unavailable")
				}
				return mixedRXTotals{1, 2, 3, 4, 5, math.MaxUint64}, nil
			}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			var rm metricdata.ResourceMetrics
			if err := reader.Collect(context.Background(), &rm); err != nil {
				t.Fatal(err)
			}
			if fail {
				if len(rm.ScopeMetrics) != 0 {
					t.Fatalf("failed reads exported values: %+v", rm)
				}
				return
			}
			m, ok := findMetric(t, rm.ScopeMetrics[0], "xdperf.mixed.rx")
			if !ok {
				t.Fatal("mixed RX metric missing")
			}
			sum := m.Data.(metricdata.Sum[int64])
			if !sum.IsMonotonic || sum.Temporality != metricdata.CumulativeTemporality || len(sum.DataPoints) != 6 {
				t.Fatalf("unexpected sum: %+v", sum)
			}
			for _, p := range sum.DataPoints {
				reason, _ := p.Attributes.Value("reason")
				found := false
				for i, name := range mixedRXReasons {
					if reason.AsString() == name {
						found = true
						want := int64(i + 1)
						if i == 5 {
							want = maxObservable
						}
						if p.Value != want {
							t.Errorf("%s=%d want=%d", name, p.Value, want)
						}
					}
				}
				if !found {
					t.Errorf("unknown reason: %s", reason.AsString())
				}
			}
		})
	}
}

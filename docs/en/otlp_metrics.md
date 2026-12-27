# OTLP metrics guide

XDPerf can push its statistics during a run (packets, bytes and errors sent and received, and NIC counters) to an OpenTelemetry Collector over OTLP/gRPC. Use it when you want to keep benchmark results as time series in a backend such as Prometheus + Grafana.

For the flag reference, see [docs/cli.md](../cli.md#--otlp-endpoint----otlp-interval----otlp-insecure----otlp-attributes).

## Enabling it

It is enabled only when `--otlp-endpoint` is given. Without it, the OTel SDK is not initialized at all, and XDPerf behaves as before. It works in both client (send) and server (receive) modes.

| Flag | Default | Description |
|--------|-----------|------|
| `--otlp-endpoint` | (disabled) | OTLP gRPC endpoint `host:port` (for example `localhost:4317`) |
| `--otlp-interval` | `10s` | Export interval |
| `--otlp-insecure` | `false` | Connect without TLS (plaintext gRPC) |
| `--otlp-attributes` | - | Extra resource attributes `key=value,key=value` |

```shell
# sender: push to the local Collector every 10 seconds
sudo xdperf run --device eth0 --count 1m \
    --otlp-endpoint localhost:4317 --otlp-insecure

# works the same way on the receiver (server mode)
sudo xdperf run --device eth0 --send=false --recv \
    --otlp-endpoint localhost:4317 --otlp-insecure

# tag a benchmark run so that you can filter on it in Grafana later
sudo xdperf run --device eth0 --duration 60s --pps 1m \
    --otlp-endpoint collector.example.com:4317 \
    --otlp-attributes test.run.id=run42,site=lab1
```

## Metrics

All metrics are cumulative monotonic sums. Rates (pps / bps) are computed on the backend, for example with `rate()` in PromQL.

| Metric | Unit | Attributes | Source |
|-----------|------|------|--------|
| `xdperf.packets` | `{packet}` | `network.io.direction` = `transmit` / `receive` | eBPF TX/RX statistics maps |
| `xdperf.bytes` | `By` | Same as above | Same as above |
| `xdperf.errors` | `{error}` | `error.type` = `diff` / `checksum` | eBPF TX statistics map |
| `xdperf.mixed.rx` | `{packet}` | `reason` = `parse_failed` / `port_outside` / `tuple_mismatch` / `neighbor` / `other` / `invalid_tcp` | Mixed RX diagnostic map. Registered only after mixed mode is selected |
| `xdperf.tcp_server.connections` | `{event}` | `event` = `accepted` / `closed` | Number of times the TCP responder established a connection and closed one |
| `xdperf.tcp_server.errors` | `{error}` | `error.type` = `build_errors` / `mtu_drops` / `ts_missing` / `resp_too_large` / `resp_wnd_suppressed` | Records separately the failures to build replies (SYN-ACK and ACK included), SYNs dropped because the MTU leaves too little room, and missing TSopt after negotiation. With `--tcp-respond`, also records responses that exceed the peer's MSS or the device MTU, and the number of retransmissions skipped because the peer's receive window was small |
| `xdperf.tcp_server.responses` | `{response}` | None | Only with `--tcp-respond`. Number of responses, not counting retransmissions |
| `xdperf.tcp_server.retransmits` | `{segment}` | None | Only with `--tcp-respond`. Number of retransmitted response segments (`resp_retransmits`) |
| `xdperf.tcp_server.bytes` | `By` | `network.io.direction` = `receive` / `transmit` | Bytes of TCP payload received (`bytes`), and bytes of responses with `--tcp-respond` (`response_bytes`) |
| `xdperf.nic.packets` | `{packet}` | `network.io.direction` = `transmit` | `/sys/class/net/<dev>/statistics/tx_packets` |
| `xdperf.nic.dropped` | `{packet}` | Same as above | `/sys/class/net/<dev>/statistics/tx_dropped` |

`xdperf.packets`, `xdperf.bytes` and `xdperf.errors` read the packet-side maps and do not include the frames TCP sends or the bytes it gets ACKed.
For the mixed RX reasons, see the [diagnostics table in the TCP guide](tcp_stream.md#rx-diagnostics-in-mixed-mode).
Normal replies are not counted in the diagnostic counters, and these values alone do not show that a test flow lost packets.

Only with `--tcp-server`, XDPerf sums `tcp_srv_stats_map` over all CPUs and exports `xdperf.tcp_server.*`.
Summing the values over `event` gives the number of connections established plus the number closed. A connection that is established and then closed adds 2 to the sum.
As in the JSON written at exit, `closed` includes the `LAST_ACK` and `FIN_WAIT` connections that the sweeper collected (`closed_implicit`).
Retransmitted responses are counted in `xdperf.tcp_server.retransmits` and are not added to the response count or the bytes sent.
In this mode XDPerf still exports the NIC metrics, but not the packet-side `xdperf.packets`, `xdperf.bytes` and `xdperf.errors`.

Note that the NIC metrics also include other traffic on the same interface, the same limitation as `--show-nic-stats`.

Resource attributes: `service.name=xdperf`, `service.version`, `host.name`, `network.interface.name`, `xdperf.mode` (`client` / `server` / `both`), and whatever you pass with `--otlp-attributes`.

## Design points

- XDPerf sends cumulative counters. The statistics in the eBPF maps are not reset while the process is alive, so XDPerf sends them as cumulative sums without computing deltas. It does not need to keep the previous values, and no values are lost.
- The export is independent of the display. It runs apart from the per-second stdout display (`ShowStats`): the PeriodicReader of the OTel SDK calls the callbacks every `--otlp-interval`, and the callbacks read the BPF maps. The display is not affected.
- The export does not block traffic generation. The gRPC connection is set up lazily (lazy dial), so sending starts even if the Collector is down at startup. A failed export only logs a warning and retries on the next cycle. Repeats of the same error are demoted to Debug so that they do not fill the log.
- The final values are flushed at exit. Shutdown always sends the last cumulative values before the process ends. The flush has a 5-second timeout, so exit does not hang when the Collector cannot be reached. Even a short benchmark leaves its final counts in the backend.

## Checking that it works (debug exporter)

You can check it with a Collector in Docker that only writes what it receives to its log.

```yaml
# otelcol.yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [debug]
```

```shell
docker run --rm --network host \
    -v $(pwd)/otelcol.yaml:/etc/otelcol/config.yaml \
    otel/opentelemetry-collector:latest
```

Run `xdperf run` with `--otlp-endpoint localhost:4317 --otlp-insecure`, and the Collector log shows `xdperf.packets` and the other metrics.

## Sending to Prometheus + Grafana

If you add the prometheus exporter to the Collector, Prometheus can scrape it.

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  prometheus:
    endpoint: 0.0.0.0:8889
    # expand the resource attributes (xdperf.mode and the contents of --otlp-attributes)
    # into metric labels. If this stays disabled, they go into target_info,
    # and you cannot filter on them as labels
    resource_to_telemetry_conversion:
      enabled: true
service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [prometheus]
```

Metric names are converted to the Prometheus convention (`xdperf.packets` → `xdperf_packets_total` and so on). PromQL examples:

```promql
# TX pps
rate(xdperf_packets_total{network_io_direction="transmit"}[30s])

# TX bps
rate(xdperf_bytes_total{network_io_direction="transmit"}[30s]) * 8

# diff/checksum errors
increase(xdperf_errors_total[1m])

# one benchmark run only (when it was started with --otlp-attributes test.run.id=run42)
rate(xdperf_packets_total{test_run_id="run42"}[30s])
```

## Pitfall: use a separate path in veth / netns setups

The XDPerf receiver (`xdp_rx`) counts the IPv4/IPv6 packets that arrive and then returns XDP_DROP, unless it runs as an echo server. So no TCP at all gets through an interface where a receiving XDPerf is attached, and the metrics do not reach the Collector through it either.

In a local veth + netns setup, if you want to push from the sender netns to a Collector in the root netns or elsewhere, set up a management veth separate from the measurement veth.

```
netns: xdperf-tx                      root netns
┌────────────────────┐               ┌──────────────────────────┐
│ xdp-tx (test) ─────┼── veth ───────┼─ xdp-rx (xdperf recv,    │
│   192.168.100.1    │               │   IPv4/v6 → XDP_DROP)    │
│                    │               │                          │
│ mgmt-tx (mgmt) ────┼── veth ───────┼─ mgmt-rx                 │
│   192.168.200.1    │               │   192.168.200.2          │
└────────────────────┘               │  otel collector :4317    │
                                     └──────────────────────────┘
```

On the sender, give the address on the management path, as in `--otlp-endpoint 192.168.200.2:4317`. The same applies to measurements on physical NICs: make sure the Collector can be reached through a management interface separate from the one under test.

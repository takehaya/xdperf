# XDPerf documentation outline

<!--
This outline has the same parts, chapters and entries, in the same order, as
docs/OUTLINE.md: the n-th entry here is the English page of the n-th entry
there. Both entries must give the same path once docs/ja/ or docs/en/ is
removed, such as docs/ja/tips.md and docs/en/tips.md; the build checks this.
An entry may name a file that does not exist yet; the site then shows a page
that links to the Japanese page.
-->

[Introduction](docs/en/README.md)

## Part 1: Usage

- [CLI options reference](docs/cli.md) | Options of `run`, `probe` and `check`, environment variables, send and receive modes
- [TCP stream transmission](docs/en/tcp_stream.md) | Open TCP connections from XDP with `tcpflow.go`, the XDP responder, repeated connections and request/response exchanges
- [Mixing packets and TCP flows](docs/en/mixed_variants.md) | The `mixed.go` sample, writing the SDK response, TCP templates, tunnels and end conditions
- [OTLP metrics](docs/en/otlp_metrics.md) | Sending statistics to an OpenTelemetry Collector, the metrics, and a Prometheus and Grafana pipeline | see: docs/cli.md
- [Measuring departure times](docs/en/tx_schedule_measurement.md) | What to expect and measure, choosing a method, `bench_pacing.sh` on two hosts, checking your own schedule, ConnectX-7 results
- [Troubleshooting and performance tuning](docs/en/tips.md) | Why packets are not sent, tuning on virtio-net and ice, NUMA, XDP attach modes, multi-queue veth

## Part 2: Design

- [Layout of the eBPF/XDP programs](docs/en/src_architecture.md) | Files under `src/`, Diff-based packet generation, BPF maps and verifier workarounds
- [XDP TCP stream mode](docs/en/design_xdp_tcp.md) | The TCP state machine, TX and RX programs, the XDP responder and review fixes
- [Mixed packet and TCP variants](docs/en/design_mixed_variants.md) | JSON compatibility, BPF TX and RX layout, statistics and the flow ledger
- [TCP flow templates and encapsulation](docs/en/design_tcp_flow_template.md) | Field ownership, the patch table, matching replies, and measurements of each stage
- [Faster mixed-mode startup](docs/en/design_mixed_startup.md) | Shortening startup, the regressions the measurements found and their fixes, final results
- [Go definitions generated from shared C headers](docs/en/design_c_to_go_shared_defs.md) | Generating types from BTF, checking layouts, and the VXLAN plugin
- [Departure-time scheduling](docs/en/design_tx_schedule.md) | The gap table, splitting it across workers, renewing `BPF_PROG_RUN` calls, and stalls when the XDP dispatcher is rewritten

## Part 3: Benchmarks

### 1. Physical NICs and virtual devices

- [One-way and round-trip throughput on 100G NICs](docs/en/benchmark_realnic.md) | Sweeps of sender cores and frame sizes, how to reproduce them, and a rerun on kernel 7.2
- [ConnectX-7 400G results (M3)](docs/en/benchmarks/m3-realnic/README.md) | UDP, TCP and CPS results and known limits
- [veth and netkit transmission benchmarks](docs/en/benchmarks/netkit-and-veth-io/README.md) | Eight ways to send packets compared, veth against netkit, and recommended test topologies

### 2. Measurement data for the design notes

- [Mixed-mode startup time](docs/en/benchmarks/mixed-startup/README.md) | Aggregates and the check script behind the startup comparison
- [TCP without the optional features](docs/en/benchmarks/tcp-flow-payload/README.md) | Existing paths compared before and after stage 4
- [Tunnel parsing on receive](docs/en/benchmarks/tcp-rx-tunnels/README.md) | Performance and function checks of the receive tunnel parsing added in stage 3
- [Stage 6 checks with the Cilium Datapath Plugin](docs/en/benchmarks/stage6-cilium/README.md) | The shared VXLAN definitions checked against an external observer

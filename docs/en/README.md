<div class="docs-home">
<div class="docs-hero">

<img src="../website/logo.png" width="240" alt="">

# XDPerf <span>documentation</span>

XDPerf is a network traffic generator that sends packets from XDP (eXpress Data Path), without DPDK.
WebAssembly plugins describe the traffic, from plain UDP to tunnels and real TCP connections, and XDPerf runs as a single Go binary.

[Install](#install)
[CLI reference](../cli.md)

</div>

## Where to start

<div class="guide-grid">

- <i class="fa fa-exchange" aria-hidden="true"></i> [Send TCP streams](tcp_stream.md)\
  Open TCP connections from XDP with `tcpflow.go` and answer them with the XDP responder.
- <i class="fa fa-random" aria-hidden="true"></i> [Mix packets and TCP flows](mixed_variants.md)\
  Send UDP packets and TCP flows in one run with `mixed.go`.
- <i class="fa fa-line-chart" aria-hidden="true"></i> [Export metrics over OTLP](otlp_metrics.md)\
  Push TX and RX statistics to an OpenTelemetry Collector during a run.
- <i class="fa fa-tachometer" aria-hidden="true"></i> [Measure performance on real NICs](benchmark_realnic.md)\
  One-way and round-trip throughput measured on 100G NICs, and the steps to repeat the measurement.

</div>
</div>

## Install

Install `jq` first. The script installs the latest release, or the version given with `--version`, into `/usr/local/bin`, and the plugins into `/usr/local/share/xdperf/plugins`.

```shell
# latest release
curl -fsSL https://raw.githubusercontent.com/takehaya/xdperf/main/scripts/install_xdperf.sh | sudo bash

# a specific version
curl -fsSL https://raw.githubusercontent.com/takehaya/xdperf/main/scripts/install_xdperf.sh | sudo bash -s -- --version vX.Y.Z
```

Replace `vX.Y.Z` with a version from the [releases page](https://github.com/takehaya/xdperf/releases).

To build from source, see [For Developers](../../README.md#for-developers) in the repository README.

## Commands

| Command | Description |
|---------|-------------|
| `run` | Run the traffic generator (send or receive mode) |
| `probe` | Probe XDP capabilities of a network device |

```shell
# Check that the device supports XDP
sudo xdperf probe --device eth0

# Send 10,000 packets with the default plugin, simpleudp.tinygo
sudo xdperf run --device eth0 --count 10k

# Send for 30 seconds at 100k pps with 4 threads
sudo xdperf run --device eth0 --duration 30s --pps 100k --parallelism 4

# Receive only
sudo xdperf run --device eth0 --send=false --recv
```

The [CLI reference](../cli.md) lists every option.
To write a plugin, see the [plugin development guide](../../plugins/README.md).

<div class="docs-home">

## Guides

### Usage

- [CLI options reference](../cli.md)
- [TCP stream transmission](tcp_stream.md)
- [Mixing packets and TCP flows](mixed_variants.md)
- [OTLP metrics](otlp_metrics.md)
- [Measuring departure times](tx_schedule_measurement.md)
- [Troubleshooting and performance tuning](tips.md)

### Design

- [Layout of the eBPF/XDP programs](src_architecture.md)
- [XDP TCP stream mode](design_xdp_tcp.md)
- [Mixed packet and TCP variants](design_mixed_variants.md)
- [TCP flow templates and encapsulation](design_tcp_flow_template.md)
- [Faster mixed-mode startup](design_mixed_startup.md)
- [Go definitions generated from shared C headers](design_c_to_go_shared_defs.md)
- [Departure-time scheduling](design_tx_schedule.md)

### Benchmarks

- [One-way and round-trip throughput on 100G NICs](benchmark_realnic.md)
- [ConnectX-7 400G results (M3)](benchmarks/m3-realnic/README.md)
- [veth and netkit transmission benchmarks](benchmarks/netkit-and-veth-io/README.md)

### Measurement data for the design notes

- [Mixed-mode startup time](benchmarks/mixed-startup/README.md)
- [TCP without the optional features](benchmarks/tcp-flow-payload/README.md)
- [Tunnel parsing on receive](benchmarks/tcp-rx-tunnels/README.md)
- [Stage 6 checks with the Cilium Datapath Plugin](benchmarks/stage6-cilium/README.md)

</div>

[日本語のドキュメント](../ja/README.md)

<div class="docs-home">
<div class="docs-hero">

<img src="../website/logo.png" width="240" alt="">

# xdperf <span>documentation</span>

xdperf is a network traffic generator that sends packets from XDP (eXpress Data Path), without DPDK.
WebAssembly plugins describe the traffic, from plain UDP to tunnels and real TCP connections, and xdperf runs as a single Go binary.

[Install](#install)
[CLI reference](../cli.md)

</div>

## Where to start

<div class="guide-grid">

- <i class="fa fa-exchange" aria-hidden="true"></i> [Send TCP streams](../ja/tcp_stream.md)\
  Open TCP connections from XDP with `tcpflow.go` and answer them with the XDP responder (in Japanese).
- <i class="fa fa-random" aria-hidden="true"></i> [Mix packets and TCP flows](../ja/mixed_variants.md)\
  Send UDP packets and TCP flows in one run with `mixed.go` (in Japanese).
- <i class="fa fa-line-chart" aria-hidden="true"></i> [Export metrics over OTLP](../cli.md#--otlp-endpoint----otlp-interval----otlp-insecure----otlp-attributes)\
  Push TX and RX statistics to an OpenTelemetry Collector during a run.
- <i class="fa fa-tachometer" aria-hidden="true"></i> [Compare veth and netkit](benchmarks/netkit-and-veth-io/README.md)\
  See how xdperf compares with seven other ways to send packets, and which test topology to use.

</div>
</div>

Most guides are written in Japanese.
A page without an English version links to the Japanese page.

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
- [TCP stream transmission](../ja/tcp_stream.md) (Japanese)
- [Mixing packets and TCP flows](../ja/mixed_variants.md) (Japanese)
- [OTLP metrics](../ja/otlp_metrics.md) (Japanese)
- [Troubleshooting and performance tuning](../ja/tips.md) (Japanese)

### Design

- [Layout of the eBPF/XDP programs](../ja/src_architecture.md) (Japanese)
- [XDP TCP stream mode](../ja/design_xdp_tcp.md) (Japanese)
- [Mixed packet and TCP variants](../ja/design_mixed_variants.md) (Japanese)
- [TCP flow templates and encapsulation](../ja/design_tcp_flow_template.md) (Japanese)
- [Faster mixed-mode startup](../ja/design_mixed_startup.md) (Japanese)
- [Go definitions generated from shared C headers](../ja/design_c_to_go_shared_defs.md) (Japanese)

### Benchmarks

- [One-way and round-trip throughput on 100G NICs](../ja/benchmark_realnic.md) (Japanese)
- [ConnectX-7 400G results (M3)](../ja/benchmarks/m3-realnic/README.md) (Japanese)
- [veth and netkit transmission benchmarks](benchmarks/netkit-and-veth-io/README.md)

### Measurement data for the design notes

- [Mixed-mode startup time](../ja/benchmarks/mixed-startup/README.md) (Japanese)
- [TCP without the optional features](../ja/benchmarks/tcp-flow-payload/README.md) (Japanese)
- [Tunnel parsing on receive](../ja/benchmarks/tcp-rx-tunnels/README.md) (Japanese)
- [Stage 6 checks with the Cilium Datapath Plugin](../ja/benchmarks/stage6-cilium/README.md) (Japanese)

</div>

[日本語のドキュメント](../ja/README.md)

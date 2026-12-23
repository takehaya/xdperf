# xdperf WASM Plugin Quick Guide

This guide explains how to develop plugins based on `simpleudp.tinygo`.

## Overview
The host (xdperf) loads WASM modules and calls the following function handlers to obtain packet data.
By implementing a plugin, users can create custom packet generators.

## Required Exports
```go
//go:wasmexport plugin_init
func plugin_init(inputPtr, inputLen, outputPtr, outputMaxLen uint32) int32 { ... }

//go:wasmexport plugin_process
func plugin_process(inputPtr, inputLen, outputPtr, outputMaxLen uint32) int32 { ... }

//go:wasmexport plugin_cleanup
func plugin_cleanup(inputPtr, inputLen, outputPtr, outputMaxLen uint32) int32 { ... }
```

The `plugin_process` function is where packet generation happens.
TinyGo and C plugins use input/output buffers in WASM memory and export
`malloc`/`free` as well. Standard Go plugins use
[`pkg/guest/goshim`](../pkg/guest/goshim/) host imports to exchange the same
JSON requests and responses; the four export arguments are unused in that adapter.
A response is limited to 32 MiB in either ABI.

## Directory Structure Example
```
plugins/simpleudp.tinygo/
  main.go      // Exports + logic
  config.go    // Request/Response definitions
  packet.go    // Packet generation
  go.mod       // Standalone module
```

## Key Types
See [pkg/guest/surface.go](https://github.com/takehaya/xdperf/tree/main/pkg/guest/surface.go) for the types that plugins should return.

`PacketVariant.kind` is omitted or `packet` for the packet engine, or `tcp_flow`
for stateful TCP. A set containing TCP must use `pattern: "mixed"`; packet
variants are optional. Weights allocate TX iterations, not bytes or
completed connections. TCP variants accept an optional `base_packet`,
`tcp_flow.encapsulation`, `timestamps`, `payload_pattern`, and restricted
per-flow `variable_params`; see the [mixed guide](../docs/ja/mixed_variants.md).
The host-provided `count` is the TX worker frame limit (0 means unspecified), not a template count.
Mixed packet/TCP runs stop at this limit or earlier when all TCP flows complete.
Finite TCP-only sets can omit both count and duration; TCP-only duration needs no PPS.
Packet variants still require count or duration, and duration requires PPS.
The removed standalone TCP scenario API is not accepted.

For multiple `VariableParams` (`variable_params`) with `pattern_type: "sequential"` in the same packet variant, every generated Diff entry advances all values by one together (zip).
Each value starts at `byte_range.start`, includes `byte_range.end`, and wraps independently to its start.
The generated sequence's period is the least common multiple of the range sizes (`end - start + 1`); this does not enumerate a Cartesian product.
Parameter `pattern_type` is separate from the variant selection `pattern` (`sequential` / `mixed`).
For example, VNI 1–2 and inner port 1000–1001 produce `(1, 1000) → (2, 1001) → (1, 1000) → …`, with period 2; `(1, 1001)` and `(2, 1000)` never appear.
For a Cartesian product, the plugin can create one variant per value of one parameter, keep that value fixed, and sweep only the other parameter sequentially (at most 16 variants per set).

Go VXLAN layout definitions and codecs are generated from the
[C shared header](vxlan.c/vxlan_shared.h) into
[`guest/packetdefs/vxlan`](../pkg/guest/packetdefs/vxlan/).
Use `make packetdefs-gen` to regenerate and `make packetdefs-check` to detect
drift with LLVM 22. Normal plugin builds use the committed generated files.

## Departure times

By default packets leave at `--pps` or at maximum speed. A plugin that returns
only packets can also set when they leave, through the top-level `schedule`:

```json
{"template_type": "variable", "variable_packet_template": {}, "schedule": {"gaps_ns": [1000, 1000, 500000]}}
```

`gaps_ns[i]` is the time from packet `i` to packet `i+1`, across all workers. The
list repeats and holds 1 to 131072 entries of at most one hour each. A new
pattern is a new list; the XDP program does not change. The Go SDK builds common
ones: `guest.ConstantSchedule`, `guest.BurstSchedule` and `guest.PoissonSchedule`.

- **Falling behind:** `late_policy: "catch_up"` (default) keeps the original times, so overdue packets leave back to back and the average rate holds. `"shift"` moves the rest of the schedule later instead of bursting. Each worker shifts only its own share: after a stall that delays all workers, they restart at about the same time and can release their packets together. `shift` therefore keeps the intended spacing only with one worker (`--parallelism 1`).
- **Pairing gaps with packets:** the list and the packet pool cycle independently. For a trace replay, use one worker and make both the same length.
- **Limits:** a schedule cannot be combined with `--pps`, `--duration` or TCP flow variants.

`guest.ScheduleConfig` is a ready-made setting for these patterns. `simpleudp.go` accepts it as `schedule`:

```shell
# 32 packets 1 us apart, then 500 us idle
sudo xdperf run --device eth0 --plugin simpleudp.go --count 1m \
    --cfg '{"schedule": {"pattern": "burst", "burst_size": 32, "gap_ns": 1000, "idle_ns": 500000}}'

# Poisson arrivals, 100 kpps on average
sudo xdperf run --device eth0 --plugin simpleudp.go --count 1m \
    --cfg '{"schedule": {"pattern": "poisson", "pps": 100000, "seed": 1}}'
```

`pattern` is `constant` (`gap_ns`), `burst`, `poisson` (`pps`, `seed`, `length`) or `gaps` (`gaps_ns`).

## Host Imports
Several utility functions are exported from the host and can be used as an SDK.
Functions defined in `pkg/guest/api.go` can be called from plugins.

## Build (TinyGo)
```bash
cd plugins/simpleudp.tinygo
tinygo build -scheduler=none -target=wasip1 -buildmode=c-shared -o ../../out/bin/simpleudp.tinygo.wasm .
```
Key flags: `-target=wasip1` / `-buildmode=c-shared` / `-scheduler=none`.

## Build (Go)
```bash
cd plugins/simpleudp.go
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o ../../out/bin/simpleudp.go.wasm .
```
Key flags: `GOOS=wasip1` / `GOARCH=wasm` / `-buildmode=c-shared`.

## Using Makefile

From the project root:
```bash
# Build Go, TinyGo, and available C plugins
make build-plugins

# Build a specific plugin
make simpleudp.tinygo  # TinyGo version
make simpleudp.go      # Go version
```

## Examples

For implementation details including memory helpers and packet generation, see the sample plugins:
- [simpleudp.tinygo](./simpleudp.tinygo/) - TinyGo-based plugin
- [simpleudp.go](./simpleudp.go/) - Go-based plugin
- [imixudp.go](./imixudp.go/) - Weighted IMIX traffic via multiple variants
- [gtpv1u.go](./gtpv1u.go/) - GTPv1-U (5G/4G) tunneled traffic with PSC/QFI support
- [vxlan.go](./vxlan.go/) - VXLAN (RFC 7348) tunneled traffic with VNI sweep and an inner Ethernet frame
- [tcpflow.go](./tcpflow.go/README.md) - Minimal TCP-only flows with host route resolution
- [tcpudp.go](./tcpudp.go/README.md) - Minimal weighted UDP packet and TCP flow example
- [mixed.go](./mixed.go/README.md) - Weighted packet and TCP flow variants, with optional TCP templates and tunnels
- [vxlan.c](./vxlan.c/README.md) - Freestanding C VXLAN generator; needs clang and wasm-ld
- [srv6.go](./srv6.go/) - SRv6 (RFC 8754) tunneled traffic with L3VPN/L2VPN/IPv6 modes, segment list, flow-label and SRH-tag sweeps

## simpleudp Plugin Configuration

The `simpleudp` plugin accepts the following configuration parameters via `--plugin-config` or `--plugin-config-path`:

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `src_ip` | string | `192.168.1.1` | Source IP address |
| `dst_ip` | string | `192.168.1.2` | Destination IP address |
| `src_port` | uint16 | `1234` | Source port |
| `dst_port` | uint16 | `5678` | Destination port |
| `payload_size` | int | `1024` | UDP payload size in bytes |
| `vlan_id` | uint16 | `0` | Outer 802.1Q VLAN ID 1-4094; `0` = no VLAN tag |
| `vlan_pcp` | uint8 | `0` | Outer VLAN priority (PCP), only used when `vlan_id` > 0 |

**Example:**
```shell
sudo xdperf run --device eth0 --count 1m \
    --cfg '{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 9999, "payload_size": 512}'
```

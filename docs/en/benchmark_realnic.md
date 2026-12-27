# 100G NIC benchmark: one-way and round-trip XDP throughput

XDPerf was measured on physical 100G NICs.
Both sending and receiving use XDPerf (XDP); DPDK is not used.
Besides one-way throughput, the measurements cover round-trip throughput, which combines Both Mode (`--send --recv`) with an echo on the peer (`--swap-resp`).

See also the [M3 results (ConnectX-7 400G)](benchmarks/m3-realnic/README.md) from a different environment, and the [comparison of eight packet transmit mechanisms on `veth` and the `veth` vs `netkit` measurements (single host, 100GbE, 400GbE)](benchmarks/netkit-and-veth-io/README.md).

## Setup

```mermaid
flowchart LR
    subgraph H1["Sender/Both host (Ubuntu 24.04 / kernel 6.15)"]
        s["XDPerf<br/>one-way: send<br/>round trip: Both Mode (send+recv)"]
        n1["enp138s0f0np0<br/>Intel E810-C 100G (ice)"]
        s --- n1
    end
    subgraph H2["Peer host ocxma-trex (Ubuntu 22.04 / kernel 6.8)"]
        n2["enp138s0f0np0<br/>Intel E810-C 100G (ice)"]
        r["XDPerf<br/>one-way: --recv<br/>round trip: --recv --swap-resp (echo)"]
        n2 --- r
    end
    n1 == "100G direct link (back-to-back)" ==> n2
```

In the round trip, the Both host sends, the peer echoes the packets back, and the Both host counts the returning packets on RX (`recv/s`).
The measured value is always a receive-side counter (the peer's `recv/s` for one-way, the Both host's `recv/s` for the round trip).

## Test environment

| Item | Sender/Both host | Peer host (ocxma-trex) |
|------|-----------------|------------------------|
| Role | XDPerf send / Both Mode | XDPerf receive / echo |
| OS | Ubuntu 24.04.3 LTS | Ubuntu 22.04.5 LTS |
| kernel | 6.15.0-rc6-btf-fixed+ | 6.8.0-124-generic (HWE) |
| CPU | Intel Xeon Platinum 8362 @ 2.80GHz | Same (Xeon Platinum 8362) |
| Cores | 32 cores / 64 threads / 1 socket / 1 NUMA | Same |
| Memory | 62 GiB | 62 GiB |
| NIC | Intel E810-C 100GbE (ice, fw 4.00 / 21.5.9) | Same |
| Data NIC | enp138s0f0np0 (PCI 8a:00.0) | enp138s0f0np0 (PCI 8a:00.0) |
| Link | 100G direct link (back-to-back cable, no switch) | |

The measurement settings are as follows.

- Sending: XDP_LIVE_FRAME, `--batch-size 64`, `--count 128` (packet pool).
- multiflow: sweeps UDP source ports 1024–1124 in order (about 100 flows).
- Sender tuning: `mitigations=off iommu=pt`, TX ring 256, MTU 1500. `probe` is not run before sending.
- Frame length: for 128B and above, the payload is the listed value − 46, so that the on-wire length (including FCS) equals the listed value. 64B is the XDPerf minimum frame, with a payload of 22 and about 68B on the wire.
- Gbps is computed as "measured pps × L2 frame length (excluding FCS) × 8" (the L2 lengths excluding FCS are 64, 124, 252, 508, 1020, 1276 and 1496 B).
- The sender core count is capped at 32, the number of physical cores. In the SMT range (33 cores and more), the sending threads and the receive interrupts compete for the same cores and throughput drops.

## Experiment 1: round-trip throughput, sweeping the sender cores (64B)

The frame size is fixed at 64B, and the number of sender cores (parallelism) is raised from 1.
The peer echoes, and the Both host sends while counting the returning packets on RX.

| Sender cores | Round-trip RX Mpps | Gbps(L2) | Share of 64B wire rate (142) |
|--------:|-----------:|---------:|:---------------:|
| 1       | 5.56       | 2.8      | 4%   |
| 2       | 13.26      | 6.8      | 9%   |
| 4       | 25.07      | 12.8     | 18%  |
| 8       | 46.82      | 24.0     | 33%  |
| 16      | 85.54      | 43.8     | 60%  |
| 24      | **109.09** | 55.9     | 77%  |
| 32      | 104.81     | 53.7     | 74%  |

![64B round-trip throughput, sweeping the sender cores](../ja/imgs/bench_rt_cores.png)

Round-trip RX peaks at 24 cores (109 Mpps).
The sender core count is measured up to the 32 physical cores.
Adding threads beyond the physical cores makes the sending threads and the receive interrupts for the returning packets (NAPI/softirq) compete for the same cores, and throughput goes down instead.
32 cores is slightly lower than 24 cores because this contention has already started.
The round trip is lower than one-way 64B (116.5 Mpps in Experiment 2) because the Both host both sends and receives, and the peer both receives and sends the echo, each on a single port.
The sweet spot for 64B is 16 to 24 cores.

## Experiment 2: throughput, sweeping the payload length (one-way vs round trip)

Sending with par=32, multiflow.
One-way uses `--recv` on the peer, and the round trip uses Both Mode.

| frame(B) | One-way RX Mpps | Round-trip RX Mpps | 100G wire rate Mpps | Round-trip Gbps(L2) |
|---------:|------------:|-----------:|-------------:|------------:|
| 64       | 116.5       | 104.5      | 142.0        | 53.5        |
| 128      | 84.3        | 78.9       | 84.5         | 78.3        |
| 256      | 45.3        | 45.2       | 45.3         | 91.1        |
| 512      | 23.5        | 23.5       | 23.5         | 95.5        |
| 1024     | 11.97       | 11.97      | 11.97        | 97.7        |
| 1280     | 9.62        | 9.62       | 9.62         | 98.2        |
| 1500     | 8.22        | 8.22       | 8.22         | 98.4        |

![Payload length sweep: one-way vs round-trip RX](../ja/imgs/bench_roundtrip.png)

From 256B up, both one-way and round trip reach the 100G wire rate.
The link is full duplex, so the returning packets use the 100G of the opposite direction, and each direction runs at wire rate.
Only at 64B and 128B is the round trip a little lower than one-way (the NIC on the echo side handles both RX and TX on one port).
The 64B wire rate of 142 is based on 68B on the wire.

## Conclusions

- XDPerf (XDP) alone, on both the sending and receiving sides, can drive 100G one-way and round trip (DPDK is not used).
- From 256B up, both one-way and round trip reach wire rate (100G).
- At 64B, one-way is about 116 Mpps and round trip about 109 Mpps (24 cores). The round trip is lower because the NIC on the echo side handles both RX and TX.
- Round-trip 64B throughput peaks at 24 cores. Beyond the number of physical cores (32), the sending threads and the receive interrupts compete and throughput drops, so the sender core count is capped at 32.

## Notes for reproducing

- For the round trip, set the destination MAC of the sent packets to **the peer's unicast MAC** (`dst_mac` in `--cfg`). With a broadcast destination, the echo's MAC swap makes the source MAC a broadcast address, the returning packets are dropped by the receiving NIC, and RX becomes 0.
- The receiving XDPerf needs kernel 5.18 or later (`bpf_xdp_load_bytes` = BPF helper #190; on 5.15 it fails to load with `invalid func unknown#190`).
- The usable frame range for ice with XDP is 1500B or less on the wire. A 1500B frame plus the 4B FCS is 1504B on the wire; the NIC drops it at the receive XDP buffer, and raising the MTU prevents the sending XDP-TX from attaching.
- Do not run `xdperf probe` before sending (attaching and detaching the dummy XDP can leave XDP-TX spinning with nothing sent, so the NIC transmits 0).
- The XDPerf minimum frame is 64B (a payload below 22 is rejected with `base packet too small`).
- Gbps at 64B looks small, so evaluate it in pps.

## Commands to reproduce

One-way: send (on the Both host) and receive (on the peer).

```bash
# Send (example: 64B, 32 cores. payload: 64B=22,128B=82,256B=210,512B=466,1024B=978,1280B=1234,1500B=1454 = frame-46)
sudo ./out/bin/xdperf run --device enp138s0f0np0 \
  --plugin simpleudp.go --plugin-path ./out/bin \
  --count 128 --parallelism 32 --infinite --batch-size 64 \
  --cfg '{"src_ip":"192.168.1.1","dst_ip":"192.168.1.2","dst_port":10001,"payload_size":22,"is_arp_resolve":false}'

# Receive (peer). recv/s is the one-way receive PPS
sudo ./out/bin/xdperf run --device enp138s0f0np0 --send=false --recv
```

Round trip (Both Mode): the peer echoes, and the Both host sends while counting the returning packets on RX.

```bash
# Peer: echo (receive, swap MAC/IP and send back)
sudo ./out/bin/xdperf run --device enp138s0f0np0 --send=false --recv --swap-resp

# Both host: send + receive. dst_mac is the peer's unicast MAC. recv/s is the round-trip throughput
sudo ./out/bin/xdperf run --device enp138s0f0np0 \
  --plugin simpleudp.go --plugin-path ./out/bin \
  --count 128 --parallelism 24 --infinite --batch-size 64 --recv \
  --cfg '{"src_ip":"192.168.1.1","dst_ip":"192.168.1.2","dst_port":10001,"payload_size":22,"dst_mac":"40:a6:b7:82:cd:d8","is_arp_resolve":false}'
```

## Regenerating the graphs

The figures in this document are generated by `docs/ja/scripts/plot_benchmark.py`, which has the measured values built in (it needs matplotlib and numpy).

```bash
python3 docs/ja/scripts/plot_benchmark.py   # writes the PNGs to docs/ja/imgs/
```

## Follow-up: remeasurement on kernel 7.2 (2026-07)

The main points were measured again on the same hardware (only the sender was updated to kernel 7.2.0-rc2; the peer stayed on 6.8).
Kernel 7.2 and later need a build that includes the fix (#104), because of the BPF stack-arguments support.
The method is the same as in the rest of this document (receive-side counters, median of 3 runs each, `--batch-size 64`, pool 128, multiflow).

### Baseline reproducibility

| Item | 6.15 measured | 7.2 measured | Difference |
|---|---:|---:|---|
| 64B one-way par=32 | 116.5 | 115.8 | -0.6% |
| 64B round trip par=24 | 109.1 | 110.9 | +1.7% |

The results reproduce within ±2% across the kernel update.
The drop in the par=32 round trip seen on 6.15 (109.1→104.8) does not reproduce on 7.2 (par=24: 111.0 / par=32: 110.7).
mpstat shows the same picture at par=32, with the sending threads and the receive softirqs sharing every physical core,
but the effect on performance depends on the kernel version.

### Effect of the IOMMU (before and after iommu=pt)

| Boot parameter | 64B one-way par=32 |
|---|---:|
| `intel_iommu=on` (with DMA translation) | 42.3 Mpps |
| `iommu=pt` (passthrough) | **115.8 Mpps (2.74x)** |

On 7.2, the lock contention with the IOMMU enabled (the concentration in `native_queued_spin_lock_slowpath` that perf showed in the 6.15 days)
is gone, and the cost is spread over IOVA translation and DMA mapping (about 25% in total, in `__iova_to_phys`, `__map_single_page` and others).
Either way, `iommu=pt` makes a large difference.

### Flow count scaling

The flow count (= the width of the src port sweep) was varied with `src_port_sweep_start` / `src_port_sweep_end` of the simpleudp.go plugin (the Go version; the TinyGo version does not implement them)
and measured
(`--count` is set equal to the flow count).

| Flows | 64B one-way par=32 |
|---:|---:|
| 100 | 115.84 |
| 1,000 | 115.11 |
| 10,000 | 115.15 |
| 64,512 (limit of the port space) | 115.09 |

From 100 to 64,512 flows the drop is less than 1%. Cache misses increase (+62%),
but this is absorbed because the per-CPU diff entries (~2016 × 166B ≈ 335KB) mostly fit in L2.
A single 2-byte port field can express at most 64,512 flows; more than that needs a sweep over several fields.

### Effect of the checksum cache

The optimization that computes the checksum only the first time and caches it in the diff (csum_cached) was compared with and without it.

| Condition | par=1 | par=32 |
|---|---:|---:|
| Cache enabled | **6.04 Mpps** | 115.8 |
| Cache disabled (recomputed every time) | 4.10 Mpps | 115.8 |

Per-core throughput is **+47%**. There is no difference at par=32 because the link is the bottleneck;
this cache is an optimization for "driving 100G with few cores".

### veth (container-like environment)

The measurement was also done over a netns pair + veth. By default, veth has one queue and serializes receive processing, so it tops out at 7.4 Mpps for 64B,
but multi-queue veth (8 queues) scales almost linearly with the queue count, up to 61.3 Mpps for 64B and 36.7 Mpps for 1500B.
For details and how to create one, see the section on making veth multi-queue in [tips.md](tips.md).

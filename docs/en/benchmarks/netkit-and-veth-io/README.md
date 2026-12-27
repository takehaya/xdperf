# Eight Packet Transmit Mechanisms Compared on `veth`, Measured `veth` vs `netkit` (Single Host, 100GbE, 400GbE, K8s/Cilium), and Recommended Topologies

> **Japanese version (日本語版)**: [docs/ja/benchmarks/netkit-and-veth-io/README.md](../../../ja/benchmarks/netkit-and-veth-io/README.md)

## Summary

`veth` and `netkit` are the virtual devices that connect containers and Kubernetes Pods to the host. This document records the transmit rate of XDPerf, an XDP-based traffic generator. It also records the difference between `veth` and `netkit-bpf` measured under XDPerf load, and how to set up the test environment.

1. **On a `veth` pair, XDPerf transmits 5.4x to 22x faster than the seven other transmit mechanisms (Section 1)**. With one sender core and 64 B UDP, XDPerf reached 9.56 Mpps. The runner-up, `AF_XDP` in copy mode, reached 1.78 Mpps. The other seven (`AF_XDP`, `io_uring`, three `AF_PACKET` variants, the kernel's `pktgen`, and a UDP socket) allocate an `sk_buff` for every packet. XDPerf allocates no `sk_buff` and reuses frames inside the kernel. The seven mechanisms that allocate an `sk_buff` stayed below 1.8 Mpps per core on both `veth` (mean of five runs) and `netkit`.
2. **Switching the receiving Pod's connection from `veth` to `netkit-bpf` raised TCP throughput measured with XDPerf by up to 32% on a single host (mean of five runs). On 100GbE (one run per condition), TCP throughput rose by up to 35% (Section 2)**.
   - `netkit-bpf` is `netkit` combined with BPF forwarding programs (`bpf_redirect_peer` and others). The `veth` baseline uses kernel forwarding.
   - For `netkit` without the BPF programs (`netkit-l2`, `netkit-l3`), this document reports results from the physical NICs only. Both modes were within ±3% of `veth` in 11 of the 12 sustained-TCP conditions.
   - On the single host, the more GRO coalesced segments, the smaller the gain was. This is because coalesced segments cross the Pod boundary as one packet. With `iperf3 -P 4` the gain was +4% (±2.9 pt), about the same size as the run-to-run variation. XDPerf can limit GRO coalescing without any change on the receiver, either by raising the flow count or by setting `ip_id: "shared"` on the sender.
   - Measured with XDPerf, the gain was +16% to +32% on a single host with 16 to 256 flows (mean of five runs). On the physical NICs each condition was run once. The gain there was +0.8% to +35% on 100GbE and -0.3% to +10% on 400GbE.
   - For short-lived TCP connections per second (CPS), `netkit-bpf` differed from `veth` by +46% on 400GbE and +3% on 100GbE. However, without the BPF programs, `netkit-l2` and `netkit-l3` also differed from `veth` by +3% each on 100GbE. On 400GbE, `netkit-l2` differed by +28% and `netkit-l3` by -1%. The variation between modes is large.
3. **Adding per-flow (5-tuple) counters to the BPF programs on the receive path lowered throughput by no more than the run-to-run variation (Section 2)**. The counters live in an `LRU_HASH` map (65,536 entries). Where GRO did not coalesce segments, every flow's count matched XDPerf's per-flow send record (`--tcp-flow-report`).
4. **In `netkit` tests, XDPerf sends from `veth` or a physical NIC, and only the receiving Pod's connection is swapped between `veth` and `netkit` (Section 3)**. XDPerf cannot transmit directly on `netkit`, because `netkit` does not implement XDP frame transmission (`.ndo_xdp_xmit`). Section 3 shows this setup for a single host, two physical nodes, and Kubernetes + Cilium. The quick reference table in Section 3.3 lists the settings Cilium needs.
5. **On `veth`, XDPerf's transmit rate grows almost in proportion to the number of queues and workers (Section 3.4)**. A worker is an XDPerf transmit thread, and one worker uses one core. With 32 queues and 32 workers on a single host, XDPerf reached 301.5 Mpps for 64 B UDP. The TCP transmit rate was 225.7 Gbps. The TCP peer was XDPerf's XDP responder (`--tcp-server`), and there were no retransmissions. A `veth` created by a CNI has one active queue. The queue count can be raised with `ethtool -L` after creation (confirmed on a `veth` pair created with one queue). If the Pod has a CPU limit, the user must keep the worker count within it and pass the assigned CPUs explicitly with `--cpu-mode`. The queue count must be one in which the CPU numbers do not collide. If these settings do not fit, XDPerf either fails to start or its transmit rate falls to roughly a quarter to a sixteenth.

The measurements come from three environments: a single host (Xeon 6746E, 64 vCPU), two 100GbE nodes (ConnectX-5, EPYC 7282), and two 400GbE nodes (ConnectX-7, Core i9-12900K).

## Contents

This document records the following four topics for container and Kubernetes datapaths (`veth` and `netkit`).

1. **All Eight Linux Packet Transmit Mechanisms Compared on One Core of `veth` / `netkit` (`n=5` runs on `veth`, [veth_io_summary.csv](../../../ja/benchmarks/netkit-and-veth-io/veth_io_summary.csv)) (Section 1)**:
   - A comparison under identical conditions of XDPerf (`BPF_F_TEST_XDP_LIVE_FRAMES` + in-kernel XDP Diff) with `AF_XDP` (`XDP_COPY`), `io_uring` (`IORING_OP_SEND`), `AF_PACKET` (`sendmmsg` / `send()` / `PACKET_MMAP`), the kernel's standard `pktgen` (`pktgen.ko`), and a standard UDP socket (`sendmmsg`), and the "`sk_buff` allocation wall (1.66 Mpps)" that appears when sending directly on `netkit`.
2. **`veth` vs. `netkit` (`netkit-l2` / `netkit-l3` / `netkit-bpf`) & 5-Tuple `LRU_HASH` Counter Measurements on a Single Host (`n=5`), 100GbE (ConnectX-5), and 400GbE (ConnectX-7) ([netkit_summary.csv](../../../ja/benchmarks/netkit-and-veth-io/netkit_summary.csv)) (Section 2)**:
   - `iperf3` (GSO/GRO ON vs. OFF) contrasted with XDPerf, flow-count scaling under the standard `ip_id: "flow"` and sender-side GRO control (`ip_id: "shared"`), short-lived TCP (CPS) where `/proc/net/softnet_stat` matches the theoretical values (`13.00 → 10.00` per connection), a high-PPS UDP flood mixed with TCP, and the overhead of a 5-tuple `LRU_HASH` (65,536 entries), with its counts checked against the `--tcp-flow-report` send record.
3. **Recommended Test Topologies and Required Settings for a Single Host, 100G/400G Hardware, and Kubernetes + Cilium (`datapathMode=veth` / `netkit`) (Sections 3.1 to 3.3)**:
   - Why the asymmetric topology, which places the sender on a device that supports `.ndo_xdp_xmit`, is needed, and a quick reference table of the settings that commonly trip people up in a Cilium environment (GRO on `lxc*`, `--xdp-mode generic`, `socketLB.hostNamespaceOnly`, `hostNetwork` / `CiliumNodeConfig`).
4. **Multi-Queue `veth` Scaling and Kubernetes Pod Considerations (Section 3.4)**:
   - UDP and TCP transmit rates as the `veth` queue count and the XDPerf worker count grow from `1` to `32`, the steps and effect of turning a 1-queue `veth` created by a CNI into a multi-queue one with `ethtool -L` after the Pod starts, and the behavior and mitigations for Pods under cgroup CPU limits (CFS quota and `cpuset.cpus`).

The reproduction scripts are [docs/ja/scripts/bench_veth_io.sh](../../../ja/scripts/bench_veth_io.sh), [docs/ja/scripts/bench_netkit.sh](../../../ja/scripts/bench_netkit.sh) and [docs/ja/scripts/bench_netkit_realnic.sh](../../../ja/scripts/bench_netkit_realnic.sh).

---

## 1. All Eight Linux Packet Transmit Mechanisms Compared on One `veth` Core (`n=5`)

### 1.1 Measurement Conditions
- **Environment**: Intel Xeon 6746E (64 vCPUs, single NUMA node), Linux `6.17.0-41-generic`
- **Topology**: Two network namespaces (`io-tx` ↔ `io-rx`) directly connected by a single-queue `veth` pair (`vtx` ↔ `vrx`). The peer `vrx` runs `xdperf run --recv` (native XDP `XDP_DROP`), which removes the receiver socket layer as a bottleneck, and the pure maximum transmit PPS of one sender core (`taskset -c 2`) is compared.
- **Workload**: 64-byte L2 frames (14 B Ethernet + 20 B IPv4 + 8 B UDP + 22 B payload, excluding FCS), sweeping the UDP source port across **16,384 distinct values** (`10000`–`26383`) on every packet (`n=5` runs per round, mean ± sample standard deviation SD).

### 1.2 Measured Results ([veth_io_summary.csv](../../../ja/benchmarks/netkit-and-veth-io/veth_io_summary.csv))

| Rank | Transmit Mechanism | Kernel Internal Path on `veth` | TX PPS (Mean ± SD, `n=5`) | CPU Time per Packet | Bandwidth at 64B | `xdperf` Ratio |
|---:|---|---|---:|---:|---:|---:|
| **1** | **`xdperf`<br>(`BPF_F_TEST_XDP_LIVE_FRAMES` + In-Kernel XDP Diff)** | **Recycles `xdp_frame` from the in-kernel `page_pool` directly, with no `sk_buff` allocation and no userspace copy → `veth_xdp_xmit`** | **`9,557,197 ± 136,988 PPS`** | **`104.6 ns`** | **`4.893 Gbps`** | **Baseline (`1.00x`)** |
| **2** | **`AF_XDP`<br>(`XDP_COPY`, batch=64)** | `XDP_ZEROCOPY` is rejected with `errno=95 (EOPNOTSUPP)`.<br>Allocates an `sk_buff` and copies from UMEM per packet (`xsk_generic_xmit`) | `1,776,021 ± 18,321 PPS` | `563.1 ns` | `0.909 Gbps` | **`xdperf` is 5.38x faster** |
| **3** | **`io_uring`<br>(`IORING_OP_SEND`, batch=64 + `QDISC_BYPASS`)** | 64 SQEs submitted per batch; per-packet `sk_buff` allocation in the kernel + copy from userspace | `1,435,004 ± 40,015 PPS` | `696.9 ns` | `0.735 Gbps` | **`xdperf` is 6.66x faster** |
| **4** | **`AF_PACKET`<br>(`sendmmsg`, batch=64 + `QDISC_BYPASS`)** | 64 packets batched per syscall, per-packet `sk_buff` allocation + copy from userspace | `1,295,598 ± 27,981 PPS` | `771.8 ns` | `0.663 Gbps` | **`xdperf` is 7.38x faster** |
| **5** | **`AF_PACKET`<br>(`send()` + `PACKET_QDISC_BYPASS`)** | Per-packet syscall + `sk_buff` allocation + copy from userspace | `1,273,179 ± 3,529 PPS` | `785.4 ns` | `0.652 Gbps` | **`xdperf` is 7.51x faster** |
| **6** | **`AF_PACKET`<br>(`PACKET_MMAP` / `TPACKET_V2` `TX_RING` + `QDISC_BYPASS`)** | Per-packet `sk_buff` allocation + copy from the shared ring in `tpacket_snd()` | `1,251,056 ± 25,586 PPS` | `799.3 ns` | `0.641 Gbps` | **`xdperf` is 7.64x faster** |
| **7** | **Linux Kernel `pktgen`<br>(`pktgen.ko`, 16,384 port sweep, `clone_skb 0`)** | Runs 100% inside a kernel thread (`kpktgend`), but every variable header it generates needs `pktgen_alloc_skb()` + checksum calculation + `veth_xmit` (SKB path) | `632,570 ± 3,772 PPS` | `1,580.9 ns` | `0.324 Gbps` | **`xdperf` is 15.11x faster** |
| **8** | **Standard UDP Socket<br>(`AF_INET` `SOCK_DGRAM` + `sendmmsg` batch=64)** | Full UDP/IP stack traversal + per-packet `sk_buff` allocation + copy | `425,993 ± 5,682 PPS` | `2,347.5 ns` | `0.218 Gbps` | **`xdperf` is 22.44x faster** |

### 1.3 A Nanosecond-Level Look at the Kernel Code Paths (Why XDPerf Is 5.38x Faster Than `AF_XDP`)

1. **Internal path of XDPerf (`104.6 ns / pkt` = `9.56 Mpps`)**:
   - In `net/bpf/test_run.c`, `bpf_test_run_xdp_live()` processes `xdp_frame` buffers allocated from an in-kernel `page_pool` in batches of 64 packets, and recycles them in place millions of times inside a single `bpf_prog_test_run_opts` system call.
   - **There is only one system call, zero `struct sk_buff` allocations (`kmem_cache_alloc`), and zero memory copies to or from userspace.**
   - In each iteration, the XDP program (`xdp_tx`) writes a precomputed `DiffEntry` (a 2-byte port number + a 2-byte cached checksum diff) over the base packet in L1 cache (about 15–20 ns), `veth_xdp_xmit()` pushes the pointer directly onto the peer's `xdp_ring`, and the peer's `XDP_DROP` immediately returns the page to the `page_pool` cache ring (`__page_pool_put_page`).
2. **Internal path of `AF_XDP` `XDP_COPY` (`563.1 ns / pkt` = `1.78 Mpps`, difference `+458.5 ns / pkt`)**:
   - Because `veth` is a virtual device without hardware DMA rings, `bind()` with `XDP_ZEROCOPY` fails with `errno=95 (EOPNOTSUPP)`, and the socket always falls back to `XDP_COPY` mode (`xsk_generic_xmit()` in `net/xdp/xsk.c`).
   - Although `xsk_generic_xmit()` has `xsk` (XDP socket) in its name, **in practice it transmits through the ordinary `sk_buff` path, not through `xdp_frame`**. That is, it runs the following four steps for every packet:
     1. `sock_alloc_send_pskb()` **allocates and initializes a `struct sk_buff` and atomically adds to the socket send buffer (`sk_wmem_alloc`)** (about 150 ns)
     2. **`memcpy` (`skb_store_bits`) from userspace UMEM to kernel `skb->data`, and setting the `skb_destructor` (`xsk_destruct_skb`)** (about 70 ns)
     3. The call `dev_direct_xmit()` → **`veth_xmit(skb)` (the legacy SKB queue path, not the direct XDP path `veth_xdp_xmit`)**, and the **`sk_buff` → `xdp_buff` conversion** in the peer's `veth_xdp_rcv_skb()` (about 180 ns)
     4. Updating the UMEM completion ring through `kfree_skb()` → `xsk_destruct_skb()` on the peer, and crossing the system call boundary with `sendto()` every 64 packets (about 60 ns)
   - These four costs add up to about `+460 ns/pkt`; added to `104.6 ns`, they give `563.1 ns/pkt` (`1.78 Mpps`).
3. **Why `io_uring` (`696.9 ns/pkt`) and `AF_PACKET` (`771.8–799.3 ns/pkt`) cluster at 1.25–1.44 Mpps**:
   - `io_uring`, `sendmmsg` and `PACKET_MMAP` all cut the number of system calls to 1/64, but inside the kernel (`packet_snd` / `tpacket_snd`) they share the dominant bottleneck of `AF_XDP (XDP_COPY)` (about 500–600 ns/pkt): **"for every packet, `alloc_skb`, copy from userspace, pass it to `veth_xmit(skb)`, and `kfree_skb`"**. So they all converge on the 1.25–1.78 Mpps band.
   - DPDK virtual PMDs (`--vdev=net_af_xdp` / `--vdev=net_af_packet`) and the `veth` generic (emulated) mode of `Netmap` also call the `xsk_generic_xmit` or `tpacket_snd` / `alloc_skb` above at the kernel boundary, so they are subject to the same limit.

### 1.4 Applying the Same Mechanisms Directly to a `netkit` Pair (`nktx` ↔ `nkrx`) and the "`sk_buff` Allocation Wall (1.66 Mpps)"

Next, on the same host (`400g-1.lab`, pinned to CPU 2, 64B UDP, 16,384-port sweep), the `veth` pair is replaced with a **`netkit` pair (`ip link add nktx type netkit mode l2 peer nkrx`, with the peer `nkrx` dropping at TC ingress)** and the mechanisms send directly on it. The measured values compare as follows:

| Transmit Mechanism | `veth` 1-Core PPS | `netkit` Direct TX 1-Core PPS | Change from `veth` → `netkit` and the Kernel-Internal Reason |
|---|---:|---:|---|
| **`xdperf` (`BPF_F_TEST_XDP_LIVE_FRAMES`)** | **`9,557,197 PPS`** | **Direct transmission not possible** (rejected immediately by the Phase 0 guardrail) | `netkit` (`drivers/net/netkit.c`) does not implement `.ndo_bpf` or `.ndo_xdp_xmit` (`xdp_features = 0`), so `netkit` itself cannot transmit an `xdp_frame`. Testing `netkit` therefore requires **"an asymmetric setup that sends with `xdperf` from the peer `veth` / physical NIC and feeds the traffic into `netkit` through `TCX ingress` (`bpf_redirect_peer`)"**. |
| **`AF_XDP` (`XDP_COPY`, batch=64)** | `1,776,021 PPS` | **`1,658,604 PPS`** (`zc_errno=95`) | On `netkit` too, `XDP_ZEROCOPY` is rejected with `errno=95 (EOPNOTSUPP)` and falls back to `xsk_generic_xmit` (per-packet `alloc_skb` + UMEM copy); the result was **1.66 Mpps (`602.9 ns/pkt`)**. |
| **Linux Kernel `pktgen` (`pktgen.ko`, 16,384 port sweep)** | `632,570 PPS` | **`1,658,527 PPS` (+162% faster)** | On `veth`, with XDP attached to the peer, `veth_xmit(skb)` was followed by the conversion cost of `veth_xdp_rcv_skb()`. `netkit_xmit(skb)` hands the `sk_buff` inline to the peer as is, so the rate rose **2.62x** and **reached `1.66 Mpps` (`602.9 ns/pkt`), nearly the same as `AF_XDP (XDP_COPY)`**. |
| **`io_uring` (`IORING_OP_SEND`, batch=64)** | `1,435,004 PPS` | **`1,274,201 PPS`** | Tops out at about 1.27 Mpps because of `alloc_skb` + the copy from userspace. |
| **`AF_PACKET` (`sendmmsg`, batch=64)** | `1,295,598 PPS` | **`1,184,044 PPS`** | Same (about 1.18 Mpps). |
| **`AF_PACKET` (`send()`)** | `1,273,179 PPS` | **`1,174,318 PPS`** | Same (about 1.17 Mpps). |
| **`AF_PACKET` (`PACKET_MMAP` / `TPACKET_V2`)** | `1,251,056 PPS` | **`1,123,843 PPS`** | Same (about 1.12 Mpps). |
| **Standard UDP Socket (`AF_INET` + `sendmmsg` batch=64)** | `425,993 PPS` | **`886,326 PPS` (+108% faster)** | The lighter device boundary of `netkit_xmit(skb)` makes even an ordinary UDP socket **2.08x** faster, but the UDP/IP stack + `alloc_skb` cap it at 886k PPS. |

The `netkit` column of this table is not included in [veth_io_summary.csv](../../../ja/benchmarks/netkit-and-veth-io/veth_io_summary.csv). The reproduction script [bench_veth_io.sh](../../../ja/scripts/bench_veth_io.sh) also covers the `veth` pair only. This document does not record the run count or standard deviation for the `netkit` column.

* **Key conclusions from the direct `netkit` transmission experiment**:
  1. **On direct transmission to the `netkit` pair, `AF_XDP (XDP_COPY)` reached `1,658,604 PPS` and the in-kernel `pktgen` reached `1,658,527 PPS`, nearly the same rate (`1.66 Mpps` = `603 ns/pkt`)**. `AF_XDP (XDP_COPY)` sends from userspace, and `pktgen` sends from inside the kernel. Both allocate and free a `struct sk_buff` for every packet. Although their send paths differ, their transmit rates were nearly the same. This suggests that, in this setup, the per-packet allocation and freeing of `struct sk_buff` sets the upper limit on the transmit rate. This document calls this limit on `netkit` the "`sk_buff` allocation wall".
     - `1.66 Mpps` is the value measured on the `netkit` pair, not a device-independent limit. `AF_XDP (XDP_COPY)` on the `veth` pair reached `1.78 Mpps` (Section 1.2).
     - The peer also discards packets differently on the `veth` pair (native XDP `XDP_DROP`) and on the `netkit` pair (TC ingress). The difference between the two pairs therefore cannot be explained by the device alone.
     - The seven mechanisms that allocate an `sk_buff` for every packet stayed below `1.8 Mpps` per core on both devices (mean of five runs on `veth`).
  2. On the other hand, `netkit` itself has no `.ndo_xdp_xmit`, so the `sk_buff` cannot be bypassed directly on `netkit`. This is why the asymmetric topology is technically sound: "drive the sender with XDPerf on a `veth` or physical NIC that has `.ndo_xdp_xmit` (it uses `page_pool` + `xdp_frame` and allocates no `sk_buff`), and feed the traffic into the receiving Pod's `netkit` with `bpf_redirect_peer`".

---

## 2. `veth` vs. `netkit` and 5-Tuple `LRU_HASH` Counter Results (Single Host, 100GbE, 400GbE)

The aggregated data is recorded in [netkit_summary.csv](../../../ja/benchmarks/netkit-and-veth-io/netkit_summary.csv).

### 2.1 `n=5` Repeated Measurements on a 64 vCPU Single Host (Mean ± SD)

1. **Direct contrast between `iperf3` (GSO/GRO ON vs. OFF) and XDPerf**:
   - The default `iperf3 -P 4` (GSO/GRO ON) coalesces segments into 64 KiB super-skbs, so `Softnet/seg` (`/proc/net/softnet_stat` processing count / number of 1448B segments) falls to **`0.05–0.06`**, and the difference between `veth` (`144.36 ± 3.44 Gbps`) and `netkit-bpf` (`150.26 ± 2.87 Gbps`) is masked: it is only **`+4.12% ± 2.89 pt`**.
   - XDPerf generates an uncoalesced segment load (`Softnet/seg = 2.51 → 2.00`) without touching the receiver's offload settings at all, and isolates differences of **`+16.71% ± 1.40 pt`** at `1w/16f` and **`+19.90% ± 1.18 pt`** at `4w/64f`.
2. **Scaling as concurrent flows increase with the standard `ip_id: "flow"` (per-flow sequence numbers) (`n=5`)**:
   - `1w / 1f (win=16)`: `veth` `256,046 ± 4,112` vs `netkit-bpf` `260,000 ± 4,155 segs/s` (**`+1.55% ± 0.65 pt`**, `Softnet/seg = 0.65 → 0.54`; GRO coalesces the single flow)
   - `1w / 16f (win=8)`: `veth` `225,852 ± 1,566` vs `netkit-bpf` `262,939 ± 2,194 segs/s` (**`+16.42% ± 0.62 pt`**, `Softnet/seg = 2.51 → 2.00`)
   - `1w / 64f (win=2)`: `veth` `227,319 ± 3,140` vs `netkit-bpf` `265,610 ± 3,358 segs/s` (**`+16.85% ± 1.07 pt`**, `Softnet/seg = 2.51 → 2.00`)
   - `1w / 128f (win=1)`: `veth` `309,725 ± 2,383` vs `netkit-bpf` `388,782 ± 2,775 segs/s` (**`+25.53% ± 0.45 pt`**, `Softnet/seg = 3.00 → 2.00`)
   - `4w / 256f (win=1)`: `veth` `1,140,744 ± 12,554` (`13.21 Gbps`) vs `netkit-bpf` `1,505,644 ± 21,632 segs/s` (`17.44 Gbps`, **`+31.99% ± 0.67 pt`**, `Softnet/seg = 2.98 → 2.00`)
3. **Overhead of the 5-Tuple `LRU_HASH` (65,536 entries) counters (`n=5`)**:
   - `1w / 16f`: reduction **`+0.41% ± 3.16 pt`**
   - `4w / 64f`: reduction **`+0.64% ± 3.59 pt`**
   - `4w / 256f`: reduction **`+0.35% ± 2.41 pt`** (all 256 tuples match exactly)
   - `4w / 1,024f`: reduction **`+0.87% ± 0.90 pt`** (`1.31 Mpps` / `15.1 Gbps`, all 1,024 tuples match exactly)
   - `High-CPS continuous insertion of new tuples (4w / 256 slots, 1 KiB/conn, 3s)`: reduction **`-6.72% ± 12.67 pt`** (an average of **`44,479`** new ephemeral 5-tuples inserted in 3 seconds; in all 5 rounds, the number of completed connections and the numbers of unique ingress/egress tuples **matched 100% exactly**)

### 2.2 Key Points of the Two-Node Measurements on Physical 100GbE (ConnectX-5) and 400GbE (ConnectX-7)

Each 100GbE and 400GbE condition was measured once, and this document does not evaluate run-to-run variance (the `n_rounds` column of [netkit_summary.csv](../../../ja/benchmarks/netkit-and-veth-io/netkit_summary.csv)). The physical-NIC values were transcribed from the record made at measurement time; the repository does not include the raw logs.

- **100GbE ConnectX-5 (`zh2.lab` ↔ `zh3.lab`, AMD EPYC 7282 16C, Linux `7.0.0-38-generic`)**:
  - For sustained TCP (`4w / 64f`), `ip_id: "flow"` went from `veth` `53.188 Gbps` → `netkit-bpf` **`66.692 Gbps (+25.4%)`**, and with sender-side GRO suppression (`ip_id: "shared"`) the gains were **`+24.5%`** at `1w/16f`, **`+32.3%`** at `4w/64f` and **`+35.2%`** at `8w/256f`. At `1w/16f` with `ip_id: "flow"`, sustained TCP throughput rose only from `19.012 → 19.170 Gbps` (`+0.8%`, `Softnet/seg = 0.33 → 0.25`). At `4w/64f` with `ip_id: "flow"`, GRO coalesced more strongly (`Softnet/seg = 0.18 → 0.13`), yet the gain was `+25.4%`. GRO coalescing alone does not explain this result.
  - For short-lived TCP (CPS), the receiver's `Softnet/conn` fell as the theory predicts, from **`13.00 per connection`** on `veth` to **`10.00 per connection`** on `netkit-bpf`. With a 250k PPS UDP flood mixed with 4 TCP flows (`mixed.go`), TCP retransmissions fell **`408 → 184 (-54.9%)`** and the completion time shortened **`8.901s → 3.451s (-61.2%)`**. Short-lived TCP (CPS, `4w / 256s`) connections per second went from `23,780 → 24,418 CPS` (`+2.7%`).
- **400GbE ConnectX-7 (`ipa-02-400g` ↔ `ipa-01-400g`, Core i9-12900K 24C, Linux `6.8.0-147-generic`)**:
  - For sustained TCP (`4w / 64f`), with 0 retransmissions throughout, `veth` `105.422 Gbps` → `netkit-bpf` **`110.423 Gbps` (`9,532,398 segs/s`, `+4.7%`)**, and with `ip_id: "shared"`, `82.097 Gbps` → **`90.623 Gbps (+10.4%)`** (the ceiling around 110 Gbps is set by the receiver's single `xdperf-sink` process doing socket `read()` while sharing CPU with the receive `ksoftirqd`).
  - For short-lived TCP (CPS, `4w / 256s`), `veth` `18,549.2 CPS` (`Softnet/conn = 13.01`) → `netkit-bpf` **`27,050.4 CPS (+45.8%)`** (`Softnet/conn = 10.00`).
  - In the 110 Gbps (9.5 million segs/s) range, the overhead of the 5-tuple `LRU_HASH` counters was **`-0.3%` (`110.247 → 109.868 Gbps`)**, within the error range. With `window_segs=1` (128/256 flows) and with mixed UDP+TCP (35,412 packets), the counts **matched the `--tcp-flow-report` send record 100% exactly (0 mismatches)**.

**Four modes on the physical NICs (sustained TCP)**: [bench_netkit_realnic.sh](../../../ja/scripts/bench_netkit_realnic.sh) also measures `netkit-l2` and `netkit-l3`, which run without the BPF programs. The table below compares sustained-TCP goodput (Gbps) for the four modes. The values in parentheses are the differences from `veth`.

| Environment | Condition | `veth` | `netkit-l2` | `netkit-l3` | `netkit-bpf` |
|---|---|---:|---:|---:|---:|
| 100GbE | `1w/16f`, `ip_id: "flow"` | `19.012` | `19.008` (`-0.0%`) | `18.888` (`-0.7%`) | `19.170` (`+0.8%`) |
| 100GbE | `1w/16f`, `ip_id: "shared"` | `13.940` | `14.061` (`+0.9%`) | `13.798` (`-1.0%`) | `17.358` (`+24.5%`) |
| 100GbE | `4w/64f`, `ip_id: "flow"` | `53.188` | `59.340` (`+11.6%`) | `60.185` (`+13.2%`) | `66.692` (`+25.4%`) |
| 100GbE | `4w/64f`, `ip_id: "shared"` | `25.461` | `25.666` (`+0.8%`) | `26.024` (`+2.2%`) | `33.674` (`+32.3%`) |
| 100GbE | `8w/256f`, `ip_id: "flow"` | `54.757` | `54.870` (`+0.2%`) | `55.283` (`+1.0%`) | `62.038` (`+13.3%`) |
| 100GbE | `8w/256f`, `ip_id: "shared"` | `24.815` | `25.485` (`+2.7%`) | `25.229` (`+1.7%`) | `33.551` (`+35.2%`) |
| 400GbE | `1w/16f`, `ip_id: "flow"` | `58.383` | `56.994` (`-2.4%`) | `58.803` (`+0.7%`) | `58.201` (`-0.3%`) |
| 400GbE | `1w/16f`, `ip_id: "shared"` | `53.614` | `53.356` (`-0.5%`) | `52.540` (`-2.0%`) | `56.307` (`+5.0%`) |
| 400GbE | `4w/64f`, `ip_id: "flow"` | `105.422` | `107.994` (`+2.4%`) | `107.968` (`+2.4%`) | `110.423` (`+4.7%`) |
| 400GbE | `4w/64f`, `ip_id: "shared"` | `82.097` | `81.600` (`-0.6%`) | `80.722` (`-1.7%`) | `90.623` (`+10.4%`) |
| 400GbE | `8w/256f`, `ip_id: "flow"` | `93.152` | `92.594` (`-0.6%`) | `93.628` (`+0.5%`) | `96.983` (`+4.1%`) |
| 400GbE | `8w/256f`, `ip_id: "shared"` | `63.638` | `64.472` (`+1.3%`) | `64.519` (`+1.4%`) | `69.037` (`+8.5%`) |

Without the BPF programs, `netkit-l2` and `netkit-l3` were within ±3% of `veth` in 11 of the 12 conditions. The remaining condition was 100GbE `4w/64f` (`ip_id: "flow"`). In that condition, `netkit-l2` differed by `+11.6%` and `netkit-l3` by `+13.2%`. Retransmissions in that condition were `6,177` for `veth`, `1,605` for `netkit-l2`, `386` for `netkit-l3` and `448` for `netkit-bpf`. It is the same condition in which `netkit-bpf` gained `+25.4%` in the list above. `netkit-bpf` differed from `veth` by `+0.8%` to `+35.2%` on 100GbE. On 400GbE the difference was `-0.3%` to `+10.4%`.

**Four modes on the physical NICs (short-lived TCP, `4w / 256s`)**: The table below compares connections per second (CPS) and the receiver's `Softnet/conn` for the four modes. The values in parentheses are the differences from `veth`.

| Environment | Metric | `veth` | `netkit-l2` | `netkit-l3` | `netkit-bpf` |
|---|---|---:|---:|---:|---:|
| 100GbE | CPS | `23,779.5` | `24,389.7` (`+2.6%`) | `24,543.3` (`+3.2%`) | `24,418.1` (`+2.7%`) |
| 100GbE | `Softnet/conn` | `13.00` | `13.00` | `13.00` | `10.00` |
| 400GbE | CPS | `18,549.2` | `23,762.2` (`+28.1%`) | `18,295.8` (`-1.4%`) | `27,050.4` (`+45.8%`) |
| 400GbE | `Softnet/conn` | `13.01` | `13.00` | `13.00` | `10.00` |

`Softnet/conn` was `13.00` to `13.01` for `veth`, `netkit-l2` and `netkit-l3`, and `10.00` for `netkit-bpf`. On 100GbE, the CPS of `netkit-l2`, `netkit-l3` and `netkit-bpf` was `+2.6%` to `+3.2%` relative to `veth` in every case. On 400GbE, CPS varied from `18,295.8` to `23,762.2` even among the three modes with nearly the same `Softnet/conn`. Reading the `+45.8%` for `netkit-bpf` needs this variation taken into account. Goodput was not recorded in the CPS measurements of `netkit-l2` and `netkit-l3`, so the goodput columns of the CSV are empty for them.

---

## 3. Recommended Test Topologies (Single Host, 100G/400G Hardware, and Kubernetes + Cilium)

As Section 1.4 showed, `netkit` has no `.ndo_xdp_xmit`. XDPerf (`BPF_F_TEST_XDP_LIVE_FRAMES`) therefore cannot transmit directly on `netkit`. With `netkit` itself as the sending device, even the fastest of the seven measured mechanisms stayed at `1.66 Mpps` (the `sk_buff` allocation wall).

So when evaluating a datapath or BPF plugin, the basic approach is **an "asymmetric topology" that always places the sender (Load Generator) on a device that has `.ndo_xdp_xmit` (`veth` / physical NIC / SR-IOV VF) and swaps only the Pod boundary on the device under test (DUT) side between `veth` and `netkit`**.

### 3.1 Pattern 1: 3-Namespace Asymmetric Topology on a Single Host (Local `netns` / CI)

The setup used in [docs/ja/scripts/bench_netkit.sh](../../../ja/scripts/bench_netkit.sh) and [examples/tcp-netkit/](../../../../examples/tcp-netkit/README.md).

```
+-------------------+      +----------------------------------------+      +-----------------------+
|  Sender (b-tx)    |      |         DUT Host / Node (b-dut)        |      |  Receiver Pod (b-rx)  |
|  [Load Generator] |      |                                        |      |  [Target Workload]    |
|                   |      |  (1) Ingress hook       (2) Pod egress |      |                       |
|  xdperf           | veth |  vdut:                  edut:          |      |  erx:                 |
|  (LIVE_FRAMES +   |======|  - pass-through XDP     - veth or      |======|  - xdperf-sink        |
|   In-Kernel TCP)  | vtx  |  - TCX ingress          - netkit       |      |    (or responder)     |
|                   |      |   (bpf_redirect_peer     (BPF_NETKIT_  |      |                       |
|  * Always veth    |      |    + fwd 5-tuple count)   PEER rev cnt)|      |  * Swap only this hop |
+-------------------+      +----------------------------------------+      +-----------------------+
        ▲                                      ▲
        │                                      │
  [Send record CSV] ───── 1-to-1 check ────────┘
 (--tcp-flow-report)    (Forward: tx_pkts + rx_replies == TCX ingress)
                        (Reverse: rx_pkts              == BPF_NETKIT_PEER)
```

- **Design points**:
  1. The sending side (`vtx` ↔ `vdut`) is fixed to a multi-queue `veth` (`numtxqueues 8 numrxqueues 8`), and `pass-through XDP` (`-xdp-pass-dev vdut`) is attached to `vdut` to enable the NAPI path of `veth_xdp_xmit`.
  2. Only the receive-side boundary (`edut` ↔ `erx`) is swapped between `veth` / `netkit-l2` / `netkit-l3` / `netkit-bpf`, so the pure difference at the receive-side boundary can be measured while the sending conditions stay 100% the same.
  3. Along with throughput (Goodput / CPS), `/proc/net/softnet_stat` (`Softnet/seg`, `Softnet/conn`) and `--tcp-flow-report` are collected, which verifies both the number of backlog queue traversals and that the counts of all flows match.

### 3.2 Pattern 2: Asymmetric Topology on Two Physical Nodes (100GbE / 400GbE)

The setup used in [docs/ja/scripts/bench_netkit_realnic.sh](../../../ja/scripts/bench_netkit_realnic.sh).

```
+----------------------------+            +----------------------------------------------------+
| Sender Node (Node 1)       |            | Receiver DUT Node (Node 2)                         |
|                            |            |                                                    |
|  xdperf (Native XDP)       | 100G/400G  | Physical NIC (mlx5 etc.)  Receiver Pod netns (b-rx)|
|  - ip_id: "flow" (GRO ON)  |============| - TCX ingress          edut  erx:                  |
|  - ip_id: "shared"(low GRO)|  Physical  |  (bpf_redirect_peer   ====== - xdperf-sink         |
|  - --tcp-flow-report       |    link    |   + fwd 5-tuple count)  ▲    (or --tcp-server)     |
+----------------------------+            |                         │                          |
                                          |                BPF_NETKIT_PEER                     |
                                          |               (bpf_redirect_neigh + rev count)     |
                                          +----------------------------------------------------+
```

- **Design points**:
  1. Physical NICs (`mlx5_core` and others) have strong NAPI GRO, so sending only `ip_id: "flow"` with few flows coalesces 8–10 segments into one super-skb at the ingress and hides the later `veth` vs `netkit` difference. **Do not touch the receiver's (DUT's) `ethtool` offload settings at all; on the sender, switch between `ip_id: "flow"` (GRO enabled) and `ip_id: "shared"` (GRO suppressed), or change the number of concurrent flows (1 → 256), and measure both.**
  2. To measure end-to-end performance up to a Linux socket application, use `xdperf-sink`. To measure the limit of the datapath itself beyond the CPU limit of socket-layer `read()` (about 110 Gbps), put `xdperf --tcp-server` (the XDP responder) or several listeners on the peer.

### 3.3 Pattern 3: Recommended Topologies and Required Settings for Kubernetes + Cilium

When Cilium runs on a Kubernetes cluster, use one of the following setups depending on whether Cilium's `bpf.datapathMode` is **`veth` (the default)** or **`netkit` (`netkit` / `netkit-l2`)**.

#### (A) Cilium with `bpf.datapathMode=veth` (Standard Mode)
Deploy both the sender and the receiver as ordinary Kubernetes Pods (on separate worker nodes). You can then test directly from `eth0 (veth)` inside the sender Pod through the `cil_from_container` hook.

```
[Worker Node 1 (Sender)]                        [Worker Node 2 (Receiver)]
+-----------------------------------+           +-----------------------------------+
| Client Pod (privileged: true)     |           | Server Pod                        |
|  xdperf (--xdp-mode generic)      |           |  xdperf-sink (or --tcp-server)    |
|         │                         |           |         ▲                         |
|       eth0 (veth)                 |           |       eth0 (veth)                 |
+---------║-------------------------+           +---------║-------------------------+
          ║ veth pair                                     ║ veth pair
+---------║-------------------------+           +---------║-------------------------+
|       lxcXXX (* GRO on required!) |           |       lxcYYY                      |
|         ▼                         |           |         ▲  │                      |
|  [cil_from_container] (fwd count) |           |         │  ▼ [cil_from_container] |
|         │                         |           |  [cil_to_container]  (rev count)  |
|         ▼ (Native Routing/VXLAN)  |           |         ▲                         |
|  Physical NIC / eth0 =============|===========|====> Physical NIC / eth0          |
+-----------------------------------+           +-----------------------------------+
```

- **Three required settings (without them, no packets are sent)**:
  1. **Enable GRO on the host-side `lxcXXX` of the sender node with `ethtool -K lxcXXX gro on`**: By default Cilium turns GRO `off` on the host-side `lxc*` interfaces, but the Linux kernel's `veth_xdp_xmit()` is designed to drop every live frame when the peer has neither XDP nor GRO (`rq->napi == NULL`). So turn `gro on` only on the `lxcXXX` that faces the sender Pod.
  2. **Pass `--xdp-mode generic` to `xdperf` inside the sender Pod**: Cilium attaches TCX (`cil_from_container`) to `lxc*` and attaches no XDP, so `native` mode on the Pod side leaves `veth_xdp_flush()` unable to wake the peer's NAPI. With `--xdp-mode generic`, packets go through `dev_queue_xmit()` and reliably enter `cil_from_container`.
  3. **Set `socketLB.hostNamespaceOnly=true` when the destination is a `ClusterIP` (Service)**: The default Socket-LB hooks the `connect()` syscall, so the SYNs that XDPerf sends without a socket go out untranslated. Direct Pod-to-Pod traffic works as is **when you give the Pod IP directly**. To go through the Service LB, set `socketLB.hostNamespaceOnly=true` to enable per-packet Service translation.

#### (B) Cilium with `bpf.datapathMode=netkit` (or `netkit-l2`)
An ordinary Pod's `eth0` becomes `netkit` (no `.ndo_xdp_xmit` support). Keep the receiver an ordinary Cilium `netkit` Pod, and choose **2A** or **2B** below for the sender.

- **Setup 2A (fastest; load injected from 100G/400G hardware or from another node)**:
  - **Make the sender Pod a `hostNetwork: true` Pod on Worker Node 1 (or a Pod given an SR-IOV VF through Cilium DRA / Multus)**, and send with `--xdp-mode native` from the node's physical NIC / VF (or the `eth0` of a `kind` node).
  - **Make the receiver Pod an ordinary Cilium `netkit` Pod on Worker Node 2.** This lets you test, at full rate, the path from the receiving node's physical NIC (`cil_from_netdev` → `bpf_redirect_peer`) to the receiver Pod's `netkit`, and the return path through `BPF_NETKIT_PEER` (`cil_from_container`).
- **Setup 2B (East-West test that passes through the Pod's `cil_from_container` on both the sender and the receiver)**:
  - Use Cilium's per-node configuration (`CiliumNodeConfig`) to set **Worker Node 1, the sender, to `datapath-mode: veth`** and **Worker Node 2, the receiver (DUT), to `datapath-mode: netkit`**:
    ```yaml
    apiVersion: cilium.io/v2
    kind: CiliumNodeConfig
    metadata:
      name: netkit-dut-node
      namespace: kube-system
    spec:
      nodeSelector:
        matchLabels:
          kubernetes.io/hostname: worker-node-2
      defaults:
        datapath-mode: netkit
    ```
  - The sender Pod (Worker Node 1) can then send as an ordinary Pod from `veth` through `cil_from_container`, and the receiver Pod (Worker Node 2) can receive and reply as a real Cilium `netkit` Pod.

#### (C) Quick Reference for Choosing a Kubernetes + Cilium Topology

| What to Measure | Sender Pod (`xdperf`) Placement | Receiver Pod (`xdperf-sink`) Placement | Key Required Setting |
|---|---|---|---|
| **1. Standard Cilium (`veth`) Pod-to-Pod Traffic & Plugins** | Ordinary Pod (`veth`) on Worker 1<br>`--xdp-mode generic` | Ordinary Pod (`veth`) on Worker 2 | `ethtool -K lxcXXX gro on` on the sender node's `lxcXXX` (`socketLB.hostNamespaceOnly=true` if going through a Service) |
| **2. Maximum Performance of Cilium `netkit` Mode (Including 100G/400G Hardware)** | **`hostNetwork: true` Pod** (or **DRA / SR-IOV VF Pod**) on Worker 1<br>`--xdp-mode native` | Ordinary Pod (**`netkit`**) on Worker 2 | Send with native XDP from the physical NIC / VF, and receive in Worker 2's `netkit` Pod |
| **3. Cilium `netkit` Mode Test Passing Through Pod `cil_from_container` on Both Ends** | Ordinary Pod on Worker 1 (**`veth` node**)<br>`--xdp-mode generic` | Ordinary Pod on Worker 2 (**`netkit` node**) | Use `CiliumNodeConfig` to set Worker 1 to `veth` and Worker 2 to `netkit` (`gro on` for Worker 1's `lxcXXX`) |

---

### 3.4 Multi-Queue `veth` Scaling (UDP 301.5 Mpps / TCP 225.7 Gbps) and Measured Verification on Kubernetes Pods (Dynamic `ethtool -L` & cgroup CPU Limits)

#### (1) Linear Scaling Limit of Multi-Queue `veth` (64 vCPU Xeon 6746E, Linux `6.17.0-41-generic`)

Measured values on a single-host `veth` pair as the `veth` queue count (`numtxqueues N numrxqueues N`) and the XDPerf worker count (`--parallelism N`) increase from `1 → 32`:

| `veth` Queues / Workers | 64B UDP (16,384 Port Sweep, Peer `--recv`) | Stateful Bidirectional TCP (MSS 1448, Peer `--tcp-server` XDP Responder) | TCP Retransmissions (`RTX`) |
|---:|---:|---:|---:|
| **1 queue / 1 worker** | `8.43 Mpps` (`4.32 Gbps`) | `5.19 Gbps` (`0.45 M segs/s`, 16 flows) | **0** |
| **4 queues / 4 workers** | `37.18 Mpps` (`19.04 Gbps`) | `31.10 Gbps` (`2.69 M segs/s`, 64 flows) | **0** |
| **8 queues / 8 workers** | `79.59 Mpps` (`40.75 Gbps`) | `61.09 Gbps` (`5.27 M segs/s`, 128 flows) | **0** |
| **16 queues / 16 workers** | `153.43 Mpps` (`78.56 Gbps`) | `111.90 Gbps` (`9.66 M segs/s`, 256 flows) | **0** |
| **24 queues / 24 workers** | — | `169.73 Gbps` (`14.65 M segs/s`, 384 flows) | **0** |
| **32 queues / 32 workers** | **`301.50 Mpps` (301.5 million pkt per second, `154.37 Gbps`)** | **`225.69 Gbps` (`19.48 M segs/s`, 512 flows)** | **0** |

#### (2) Verifying Dynamic Multi-Queue Expansion with `ethtool -L` of the Default 1-Queue `veth` Created by a Kubernetes CNI, After the Pod Starts

CNIs such as Cilium and Calico initialize the number of active queues (`real_num_tx_queues` / `real_num_rx_queues`) of a Pod's `veth` pair (Pod-side `eth0` ↔ host-side `lxcXXX`) to **`1`** when they create the Pod. However, the Linux kernel's `veth_newlink()` (`drivers/net/veth.c`) allocates queue structures for the host's maximum number of logical CPUs (`num_possible_cpus()`) at creation time, so **a running Pod can be made multi-queue on the fly simply by running `ethtool -L` on both ends, without recreating the Pod or modifying the CNI**.

```bash
# 1. Expand the Pod-side eth0 to 16 queues on the fly
kubectl exec -it <pod-name> -- ethtool -L eth0 rx 16 tx 16

# 2. Find the host-side peer lxcXXX and expand it to 16 queues on the fly (+ GRO on for Cilium veth mode)
IFINDEX=$(kubectl exec <pod-name> -- cat /sys/class/net/eth0/iflink)
HOST_LXC=$(ip -o link | awk -F': ' -v idx="$IFINDEX" '$1 == idx {split($2, a, "@"); print a[1]}')
sudo ethtool -L "$HOST_LXC" rx 16 tx 16
sudo ethtool -K "$HOST_LXC" gro on
```

A `veth` pair was created with `ip link add vtx type veth peer name vrx`, with no queue count given, which matches the CNI default of one queue. Sending on it with 16 workers (256 TCP flows, 3 seconds) gave the following measured comparison:

| Condition (Same `veth` Pair Created with 1 Queue) | Goodput (Gbps) | Data Segs/s | `xdp_xmit_errors` (Ring Overflow Drops) | TCP Retransmissions (`RTX`) | `warnVethQueues` Warning |
|---|---:|---:|---:|---:|---|
| **1A: Send with the CNI Default of 1 Queue (`16w / 256f`)** | `8.79 Gbps` | `0.76 M segs/s` | `10,375` | `25,584` | `True` (warning printed) |
| **1B: Run `ethtool -L <dev> rx 16 tx 16` on Both Ends After Creation** | **`112.61 Gbps (+12.8x)`** | **`9.72 M segs/s`** | **`0`** | **`0`** | `False` |

#### (3) Behavior and Measured Verification When a Kubernetes Pod Has cgroup vCPU Limits (① CFS Quota `cpu.max`, ② Core Pinning `cpuset.cpus`)

When a Kubernetes Pod has a CPU limit (`resources.limits.cpu`), the following **three phenomena** occur depending on how the cgroup enforces the limit. They were verified on a real machine (cgroup v2 / `systemd-run --scope`).

##### Verification A: Throttling Collapse When `--parallelism` Exceeds a Standard CFS Quota (`CPUQuota=200%` = `limits.cpu: "2"`)
Each XDPerf TX worker uses 100% of one core. Inside a cgroup with a 2 vCPU quota (200ms of CPU time per 100ms period), raising the worker count (`--parallelism`) from `2 → 8 → 16` uses up the quota partway through each 100ms period. The CFS scheduler then forcibly freezes all workers, TCP ACK processing and window progress stall, and performance drops sharply:

| cgroup CFS Quota Setting | `--parallelism` (Workers) | Goodput (Gbps) | Data Segs/s | `window_stalls` | Behavior |
|---|---:|---:|---:|---:|---|
| `CPUQuota=200%` (`limits.cpu: "2"`) | **`2` (within the quota)** | **`24.04 Gbps`** | **`2.08 M segs/s`** | `9,791,318` | Continuous sending without freezes |
| `CPUQuota=200%` (`limits.cpu: "2"`) | `8` (4x the quota) | `2.78 Gbps (-88.4%)` | `0.24 M segs/s` | `17,287,522` | Frozen 75ms every period; drops to about 1/9 |
| `CPUQuota=200%` (`limits.cpu: "2"`) | `16` (8x the quota) | `1.49 Gbps (-93.8%)` | `0.13 M segs/s` | `21,577,179` | Frozen 87.5ms every period; drops to about 1/16 |

* **Mitigation**: Under a CFS quota, always set **`--parallelism <= limits.cpu`**.

##### Verification B: Two Pitfalls Under `cpuset.cpus` Core Pinning (Kubernetes CPU Manager `static` Policy, e.g., 4 Cores Assigned as `AllowedCPUs=2,6,10,14`)
1. **`SchedSetaffinity` error (`EINVAL`) with the default `--cpu-mode auto`**:
   - Running the default `--cpu-mode auto --parallelism 4` inside a cgroup limited to `AllowedCPUs=2,6,10,14` picks `CPU 0,1,2,3` from the host-wide `/sys/devices/system/node/node*/cpulist` and calls `SchedSetaffinity`, so it fails immediately with `invalid argument (EINVAL)`:
     ```text
     xdperf client start failed: worker failed: failed to set CPU affinity: invalid argument
     ```
   - **Mitigation**: In a Pod under a `cpuset` limit, pass `--cpu-mode 2,6,10,14` (the value of `/sys/fs/cgroup/cpuset.cpus.effective`) explicitly.
2. **The "Modulo Collision" pitfall of `veth_xdp_xmit()`'s queue selection `cpu % peer_rx_queues`**:
   - The kernel's `veth_xdp_xmit()` decides which RX queue (`xdp_ring`) of the peer (`vrx` / `lxcXXX`) receives a frame by **`sending physical CPU number % number of active peer RX queues`**.
   - If a Pod is assigned the four scattered cores **`CPU 2, 6, 10, 14`** and the peer is set to **`ethtool -L vrx rx 4 tx 4` (4 queues)** to match the 4 workers, then `2%4 = 6%4 = 10%4 = 14%4 = 2`, and **100% of the packets from all 4 workers concentrate on the single `xdp_ring` (256 entries) of `rx_queue_2`, causing ring overflows and heavy retransmission**.
   - Raising the peer's queue count to **`ethtool -L vrx rx 16 tx 16` (16 queues: at least the highest CPU number $14 + 1$)** spreads `cpu % 16` perfectly over 4 independent queues, `2, 6, 10, 14`; drops and retransmissions go to zero, and performance recovers **3.92x**:

| `AllowedCPUs=2,6,10,14` (`--cpu-mode 2,6,10,14`, 4w/64f) | Peer `ethtool -L` Queues | Goodput (Gbps) | `xdp_xmit_errors` | TCP Retransmissions (`RTX`) | Measured Per-Queue RX Packets from Peer `ethtool -S vrx` |
|---|---:|---:|---:|---:|---|
| **3B: 4 Queues, Same as the Worker Count (All Collide at `cpu % 4 == 2`)** | `rx 4 tx 4` | `8.27 Gbps` | `1,936` | `6,713` | **`rx_queue_2: 2,146,911`** (`rx_queue_0: 3`, `rx_queue_1: 2`, `rx_queue_3: 0`) |
| **3C: 16 Queues Where the Remainders Do Not Collide (`cpu % 16 = 2,6,10,14`)** | **`rx 16 tx 16`** | **`32.41 Gbps (+3.92x)`** | **`0`** | **`0`** | **`rx_queue_2: 2,125,632` / `rx_queue_6: 2,079,424` / `rx_queue_10: 2,107,328` / `rx_queue_14: 2,082,898`** |

* **Mitigation**: When `cpuset` assigns non-contiguous CPU numbers $c_1, \dots, c_W$, always set with `ethtool -L` **a queue count $Q$ for which all $c_i \bmod Q$ are different (most reliably, at least the highest CPU number plus one, $\max(c_i) + 1$)**.

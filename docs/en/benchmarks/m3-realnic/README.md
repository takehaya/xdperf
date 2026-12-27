# M3: measured results on ConnectX-7 400G

On 2026-10-23, UDP, TCP and CPS were measured on two 64 vCPU VMs on KVM with ConnectX-7 400G over DAC.
The measured source is **`9e66b63` (v0.22.0 + #152, the same code as v0.23.0)**, and every condition used the same existing build.
The environment differs from the [existing 100G benchmark](../../benchmark_realnic.md), so the results are recorded separately.
The aggregates are in [summary.csv](../../../ja/benchmarks/m3-realnic/summary.csv).

The headline values for talks use the 30-second sustained transfers for TCP and about 30 seconds of measured receive processing for UDP.
Each condition was measured once, and run-to-run variance was not evaluated.

| Target | Headline value | Conditions |
|---|---:|---|
| TCP / Linux peer | 318.9 Gbps | 30 s, 32 workers, 256 flows, window 128, 1,442 packets retransmitted |
| TCP / XDP peer | 239.6 Gbps | 30 s, 48 workers, 64 flows, window 32, 0 retransmissions |
| UDP / 64 B | 112.4 Mpps | About 30 s, 32 workers, 256-port RSS, mean of receive processing |
| UDP / 512 B | 273 Gbps | About 30 s, 32 workers, 256-port RSS, mean of receive processing, excluding FCS |
| CPS / XDP peer | 49,996.57 CPS | 30 s, 16 workers, 256 slots, 1 s quarantine, 1 KiB per connection |

## Test environment

| Item | Both VMs |
|---|---|
| Date measured | 2026-10-23 (JST) |
| Source / build | `9e66b63`, Go 1.25.5. The binary reports its version as `dev, none, unknown, unknown` |
| SHA-256 of the `xdperf` binary | `11be3d913fb8338fe4345b4bc45797d31c68ee53f62d59078b33eaf03669163c` (same on both VMs) |
| Virtualization / CPU | KVM, 64 vCPU, Intel Xeon 6746E, 1 NUMA node |
| Kernel | `6.17.0-41-generic` |
| NIC | ConnectX-7 MT2910 |
| Driver / FW | mlx5_core `26.01-1.0.0`, FW `28.47.1026 (MT_0000001244)` |
| Link | 400000 Mb/s, full duplex. There is no LLDP neighbor information, so whether the link is direct or goes through a switch is not confirmed |
| PCIe | 16 GT/s ×16 according to the boot log, available bandwidth 252.048 Gb/s |
| MTU / queues | MTU 1500, Combined 63 |
| XDP | native, sending with XDP_LIVE_FRAME |

This vIOMMU environment needed `iommu=pt`.
400G is the link speed; it does not show the sustained transfer capacity, which also depends on the PCIe bandwidth and on the measurement conditions below.

## UDP: generated, NIC-sent and received counts

The traffic was IPv4/UDP from `simpleudp.go`, with an L2 frame length of 64 B (excluding FCS) and a 22 B payload.
The source port was 10000 in the fixed condition and swept 10000 to 10255 in the RSS condition.
Sending used `--infinite --count 4096`, batch size 64 and no PPS limit, and the peer ran XDPerf in receive mode.

| Workers / ports | Send time s | BPF generated Mpps | NIC sent | Received | Received Mpps | RX queues used |
|---|---:|---:|---:|---:|---:|---:|
| 1 / fixed | 16.088 | 3.194 | 51,380,224 | 51,380,224 | 3.194 | 1 |
| 4 / fixed | 17.242 | 14.474 | 249,561,088 | 249,287,104 | 14.458 | 1 |
| 16 / fixed | 17.742 | 41.913 | 743,608,171 | 257,814,466 | 14.531 | 1 |
| 16 / 256 ports (RSS) | 17.730 | 39.798 | 677,849,763 | 677,849,642 | 38.231 | 30 |

In the RSS condition, the counts at each stage were as follows.

| Stage | Packets | Taken from |
|---|---:|---|
| BPF generated | 705,623,680 | `tx_packets` in the client summary |
| NIC sent | 677,849,763 | Before/after difference of `tx_xdp_xmit` in the sender's `ethtool -S` |
| Received | 677,849,642 | `rx_packets` in the peer's summary |

The gap from generated to NIC sent was 27,773,917 (3.936% of the generated count), and the gap from NIC sent to received was 121.
XDPerf's TX statistics are counted before the BPF program returns `XDP_TX`, so they differ from the NIC's real send count.
What happens to the packets after that is not reflected in `diff_errors` or `checksum_errors`, so both counters being 0 does not mean that every packet was delivered.

In the same RSS condition, the PAUSE frames received by the sender (`rx_pause_ctrl_phy`) and the PAUSE frames sent by the peer (`tx_pause_ctrl_phy`) each increased by 794,439.
`tx_xdp_full` increased by 1,887,454, but this is the number of times the send queue was full, and it is not treated as a count of lost packets.
Backpressure from the peer may also play a part, so the gap from the generated count is not taken as confirmed drops or as a limit of the sending CPU.
NIC counters also differ in background traffic, sampling interval and what the driver counts, so delivery is checked against the receive side.

In the 16-worker condition with a fixed port, receiving concentrated on one queue, and `rx_out_of_buffer` increased by 485,793,705.
In the RSS condition, receiving spread over 30 of the 63 queues, and the same counter increased by 121.

## Additional sustained UDP measurements

With source ports 10000 to 10255, `--infinite --count 4096` and no PPS limit, L2 lengths (excluding FCS) of 64 B and 512 B were measured.
The NIC-sent values in the table below are the before/after difference of the physical counter `tx_packets_phy`, a different source from `tx_xdp_xmit` in the earlier table.
Receive Mpps and receive Gbps are the peer's processed packet and byte counts divided by the send time, and the Gbps excludes FCS.

| Workers / L2 length B | Send time s | BPF generated Mpps | NIC sent Mpps | Receive processed Mpps | Receive processed Gbps |
|---|---:|---:|---:|---:|---:|
| 32 / 64 | 30.679 | 112.447 | 112.444 | 112.442 | 57.571 |
| 32 / 512 | 30.698 | 66.764 | 66.764 | 66.764 | 273.466 |
| 48 / 64 | 30.526 | 117.365 | 109.147 | 109.146 | 55.883 |

At 64 B, 48 workers generated more packets but processed fewer on receive, so the headline value uses 32 workers.
With 32 workers / 64 B, `tx_xdp_full` increased by 5,662 and the receiver's `rx_out_of_buffer` by 55,949, and the generated and received counts differ.
With 32 workers / 512 B, neither counter increased, but PAUSE increased by 98,817 on both sides, about 2.701 seconds.

The steering miss with UDP 1500 B is under investigation.

## Finite TCP transfers

`tcpflow.go` targeted 4 GiB in total, with `min(flows, 16)` workers and a duration limit of 18 seconds.
MSS 1448 B, `window_segs=32`, RTO 200 ms.
The peer was the XDP TCP responder or the Linux xdperf-sink.

| Peer | Flows | Load time s | ACKed B | Gbps | done / failed | Retransmitted packets | window_stalls |
|---|---:|---:|---:|---:|---:|---:|---:|
| XDP | 1 | 11.451259 | 4,294,967,296 | 3.001 | 1 / 0 | 0 | 58,448,323 |
| XDP | 16 | 0.553220 | 4,294,967,296 | 62.109 | 16 / 0 | 0 | 30,954,391 |
| XDP | 256 | 0.603646 | 4,294,967,296 | 56.920 | 256 / 0 | 0 | 68,751,761 |
| Linux | 1 | 18.000825 | 2,343,831,264 | 1.042 | 1 / 0 | 0 | 123,007,864 |
| Linux | 16 | 0.803586 | 4,294,967,296 | 42.758 | 16 / 0 | 0 | 116,017,031 |
| Linux | 256 | 0.504484 | 4,294,967,296 | 68.109 | 256 / 0 | 2,802 | 36,205,682 |

The 42.758 to 68.109 Gbps with many flows are means over finite transfers that ended in about 0.5 to 0.8 seconds, not sustained performance.
Linux with 1 flow ended when it reached the duration and got only 54.57% of the 4 GiB target.
`done=1` from a normal close does not mean that the target byte count was reached.
`window_stalls` is the number of send decisions in which the next segment did not fit in the usable send window; it is not a stall time or a count of lost packets.

In all 6 conditions, the number of rows in the flow CSV matched the configured flow count, and every row was done.
The sum of `bytes_acked` in the CSV, the ACKed amount in the client summary and the receiver's byte count matched.
The sum of `tx_rtx` in the CSV also matched the retransmission count in the summary.

## 30-second sustained TCP transfers

`tcpflow.go` ran with `bytes:"0"`, connections left out, a duration of 30 seconds, MSS 1448 B and RTO 200 ms, and sent without reopening connections.
The CPU mode was `auto`, RSS and offloads kept their existing settings, and the XDP responder used `ack_every=1`.
Mean Gbps is the ACKed amount after the drain divided by the load time, and steady Gbps is the median of the per-second values from second 2 to second 29 of the load.

### First sustained measurement with window 32

16 workers in every condition.

| Peer | Flows | Mean Gbps | Retransmitted packets | window_stalls |
|---|---:|---:|---:|---:|
| XDP | 16 | 103.210 | 0 | 2,674,556,573 |
| XDP | 64 | 205.532 | 0 | 467,392,160 |
| XDP | 256 | 56.592 | 0 | 4,615,137,809 |
| Linux | 16 | 62.947 | 0 | 5,791,901,916 |
| Linux | 64 | 81.372 | 0 | 5,190,657,182 |
| Linux | 256 | 151.968 | 3,046 | 3,281,547,474 |

### Comparing send windows

Each cell is mean Gbps / retransmission rate (retransmitted packets ÷ data segments).
"Not measured" means the run was not done, and ¹ marks a value reused from the first sustained measurement above.
The 207.683 Gbps for XDP with 64 flows / window 32 comes from a later measurement and is distinct from the 205.532 Gbps of the first one.

| Peer | Flows / workers | Window 32 | Window 64 | Window 128 | Window 256 |
|---|---|---:|---:|---:|---:|
| XDP | 1 / 1 | 2.898 / 0% | 5.905 / 0% | 9.329 / 0% | Not measured |
| XDP | 16 / 16 | 103.210 / 0%¹ | 134.061 / 0% | 163.512 / 0% | Not measured |
| XDP | 64 / 16 | 207.683 / 0% | 218.367 / 0% | 223.410 / 0% | Not measured |
| Linux | 1 / 1 | 1.309 / 0% | 2.362 / 0% | 1.990 / 0% | 5.805 / 0% |
| Linux | 16 / 16 | 62.947 / 0%¹ | 103.875 / 0% | 169.004 / 0% | 264.605 / 0% |
| Linux | 64 / 16 | 81.372 / 0%¹ | 131.887 / <0.000001% | 206.229 / 0.000008% | 279.340 / 0.000043% |

For XDP with 64 flows, window 64 reached 97.7% of window 128.
For Linux with 64 flows, windows 64/128/256 gave 1/45/310 retransmissions, and the receiver's `TCPRcvQDrop` increased by 1/1/2.
This does not meet the condition that the retransmission rate and drops do not get worse as the window grows, so the default window stays at 32.
Linux with 1 flow did not improve steadily across windows 64 and 128, and the variation of single runs also remains.

### Additional comparison of worker and flow counts

| Peer | Workers / flows / window segments | Mean / steady Gbps | Retransmitted packets |
|---|---|---:|---:|
| XDP | 16 / 64 / 32 | 207.683 / 208.462 | 0 |
| XDP | 32 / 64 / 32 | 237.496 / 238.445 | 0 |
| XDP | 48 / 64 / 32 | 239.575 / 240.488 | 0 |
| XDP | 16 / 128 / 32 | 129.810 / 130.075 | 0 |
| XDP | 16 / 256 / 32 | 57.192 / 57.181 | 0 |
| XDP | 16 / 256 / 128 | 62.901 / 60.889 | 2,234 |
| XDP | 32 / 256 / 32 | 190.897 / 188.147 | 0 |
| Linux | 16 / 256 / 128 | 300.911 / 302.514 | 4,505 |
| Linux | 32 / 256 / 128 | 318.920 / 320.367 | 1,442 |

In every sustained condition, started = established = done = peer accepted = closed = the configured flow count, and failed = active at the end = 0.
The checks were that every row of the flow CSV is done, that the sum of the ACKed amounts = the client summary = the received amount, and that the sum of retransmissions = the summary.

### Isolating the drop with 256 XDP flows

With 16 workers / window 32, going from 64 to 256 flows raised `window_stalls / data_segments` from 0.73 to 31.03 and `idle_iterations / data_segments` from 0.08 to 3.56.
With 256 flows, the PAUSE frames received by the sender and sent by the peer both increased by 77,406, about 4.189 seconds.
Widening the window to 128 gave only a mean of 62.901 Gbps (about a 10% improvement), with 2,234 retransmissions and 892,305 receiver-side `rx_xdp_tx_full`.
32 workers / window 32 improved to 190.897 Gbps, but PAUSE lasted about 7.420 seconds.

Sustained receive CPU use of 90% or more was not observed.
In the sender's perf sample shares, going from 64 to 256 flows moved `tcp_tx_decide_mixed` from 0.46 to 1.72% and spin unlock from 8.43 to 10.98%, but these include the loop that waits to send, so they are not used to pin down the cause.
The candidate search looks at most 8 entries; the implementation does not scan all 256 flows every time.
Limits in send processing and pressure on the receive side were observed, but the contributions of the CPU, PCIe and NIC internals are not determined.
Since 318.920 Gbps was observed with the Linux peer, the PCIe 252.048 Gb/s in the boot log is not treated as a common measured upper limit.

### Window and ACK observation for one Linux flow

In an earlier additional investigation with 1 worker / 30 seconds, window 32 gave 0.894 Gbps and window 128 gave 2.293 Gbps, both with 0 retransmissions.
The fexit observation for window 128 captured only RX ACKs, and the in-flight amount was read from the spin-locked flow map about every 1 ms.
Over 12,000 ACKs (3.327 seconds), the ACK interval had a median of 156.4 µs and a 95th percentile of 301.4 µs, and the ACK advance averaged 118,905 B (82.12 MSS).
The advertised window after window scaling was 1,030,144 to 1,139,712 B, and in-flight had a median of 112,944 B and a maximum of 185,344 B, reaching the configured window of 128×1448 B.

An advertised window larger than the send window, with no retransmissions, is consistent with the explanation that the flow is limited by the small send window and by waiting for coalesced ACKs to return.
However, the ACK/in-flight capture for window 32 failed, and only window 128 carried several seconds of observation load, so this is not a strict comparison that changes only the window.
The effect specific to GRO, where the ACK delay arises and the contribution of VM scheduling are not determined.

## CPS and the port quarantine limit

Measured with the Linux xdperf-sink as the peer, 256 slots, 16 workers, 1024 B per connection, `connections=0`, a 10-second port quarantine and 30 seconds per run.

| Target CPS | Measured started / established / completed CPS | started = established = completed = peer accepted = closed | ACKed = received bytes | cps_unmet |
|---:|---:|---:|---:|---|
| 1,000 | 999.981 | 30,000 | 30,720,000 | false |
| 5,000 | 4,999.855 | 150,000 | 153,600,000 | false |
| 20,000 | 5,553.441 | 166,608 | 170,606,592 | true |

In every condition, failed, retransmissions, window_stalls and the peer's active count at the end were 0.
The 55,536 source ports 10000 to 65535 are each quarantined for 10 seconds, so the expected upper limit is `55,536 / 10 = 5,553.6 CPS`, which agrees with the measured value.
In the 20,000 CPS condition, out of 600,000 start opportunities, 416,486 were skipped for the quarantine, 16,852 skipped by the scan, 54 late, 0 busy and 0 service.
The roughly 5,553 CPS is the port limit set by this quarantine, and the CPU limit of the send engine was not measured.

### Additional measurement with a 1-second quarantine

Measured with the XDP responder as the peer, 256 slots, 16 workers, 1 KiB per connection, a 1000 ms quarantine and 30 seconds per run.
CPS is within the load period, and the connection counts and ACKed amounts are the values after the drain ended.

| Target CPS | Started / established / completed CPS | Final started = established = completed = accepted = closed | ACKed = received B | late | cps_unmet |
|---:|---|---:|---:|---:|---|
| 10,000 | 9,999.94 / 9,999.94 / 9,999.87 | 299,999 | 307,198,976 | 1 | true |
| 20,000 | 19,999.03 / 19,999.03 / 19,999.03 | 599,991 | 614,390,784 | 9 | true |
| 50,000 | 49,996.57 / 49,996.57 / 49,996.57 | 1,499,917 | 1,535,915,008 | 83 | true |

In every condition, skips for busy, quarantine, scan and service, retransmissions, RSTs, failed and active at the end were 0.
The only skips were late, so `cps_unmet=true`, but even the 50k condition reached 99.99% of the target.
The roughly 5,553 CPS with the 10-second quarantine is a limit set by the conditions; with the 1-second quarantine, rates up to 50k were confirmed.
The CPS limit of the sender has not been identified.

## Known verifier warnings

On kernel 6.17.0-41, range inference reports `REG INVARIANTS VIOLATION` in `xdp_rx_tcp_mixed` at `src/xdp_tcp_decap.h:21` (`off + 4 > end` in GENEVE option parsing) and in the encap code at `src/xdp_tcp_encap.h:86` (`if (j < l4 - off)`), but the load succeeded.
Loading separately the 11 programs used by an ordinary single TCP flow gave 36 encap warnings each in `xdp_tx_tcp_mixed` and `xdp_rx_tcp_mixed`, and 17 decap warnings in `xdp_rx_tcp_mixed`.
The other 9 programs had 0 warnings, and on kernel 7.0.0-38 all 11 programs loaded with 0 warnings.
The separate loads did not attach or send, and the warnings were read from the verifier log of the successful load, so new warnings in dmesg alone cannot tell whether they occur.
This comparison does not establish runtime safety or where the kernel fixed the issue.

## Data sources

The original report is in the sections "v0.22.0 実測" (v0.22.0 measurements), "追加調査" (additional investigation) and "性能測定 (続き)" (performance measurements, continued) of `M3_REPORT_v022.md`, and the raw data was saved in `out/m3/v022-run/`, `out/m3/v023-extra/` and `out/m3/v023-perf/` of the measurement repository.
This repository holds only the aggregate CSV, without the raw logs or the large health logs.
The aggregates were checked against the saved `summarize.py` and `summary.json` and the following inputs.

- `udp-*.json` and `udp-*-server.json`: BPF generated count, send time and received count.
- `*-before-host{1,2}.snapshot` and `*-after-host{1,2}.snapshot` of each condition: before/after differences of `ethtool -S`. PAUSE also comes from these.
- `tcp-*.json` and `tcp-*.csv`: load time, ACKed amount, completion state and retransmission count. The received amount was checked against the peer JSON or the JSON at the end of the server log.
- `cps-*.json` and the JSON at the end of the server log: connection counts, received amount and skips for the port quarantine.

The additional measurements were checked against `summary.json` and `udp-summary.json`, and also against the original client JSON, the flow CSV, the peer JSON or the JSON at the end of the log, and the NIC snapshots.
The window and worker comparisons correspond to `ledger-checks.json`, `diagnostics.json` and `profile-summary.json`, the single-flow observation to `ack-summary.json`, and the warnings to `verifier-summary.json` and `verifier-locations.json`.
The 2 conditions where the first perf capture failed were left out of the main comparison and replaced by the later `perf-diag-*`.
The condition names in the CSV match the prefixes of the raw data in each directory; the 11 conditions of the additional investigation and the later 26 TCP and 3 UDP conditions were appended.

UDP Mpps is the generated or received count divided by the client's `elapsed_seconds` and by `10^6`.
Receive Mpps is converted to the same send time, so it differs from the RX PPS in the server summary, which includes waiting time.
TCP Gbps is `bytes_acked × 8 / load_seconds / 10^9`, and CPS is the number of starts, establishments and completions within the load period divided by `load_seconds`, with the drain and linger excluded from the time.
The unrounded times and the integer counters behind the tables are kept in `summary.csv`, and columns that do not apply are left empty.
In the CSV, `実測_CPS` is the started CPS, and `実測確立_CPS` and `実測完了_CPS` are the established and completed CPS within the load period; they are not recomputed from the completed connection count after the drain.
Additional columns record the measurement category, send window, quarantine time, L2 length, UDP receive Gbps and steady TCP Gbps.

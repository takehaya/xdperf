# Design: XDP TCP stream mode (`--tcp`)

Status: M1/M2 implemented (the IPv4, IPv6 and VLAN cases pass on veth, `examples/tcpstream`). The XDP responder (`--tcp-server`, section 12) is implemented. Section 13 covers the fixes for the code review (OCR round 1). Validation on real 100G hardware (M3) has not been done.
For usage, see [tcp_stream.md](tcp_stream.md).
Sections 1 to 11 record the initial design: the CLI and the send and receive procedures of the standalone `--tcp`. The current client has been merged into the mixed path described in section 17.
The map table in section 3 and `--tcp-server` in section 12 describe the current implementation. Sections 13 to 15 describe the fixes to the initial state machine.
Mixed mode handles QinQ, multiple destinations, tunnels, Timestamps, payload patterns and per-flow source IPs through separate entry points.
For the current mixed API, see the [usage guide](mixed_variants.md) and the [template design](design_tcp_flow_template.md).

## 1. Goals and scope

Like iperf3, XDPerf opens several TCP connections **against a real Linux TCP stack (any TCP sink)**, sends data in one direction and closes the connections with FIN,
all in XDP (BPF_PROG_RUN live frames + XDP_TX).
It does not use kernel TCP sockets at all.

Metrics we want:

- Connections established, connections completed (FIN completed), and failures (RST / SYN timeout)
- Goodput (bps) computed from ACKed bytes, segments sent, and retransmissions
- These shown next to the existing TX/RX statistics (pps, Mbps)

### Scope (first spike)

| Item | Scope |
|---|---|
| L3 | IPv4 and IPv6 (one or the other per run, not per flow) |
| L2 | Ethernet, optionally with a single 802.1Q tag (`--tcp-vlan-id`). QinQ is out of scope |
| Direction | One-way data from client to server. Data from the server is only ACKed and then discarded |
| Control | Fixed window (the smaller of N segments in flight and the peer's receive window). No congestion control |
| Retransmission | RTO timeout and three duplicate ACKs. Retransmission is go-back-N from `snd_una` |
| Options | The SYN carries MSS and Window Scale. The receive side parses MSS and Window Scale in the SYN-ACK. SACK and Timestamps are not used |
| Payload | All zeros (to make the checksum O(1); see below) |
| Peer | Any sink on a standard Linux TCP stack (`socat`, the bundled `xdperf-sink`; not iperf3), or the XDP responder `xdperf run --tcp-server` (section 12) |
| Device | TX (live frames) and RX (XDP attach) share one `--device`. A separate `--rx-device` is out of scope |
| Next-hop resolution | ARP for IPv4, NDP for IPv6. Both look up the kernel neighbor cache over netlink (reusing the existing code in `pkg/plugin`) |

### Non-goals (not in this round)

QinQ, SACK, dynamic windows and congestion control, bidirectional data, multiple requests over keep-alive,
compatibility with the iperf3 control protocol, defining TCP packets directly in a plugin (WASM), and a separate `--rx-device`.
Specifying templates and send volumes from Wasm is implemented as mixed mode and is described in section 16.
These non-goals apply only to the standalone `--tcp`.
They will be considered later. In particular, a mode that keeps reconnecting on a new port after each close (connection rate measurement)
fits into this state machine as it is, so it is planned as the second stage.

## 2. Overall structure

```
Go (pkg/xdperf/tcp.go)
  ├── build the template frame (Eth/IPv4 or IPv6/TCP + mss bytes of zero payload)
  ├── initialize tcp_cfg_map / tcp_flow_map / tcp_cpu_state_map
  ├── attach xdp_rx_tcp to --device
  ├── loop bpf_prog_run(xdp_tx_tcp, live frames) on each worker CPU
  └── show statistics, detect completion, request drain (send FIN)

XDP
  ├── xdp_tx_tcp : on each call from live frames, picks one flow owned by this CPU,
  │               builds a SYN, data, FIN or retransmission according to its state, and returns XDP_TX.
  │               If there is nothing to send, returns XDP_DROP (no frame is sent).
  └── xdp_rx_tcp : handles only received packets that belong to test flows, and updates the flow state.
                   If a reply (ACK) is needed, rewrites the received frame and returns XDP_TX; otherwise XDP_DROP.
                   Anything outside the test flows gets XDP_PASS (other traffic is not affected).
```

The design has three key points.

1. **No timers.** Every client action is triggered either by one iteration of the TX loop or by one received packet.
   The TX loop detects timeouts from the difference between `bpf_ktime_get_ns()` and `last_send_ns`.
2. **The kernel TCP stack never sees test packets.** `xdp_rx_tcp` always consumes received packets of test flows with TX or DROP.
   If it passed them, the kernel, which has no socket for them, would answer with RST and break the server-side connection.
3. **Flow state lives in a shared ARRAY map, and `bpf_spin_lock` serializes updates between TX and RX.**
   The locked section only reads and writes state; packet helpers are called after the lock is released.

## 3. Data structures (src/xdp_tcp.h)

The authoritative definitions of the structs and maps are in [src/xdp_tcp.h](../../src/xdp_tcp.h).
The struct excerpts of the initial design differ from the current ABI, so they are replaced with the table below.

| Struct or map | Current role |
| --- | --- |
| `tcp_flow` / `tcp_flow_map` | ARRAY, up to 2,097,152 flows. Holds the spin lock, the state, seq and the 64-bit send volume, the per-flow IPv4 ID, the template_id for mixed mode, the Timestamp state, and the send and receive records |
| `tcp_cfg` / `tcp_cfg_map` | ARRAY of 1. Holds the addresses, port_base, MSS, retransmission settings, drain/abort, vlan_id/vlan_pcp, pseudo_sum, and the L2/IP hdr_tmpl |
| `tcp_cpu_state` / `tcp_cpu_state_map` | PERCPU_ARRAY of 1. Holds first, stride, count, cursor and the shared IPv4 ID counter |
| `tcp_stats` / `tcp_stats_map` | PERCPU_ARRAY of 1. Holds the counters for SYN, data, ACK, retransmissions, completions, failures, build errors and so on |
| `tcp_template` / `tcp_template_map` | Per-group templates. ARRAY of 16 entries |
| `tcp_src_ip_map` | The source IPs of a group with duplicates removed, and their pseudo-header sums. When `src_ip_id` is 0, the template's value is used |
| `tcp_port_group_map` / `tcp_rx_ip_map` | In runs that include two-dimensional groups, the group is selected from the inner destination port of the received packet; for two-dimensional groups, the destination IP is also used to look up the flow |
| `tcp_payload` / `tcp_payload_map` | Per-group patterns and partial sums for mixed mode. 16 entries |

`bpf_spin_lock` cannot be placed in a PERCPU map, so `tcp_flow_map` is a shared ARRAY.
`tcp_flow` is 224 bytes, so at the maximum of 2,097,152 entries the values take 448 MiB.
`TF_SKIPPED` marks a flow that had not connected by the time drain/abort started.
`tx_pkts`, `tx_data`, `tx_rtx`, `rx_pkts` and `rx_replies` are used for the `--tcp-flow-report` records.

With repeated connections, `tcp_slot_map` is used: each worker looks up the current flow index from the slots it owns.
Without repetition, the flow is selected by `flow_idx = first + cursor * stride`. With parallelism P, CPU slot k owns
`k, k+P, k+2P, ...`. Only the TX side owns flows; RX takes the lock and updates them on whatever CPU
NAPI runs on.

## 4. TX program `xdp_tx_tcp`

For the input frame of live frames, Go allocates the template one byte larger than the longest data or SYN frame.
This forces a size adjustment on every call and avoids a reused page keeping its previous length.
MACs, IP addresses, the destination port, TTL and so on are used as they are in the template; only the fields below are written each time.

| Field written | Reason |
|---|---|
| TCP src port, seq, ack, flags, doff, window, checksum | They vary with the flow and the state |
| TCP option area (l4_off+20 .. +27) | MSS+NOP+WS in a SYN, zero otherwise (cleared explicitly because of buffer reuse, described below) |
| IPv4: total length, id, header checksum | The length changes |
| IPv6: payload length | The length changes. The IPv6 header has no checksum |

Steps:

1. Look up `tcp_cfg`, `tcp_cpu_state` and `tcp_stats`.
2. Look at up to `TX_SCAN` (8) owned flows in order and pick the first one that has something to send. If none has anything to send, `idle_iters++` and return XDP_DROP.
3. Lock the flow, decide the action, update the state, copy the values needed to send (seq, ack, flags, len) to the stack, and unlock.

   | State | Condition | Action |
   |---|---|---|
   | CLOSED | not draining | Send a SYN. `iss` is derived from flow_idx and a random value chosen at startup. state=SYN_SENT |
   | SYN_SENT | now - last_send > rto | Retransmit the SYN. `syn_retries++`; FAILED when the limit is exceeded |
   | ESTABLISHED | `rtx_pending` or (snd_una != snd_nxt and now - last_send > rto) | Set `snd_nxt = snd_una` and retransmit (the first segment of go-back-N). `rtx_segs++` |
   | ESTABLISHED | bytes remain and in_flight + len <= min(window_segs*mss, snd_wnd) | Data segment. len = min(mss, remaining). `snd_nxt += len` |
   | ESTABLISHED | no bytes remain (or draining) and snd_una == snd_nxt | FIN+ACK. `snd_nxt += 1`, state=FIN_WAIT_1 |
   | FIN_WAIT_1 | now - last_send > rto | Retransmit the FIN |
   | Otherwise | | Do nothing (move to the next flow) |

4. Set the frame length to `hdr_len + len` (+ 8B of options for a SYN) with `bpf_xdp_adjust_tail`.
5. Write the header fields with `bpf_xdp_store_bytes`.
6. Checksums:
   - IPv4 header: add up the 20B in an unrolled loop (no `bpf_loop` needed). Not needed for IPv6.
   - TCP: add up the pseudo-header (IPv4: 12B, IPv6: 40B) + the 20B TCP header (+ 8B of options) in an unrolled loop. **The payload is all zeros, so it contributes 0**.
     The address part of the pseudo-header does not change during a run, so Go precomputes its partial sum into `tcp_cfg.pseudo_sum`, and BPF adds only the ports, the length and the header.
     This removes the need for the "full computation the first time, then cache" scheme of the existing `xdp_tx`, and every segment is built in O(1).
7. Update the statistics and return XDP_TX.

### Why the payload is zero, and a caution about buffer reuse

live frames reuses a frame pool, so what an earlier iteration wrote stays in the frame (this is why the existing `xdp_tx` copies the base packet again every time).
On the other hand, `bpf_xdp_adjust_tail` zero-fills the new tail when it grows the frame. Therefore:

- The payload area (from l4_off+28 on) is zero in the template and nothing nonzero is ever written to it afterwards, so it is always zero.
- Only l4_off+20 .. +27 holds the SYN options, so data and FIN segments explicitly overwrite it with zeros.

payload_pattern in mixed mode is implemented: Go prepares the partial sums of one period to compute the checksum.
The standalone `--tcp` still uses a zero payload.

## 5. RX program `xdp_rx_tcp`

With `--tcp`, this program is attached to `--device` instead of `xdp_pass_dummy`.

1. If `cfg.vlan_id` is nonzero, accept frames tagged with the matching VID, or frames whose tag was removed by RX offload. If it is 0, handle only untagged frames. Then, unless what follows Ethernet is IPv4/IPv6 matching `cfg.ip_version` with TCP above it, return XDP_PASS. IPv6 is handled only when there are no extension headers (next header is TCP directly).
   IPv6 NS/NA/RS and similar packets that the kernel itself sends are passed here, so NDP can be left to the kernel.
2. Unless `daddr == cfg.src_ip && saddr == cfg.dst_ip && sport == cfg.dst_port && port_base <= dport < port_base + flow_count`, return XDP_PASS.
   (This is exactly the "receive filter that passes non-target traffic unchanged" that the Cilium measurements needed.)
3. `flow = tcp_flow_map[dport - port_base]`. Read flags, seq, ack, window and payload_len (IPv4: tot_len - ihl*4 - doff*4, IPv6: payload_len - doff*4).
   Only for a SYN-ACK, walk the options to get Window Scale (up to 40B, bounded loop).
4. Lock and make the state transition:

   | State | Received | Processing | Reply |
   |---|---|---|---|
   | Any | RST | state=FAILED, `rst_rcvd++` | None |
   | SYN_SENT | SYN+ACK, ack == iss+1 | rcv_nxt=seq+1, snd_una=iss+1, snd_wnd=win (the SYN-ACK window is not scaled, RFC 7323), state=ESTABLISHED | ACK |
   | ESTABLISHED / FIN_WAIT_1 | ACK, snd_una < ack <= snd_nxt | snd_una=ack, add to bytes_acked, dup_acks=0, update snd_wnd | None (if there is no data/FIN) |
   | ESTABLISHED | ACK, ack == snd_una, payload 0, no SYN/FIN | dup_acks++. At 3, `rtx_pending=1`, `rtx_dupack++` | None |
   | ESTABLISHED / FIN_WAIT_x | payload > 0 | rcv_nxt += payload (the data is discarded) | ACK |
   | ESTABLISHED / FIN_WAIT_x | FIN | rcv_nxt += 1, peer_fin=1 | ACK |
   | FIN_WAIT_1 | ack == snd_nxt (our FIN was ACKed) | state = peer_fin ? DONE : FIN_WAIT_2 | |
   | FIN_WAIT_2 | FIN | state=DONE, `done++` | ACK |
   | Other | | `unexpected++` | None |

   Sequence numbers are compared with `(s32)(a - b)` (handles wraparound).
5. Unlock. If a reply is needed, rewrite the received frame in place into an ACK:
   swap the MACs, IPs and ports, set seq=snd_nxt, ack=rcv_nxt, flags=ACK, doff=5, truncate to `hdr_len` with `adjust_tail`,
   recompute the IP length field and the IPv4 header and TCP checksums (headers only), and return XDP_TX. If no reply is needed, return XDP_DROP.

There is no TIME_WAIT. A late packet that arrives on the port of a DONE flow is only dropped, which does no harm.

## 6. Go side (pkg/xdperf/tcp.go)

The client CLI table in this section is a historical record: PR4 removed the standalone `--tcp`. For what replaces it, see section 17 at the end.

### CLI flags

| Flag | Default | Meaning |
|---|---|---|
| `--tcp` | off | TCP stream mode. No plugin needed |
| `--tcp-dst ip:port` | Required | Destination. IPv6 can be given in the form `[2001:db8::2]:5201`. This decides the address family |
| `--tcp-src-ip` | The route's preferred source | Source IP. It must be assigned to the device (ARP/NDP replies are left to the kernel) |
| `--tcp-flows` | 1 | Number of concurrent connections (<= 65536) |
| `--tcp-port-base` | 10000 | First source port. `port_base + flows <= 65536` (changed from 40000 in section 13) |
| `--tcp-window` | 32 | Maximum segments in flight (per flow) |
| `--tcp-mss` | 1448 (IPv4) / 1428 (IPv6) | Segment payload length. Frame length hdr_len+mss <= MTU+14 and <= MAX_PACKET_SIZE |
| `--tcp-bytes` | 0 | Bytes to send per flow. With 0, send until `--duration`, then drain |
| `--tcp-rto` | 200ms | Retransmission timeout |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | 0 / 0 | 802.1Q tag. No tag when vlan-id is 0. Same meaning as `vlan_id`/`vlan_pcp` of the existing UDP plugins |
| `--tcp-dst-mac` | ARP/NDP | Overrides the next-hop MAC |
| `--tcp-ip-id` | flow | Numbering per connection. shared uses a counter per TX CPU |
| `--tcp-flow-report` | Disabled | Per-flow CSV at exit. Also usable with mixed TCP |

Existing flags: `--parallelism` is the number of worker CPUs (flows are distributed among them). `--duration` is the end time (with 0, run until all flows are DONE).
`--pps` uses the existing ticker loop as a limit on iterations (= a limit on the segment send rate).
`--count` and `--infinite` cannot be combined with `--tcp` (Validate rejects them).
Combining `--tcp` with an explicit `--plugin` is rejected.
The mixed transmission of section 16 is selected by `--plugin` alone.

### Processing flow

1. Build the template frame with gopacket: Eth(src=device MAC, dst=next-hop MAC)[/Dot1Q]/IPv4(DF, ttl 64) or IPv6(hop limit 64)/TCP(win 65535)/zero payload.
   With a VLAN, the next hop is resolved on the VLAN subinterface on `--device` (if there is one), and frames are sent tagged from the parent device. Rewriting a received frame into an ACK keeps the tag as it is.
   The next hop is found with a netlink route lookup, and its MAC is resolved by reusing `resolveNeighbor`/`lookupNeighborCache` in `pkg/plugin` (both IPv4 and IPv6).
2. Initialize the maps: `tcp_cfg`, `tcp_flow_map[0..flows)` (state=CLOSED, src_port, bytes_target), and `tcp_cpu_state` for each worker CPU.
3. Attach `xdp_rx_tcp` (the existing `attachXDP`).
4. Each worker runs `xdp_tx_tcp` with `bpf_prog_run` in the same loop as `run()`.
   `Repeat` is 4096 × the number of workers (at most 65536; always 65536 when the TX program cannot be kept in the dispatcher; 10 ms worth with `--pps`), `Data` is the template, and the flag is `BPF_F_TEST_XDP_LIVE_FRAMES`.
   - The RCU read lock is held for the whole call, so a long call stretches the grace period of the entire host, and the peer server stalls in `synchronize_rcu`. Calling again right away does not let the grace period advance, so `sched_yield` is called between calls.
   - On every call, the kernel creates and destroys a page pool. Part of that takes a single host-wide lock, so with more workers each call is made longer, which keeps the total number of calls from growing.
   - While the run lasts, the TX program is attached to `lo` in a new network namespace (`dispatcher_pin.go`). Without this, a run with one worker rewrites the XDP dispatcher on every new call and stalls for about 10 ms. The UDP send schedule uses a keeper for the same purpose ([design_tx_schedule.md](../ja/design_tx_schedule.md) (Japanese)).
   - With `--tcp-poll-interval`, the worker sleeps between calls (`tcp_poll.go`). Start opportunities that arrive during the sleep are kept, up to `tcp_cfg.start_burst` of them, and `tcp_start_permit` hands them out one per iteration. The opportunity of an iteration that found no free slot is kept too. For usage, see [tcp_stream.md](tcp_stream.md#sleeping-between-sends---tcp-poll-interval).
5. Monitor goroutine: every second, aggregate and show `tcp_stats_map`. Cancel ctx when `done + failed == flows`.
   When `--duration` is reached, write `cfg.drain=1` and drain with `127*rto + 1s` as the base deadline; abort if the drain does not complete.
   The `2*rto` after completion is a linger that ACKs retransmitted FINs; it is not the drain deadline.
6. Summary at exit: established, completed and failed counts, ACKed bytes, goodput in Gbps, retransmissions, segments, and average frame length.

### Example output

```
tcp: est 100/100 done 0 fail 0 | 2.41 Gbps acked, 208,113 segs/s, rtx 0/s
```

## 7. Tests and validation (examples/tcpstream)

This uses the existing veth + netns setup (`examples/common`).

```
ns xdperf-tx (xdp-tx 192.168.100.1)  <-veth->  ns xdperf-rx (xdp-rx 192.168.100.2)
   xdperf run --tcp --device xdp-tx ...            xdperf-sink -listen :5201   (receives with kernel TCP and counts bytes)
```

- `cmd/xdperf-sink`: a small Go program that accepts TCP/UDP and counts connections and received bytes.
  It is written so that it can also be used as is for the backend Pod in the Cilium measurements.
- Run both IPv4 and IPv6, and also VLAN-tagged traffic (a VLAN subinterface is created in the receiving ns, the same setup as `simpleudp-vlan`) (the veth gets addresses of both families; IPv6 packets that the kernel sends on its own are passed by `xdp_rx_tcp`, so they do not affect the counts).
- Pass criteria (test.sh): with F flows and `--tcp-bytes` B,
  check `done == F` and `bytes_acked == F*B` on the XDPerf side, and `accepted == closed == F` and `bytes == F*B` on the sink side.
  The cases that allow retransmissions and the retransmission rate limit against the responder follow the [current examples](../../examples/tcpstream/README.md).
- For the XDP_TX path on the receive side, the receiving ns also needs NAPI, as in the existing UDP scenarios (GRO on, or a dummy attach, on the sink-side veth).
  This reuses what was learned in `examples/simpleudp-no-rx-attach`.

Once it passes on veth, checks on real 100G hardware (E810) are done in the maintainer's own environment. The points to look at are
that the XDP_TX return path works in native mode, CPU contention between RX NAPI and the TX workers, and the per-flow ceiling set by `--tcp-window` and the RTT.

## 8. Kernel requirements and verifier notes

- live frames (5.18+), `bpf_xdp_load_bytes/store_bytes` (5.18+), `bpf_spin_lock` (5.1+). `bpf_loop` is not used.
- No helpers are called inside the locked section. The state is copied to the stack before the packet is built.
- Option parsing is a bounded loop with a fixed count (at most 10 iterations).
- All packet writes are constant-length `bpf_xdp_store_bytes` calls (the same approach as the existing `apply_diff`, a workaround for the 6.1-series verifier).
- `xdp_rx_tcp` is a separate program from the existing `xdp_rx`, so the verifier load of the existing UDP path does not change.

## 9. Stages

| Stage | Content | Done when |
|---|---|---|
| M1 | State machine, TX/RX programs, Go wiring, sink | F flows × B bytes complete on veth and the counts on both sides match |
| M2 | Retransmission (RTO/duplicate ACK), drain, statistics display, examples/tcpstream, docs | It is part of `make examples` and passes. Retransmissions are induced on purpose and recovered from |
| M3 | Validation on real 100G hardware (by the maintainer), CPU contention and window tuning | One-way TCP Gbps can be reported in the same table as the existing UDP benchmarks |
| M2.5 | XDP responder `--tcp-server` (section 12) | On veth, it accepts both `--tcp` and a Linux client (socat), and the counts match |
| Second stage | Connection rate mode that reconnects after each close, a separate `--rx-device`, QinQ, IPv6 extension headers | Handled in a separate design |

## 10. Lessons from the implementation (veth validation)

| Symptom | Cause | Fix |
|---|---|---|
| Only the final ACK of the last flow does not reach the peer, and the peer stays in LAST-ACK | veth's `veth_xdp_flush` does not wake the NAPI of the ring that holds the XDP_TX frames when the peer has no XDP program (even if GRO gives it a NAPI). Only the final ACK, which has no traffic after it, stays in the ring | On veth, attach an XDP program on the peer too (`xdperf-sink -xdp-pass-dev`). In addition, linger for `2*rto` after the last flow closes, and ACK retransmitted FINs even in the DONE state. This does not happen on real NICs |
| With a VLAN, the SYN-ACK is passed to the kernel and answered with RST | The peer kernel adds the 802.1Q tag through hwaccel (skb metadata), so XDP sees the frame as untagged. The same happens with rx-vlan-offload on real NICs | With a VLAN, also accept untagged frames, and push the tag back onto the returned ACK with `bpf_xdp_adjust_head` |
| With a VLAN, about 30% of the data segments arrive corrupted (bad ethertype) | live frames reuses frames, and the receiver on the same host (veth) builds an skb on that page, where `skb_vlan_untag` memmoves the MAC header by 4 bytes. The TX side rewrote only the IP/TCP headers | TX rewrites the L2+IP headers from `tcp_cfg.hdr_tmpl` every time. It never depends on leftovers in the frame |
| The return value of `bpf_prog_run` is always 0 | live frames mode does not return the program's action | Treat 0 as success, as the existing client does |
| A retransmission storm with 1000 concurrent flows; some flows fail | veth's xdp_ring (256) overflows in bursts, and go-back-N amplifies the loss. Five fixed-RTO retries for SYN/FIN are not enough | Three duplicate ACKs retransmit only the first segment (no rewind); go-back-N happens only on RTO. SYN/FIN retransmission uses exponential backoff with 6 retries |
| The verifier rejects the switch in `store_zero_small` | clang merges the cases into a single variable-length call, so the length is no longer a constant | Short segments now grow the frame first, zero 8 bytes, then shrink it; the variable-length store is gone |

## 11. Open questions

- How to choose the ISN: is a random value at startup + flow_idx * a constant enough? (The same port is not reused until the second stage.)
- Should `--pps` mean an iteration limit, or should a separate bps setting be added?
- The cutoff when the peer does not return a FIN during drain (currently `127*rto + 1s`, which covers the sum of the FIN retransmission backoff 1+2+...+64; after that, abort with RST; see section 13).
- Should we later support running without the source IP on the device (answering ARP in XDP)? The Cilium measurements use a send-only host, so this is not needed for now.

## 12. XDP responder `--tcp-server`

### 12.1 Purpose

The TCP counterpart of `--recv --swap-resp` (UDP echo). The receive side does not use kernel TCP either: XDP alone
answers a SYN with a SYN-ACK, discards data and returns ACKs, and answers a FIN with a FIN. With this:

- A setup with **XDPerf at both ends** around a DUT (a Cilium NodePort, for example) becomes possible. The processing capacity of kernel TCP on the receive side
  is no longer the bottleneck, so the TCP capacity of the path itself can be measured.
- Swapping it with `xdperf-sink` (kernel TCP) and putting both in the same table separates "the limit of the path" from "the limit of the backend TCP stack".

The DPDK-based stateful load tools (TRex ASTF, WARP17, dperf) all emulate the server side in the tool itself too,
and this section corresponds to the server side of dperf (SYN→SYN-ACK, data→ACK, FIN→FIN+ACK, immediate reuse of TIME_WAIT) carried over to XDP.
The peer can be the `tcpflow.go` client or an ordinary Linux TCP client that sends in one direction and then closes (socat, nc).
With `--tcp-respond Q:R`, the responder also returns a fixed single-segment response (`1 <= R <= min(effective_mss - 12, 2048)`), so it can also serve as the peer of `tcpflow.go` with single-segment responses (`response_bytes` / `rounds`), or of `curl --http1.0` combined with `--tcp-close-after 1 --tcp-respond-file`. For multi-segment responses, or for `iperf3 -c` with its control connection, use `xdperf-sink`.

### 12.2 Scope

| Item | Scope |
|---|---|
| L3 / L2 | IPv4 or IPv6, optionally with 802.1Q / 802.1ad. Frames whose tag was removed by rx-vlan-offload on the receiving NIC or by veth hwaccel are accepted too, and the tag is pushed back onto the reply. With `--tcp-tunnel`, it also answers the inner TCP of symmetric tunnels (QinQ, VXLAN, GENEVE, GTP-U, GRE v0 (symmetric key optional), IPIP/SIT, single-label MPLS) (asymmetric tunnels such as SRv6 get `XDP_PASS`) |
| Listening | `--tcp-listen [ip]:<port\|lo-hi>[,<port\|lo-hi>...]` (a 64K-bit port bitmap supports single ports, several ports and ranges). Omitting the IP (`:5201`) means all IPv4 addresses; `[::]:5201` means all IPv6 addresses. With a form such as `--tcp-listen 10.0.0.2:80,443,5201-5216`, the destination address is also part of the match |
| Direction | By default, one-way data from client to server (received data is discarded and only ACKs are returned). With `--tcp-respond Q:R`, a fixed single-segment response of `R` bytes (`1 <= R <= min(effective_mss - 12, 2048)`) is returned for every `Q` bytes of request, and `--tcp-close-after N` piggybacks a FIN on the Nth response |
| ACK | By default, one ACK per segment (`--tcp-ack-every 1`). With N, one per N segments. Segments with PSH / FIN, out-of-order and duplicate segments, and data during `FIN_WAIT` are ACKed immediately |
| Window | Always advertises 65535 in the SYN-ACK / ACK. If the client offered Window Scale in its SYN, WS=7 (about 8MB) is returned. The data is discarded, so in practice there is no limit |
| Options | Parses MSS, Window Scale and RFC 7323 Timestamps in the SYN (when MSS is not offered, or when an MSS option whose length is not 4 is ignored, the send limit follows RFC 9293: IPv4=536 / IPv6=1220). The SYN-ACK carries MSS and, if offered, Window Scale / Timestamps. When Timestamps are negotiated, they are echoed in non-RST replies and PAWS is checked (`paws_drops`). SACK is not returned |
| Retransmission | No timers of its own. The SYN-ACK and FIN+ACK are retransmitted when the peer retransmits its SYN / FIN. Single-segment responses are handled one request at a time, and while a response is unacknowledged (`resp_in_flight > 0`) the bytes of the next request are not accepted: the segment's `ack` is processed first, and if it acknowledges the outstanding response, data is accepted up to the next `Q` boundary (the whole segment on `resp_too_large`); if the response is still unacknowledged and the segment carries new data, `rcv_nxt`, `bytes_rcvd` and `req_bytes` are not advanced, and the unacknowledged response (`+FIN` if a FIN was already piggybacked) is retransmitted with `ack = rcv_nxt` and counted in `resp_retransmits` (data that remains unacknowledged on the peer side is accepted when the peer retransmits it later). Out-of-order data (`seq > rcv_nxt`) gets a duplicate ACK without payload, for fast retransmit. A pure ACK with `seq >= rcv_nxt` in `ESTABLISHED` normally causes no retransmission and is dropped, but if there is a mark (`resp_wnd_blocked`) that a response was sent into a receive window `< R` or that a retransmission was held back by a window `< R`, the response is retransmitted once, on the first pure ACK that opens the window to `R` or more. Duplicate data, keepalives with `seq < rcv_nxt`, and pure duplicate ACKs after our FIN was sent retransmit the unacknowledged response when the scaled receive window is `R` or more. While our FIN or a response is unacknowledged, no bare ACK that acknowledges everything the peer sent is returned, including on the error paths (PAWS rejection, challenge ACK, `ack > snd_nxt`) |
| State lifetime | LRU_HASH. A passive close (`LAST_ACK`) is deleted on the final ACK. An active close (`FIN_WAIT` with `--tcp-close-after`) moves to `TIME_WAIT` once the FINs of both directions complete, and ACKs the peer's retransmitted FINs. A sweeper on the Go side walks the table every second: `LAST_ACK` and `FIN_WAIT` entries older than `--tcp-sweep-after` (default `max(65 * rto, 2s)`, section 13) are counted as `closed_implicit` and deleted, old `SYN_RCVD` entries are deleted as `syn_timeouts`, and old `TIME_WAIT` entries are deleted without being counted, because they were already counted in `closed`. Anything else that lingers goes away through LRU eviction, an RST that matches `rcv_nxt`, or in-place reuse by a new SYN from the same tuple |
| CPU | Attach only (no workers). Processing runs on the CPU that the NIC's RSS picks |

### 12.3 Data structures (src/xdp_tcp_server.h)

```c
struct tcp_srv_key {            // (inner 4-tuple + tenant identifier). IPv4 uses only [0]
    __u32 addr[4];
    __u32 local[4];             // a separate flow per destination IP even with a wildcard listener
    __u32 outer_src[4], outer_dst[4]; // source and destination of the outer IP
    __u32 encap_id;             // VNI / TEID / MPLS label / GRE key
    __u32 vlan_pair;            // outer VID << 12 | inner VID
    __u16 port;
    __u16 local_port;           // keeps ports apart when listening on several ports
    __u8 encap_kind, outer_ip_ver, outer_vlans, pad;
};

enum tcp_srv_state { TS_SYN_RCVD = 1, TS_ESTABLISHED, TS_LAST_ACK, TS_FIN_WAIT, TS_TIME_WAIT };

struct tcp_srv_flow {
    __u64 busy;           // 0=free, 1=busy, (seq << 32) | 2=RST received while busy
    __u8  state;
    __u8  wscale_ok;      // the client offered WS in its SYN
    __u8  ts_ok;          // the client offered RFC 7323 Timestamps in its SYN
    __u8  fin_sent;       // our FIN has been sent
    __u16 unacked_segs;   // data segments received since we last returned an ACK (for ack_every)
    __u16 resp_in_flight; // length of the unacknowledged single-segment response (0 or cfg->resp_bytes, at most 1 response)
    __u32 iss, snd_una, snd_nxt, rcv_nxt;
    __u32 ts_recent;      // most recent TSval from the peer (RFC 7323 4.3)
    __u32 ts_clock;       // monotonically increasing 1ms clock
    __u32 req_bytes;      // request bytes accumulated toward the next response (< cfg->req_bytes)
    __u32 resps_sent;     // number of responses actually sent (for --tcp-close-after)
    __u16 peer_mss;        // the peer's MSS from the SYN (IPv4=536 / IPv6=1220 when not offered)
    __u8  peer_wscale;     // the peer's Window Scale shift from the SYN (0..14, 0 when not offered)
    __u8  resp_wnd_blocked; // marks that an unacknowledged response was sent into a window < R, or that a retransmission was held back by a window < R
    __u64 bytes_rcvd;
    __u64 last_ns;
}; // 72B (_Static_assert)

struct tcp_srv_cfg {
    __u16 vlan_id, mss, mtu, resp_bytes; // MSS advertised in the SYN-ACK, MTU for dynamic clamping in tunnels, single-segment response length
    __u32 req_bytes;      // return R bytes for every Q bytes received (0=disabled)
    __u32 close_after;    // piggyback a FIN on the Nth response (0=keep open)
    __u8  vlan_pcp, ip_version, ack_every, any_addr, tunnel, vlan_ad, infer_qinq, pad;
    __u32 listen_ip[4];
    __u32 listen_ports[2048]; // 65536-bit port bitmap
};

struct tcp_srv_stats {  // PERCPU
    __u64 syn_rcvd, synack_sent, accepted, data_segs, bytes_rcvd, acks_sent, dup_acks_sent, out_of_order,
          fin_rcvd, fin_sent, closed, rst_rcvd, recycled, table_full, stray, unexpected, build_errors,
          rst_sent, reset_est, recycled_est, bad_len, challenge_acks, busy_drops, paws_drops,
          mtu_drops, ts_missing, responses_sent, bytes_sent, resp_too_large, resp_retransmits,
          resp_wnd_suppressed, vlan_mismatch, tunnel_unsupported;
};
```

Maps: `tcp_srv_flow_map` (LRU_HASH, `--tcp-max-conns`, default 262144; shrunk to 1 in modes other than `--tcp-server`),
`tcp_srv_cfg_map` (ARRAY 1), `tcp_srv_stats_map` (PERCPU_ARRAY 1), `tcp_srv_reply_map` (PERCPU_ARRAY 1, scratch space for the reply parameters, the option parsing results, the staged counter increments `rep->d`, and the snapshot `rep->new_flow` used to roll back an existing flow),
and `tcp_srv_resp_map` (ARRAY 1, the response bytes for `--tcp-respond` and the precomputed O(1) prefix checksums `csum_prefix[2049]`).

The flow key is 80 bytes. With the default 262144 entries, the keys take 20 MiB and the values 18 MiB (not counting the bookkeeping of the LRU and the hash table).
With `--tcp-tunnel`, both endpoints of the outer IPv4 / IPv6 header are stored in full. Even with the same inner 4-tuple and the same VNI, a different outer address or VLAN makes a different connection.
The number of VLAN tags and the VIDs are the values after the configured tags are restored. PCP and the outer UDP ports are not matched.

Unlike on the client side (`tcp_flow_map`), `bpf_spin_lock` cannot be placed in an LRU_HASH, so
a non-blocking atomic `cmpxchg` trylock on each entry's `busy` prevents concurrent updates to the same flow.
A packet that arrives for a flow another CPU is processing is not spun on; except for RST (below), it gets `XDP_DROP` and is counted in `busy_drops`.
Data and FINs are retransmitted, but standalone ACKs and RSTs are not.

An RST also tries to take the lock first; if it gets the lock, it is handled by the rules in section 12.4.
On contention, the receive position may change while another CPU processes data or a FIN, so the RST is checked against `rcv_nxt` when the lock is released.
The CPU that received the RST uses `cmpxchg` to write the sequence number and a pending mark if `busy` is 1.
If one RST is already pending at that point, later RSTs are counted in `busy_drops`.

If the lock had already been released at the time of `cmpxchg`, the number and the mark are written with an atomic exchange.
If the value before the exchange was 0, the receiving CPU performs the release itself.
If, between these two operations, another CPU takes the lock and yet another RST is made pending, that RST's number is overwritten by the exchange.
Either way, a pending RST is counted in `rst_rcvd`.

A normal release is `cmpxchg(1, 0)`.
If there is an RST mark, the connection is deleted only when the number matches `rcv_nxt` after the reply has been committed or rolled back.
For example, if the receive position is 101 and 50 bytes of data and an RST with number 151 arrive one after the other, the connection is deleted if the 50 bytes were accepted, and the RST is discarded if the receive position was rolled back to 101.
Established connections (including `LAST_ACK` and `FIN_WAIT`) that are deleted this way are counted in `reset_est`.

Counter increments made during the decision are staged in `rep->d` and applied to `tcp_srv_stats_map` by `tcp_srv_commit_stats` only after the reply frame has been built successfully (`tcp_srv_build_reply`, which includes the size adjustment, writing a response payload of up to 2 KB, and updating the outer headers); for `TCP_SRV_DROP` / `TCP_SRV_DELETE`, where no reply frame is built, they are applied right away. If building fails, the staged increments are discarded and only `build_errors++` is added (counters never decrease), and the existing flow's state is rolled back to the snapshot taken before the packet was received (`rep->new_flow`); for this, `tcp_srv_send_reply` holds `busy` until the frame is built and only then releases it (where the packets of one flow are spread over several CPUs, this critical section widens the contention window for `busy_drops` by its length). A new SYN is inserted with `BPF_NOEXIST`, and `-EEXIST` is counted as `busy_drops++`;
reuse of an existing entry (fast recycle) rewrites it in place while holding the lock.

On delete, `bpf_map_delete_elem` is called with `busy != 0` left in place (delete poisoning).
This keeps another CPU that already holds a reference to the same entry from taking the lock only until the LRU reuses that memory.

- Between CPU A looking up key K1 and taking its lock, CPU B may delete K1, and another SYN may insert K2 with `busy = 0` into the same memory. A then takes K2's lock through the stale reference and may overwrite K2's state with K1's packet.
- LRU eviction does not look at `busy`. The running sweeper does check, right before deleting, that `busy == 0` and that the state, ISN and last receive time match, but the re-lookup and the delete are separate system calls. If XDP takes the lock in between and the sweeper deletes an entry that was just initialized for a reconnection, the next ACK finds no flow and gets an RST. If memory that is still held is reused for another key, the original CPU's writes or lock release can also land on a different flow.
- If `SYN_RCVD` advances to `ESTABLISHED` in the same gap, XDP counts it in `accepted` and the sweeper in `syn_timeouts`. The deleted connection remains in `active`.

Rechecking the key after taking the lock does not prevent an eviction or a delete right after the check. Tying the lifetime of an entry to the lock would require changing both how the map is managed and how the sweeper deletes entries.

### 12.4 RX program `xdp_rx_tcp_server`

1. After parsing VLANs and encapsulation, match the IP version, the destination IP (skipped with `any_addr`), TCP, and the destination port against the `listen_ports` bitmap.
   In a tunnel, `--tcp-listen` applies to the inner destination, and the outer destination IP is not part of the listen condition.
   Packets with unsupported outer headers, or that do not match the listen condition, get `XDP_PASS`.
   Unlike the RX of the mixed client, the responder also puts the tunnel kind and identifiers such as the VNI, TEID or MPLS label into the flow key.
2. Check that the length declared by IP (IPv4 `tot_len` / IPv6 `payload_len`) fits in the frame, that the TCP header length (`doff`) fits in the declared IP length,
   and that the length of each TCP option fits in the header. TSopt must have length 10 and may not appear twice.
   On a violation, return `XDP_DROP` (`bad_len++`) without changing state. Ethernet padding at the end of the frame is allowed.
   If the option's own bounds are correct, an MSS whose length is not 4 or a Window Scale whose length is not 3 is ignored, and only that option.
3. Look up `tcp_srv_flow_map` with the inner 4-tuple, the encapsulation kind and identifier, the outer IP version and its source and destination addresses, and the number of outer VLAN tags and the VID pair.

   If there is an entry, first try to take its lock with trylock.
   On contention, hand the sequence number of the first RST over to the lock holder (section 12.3).
   The CPU that releases the lock deletes the connection only if that number matches `rcv_nxt` after the reply has been committed or rolled back.
   The contended segment itself gets no reply.

   Without contention, the checks run in this order: RST, SYN without ACK, no entry, then ACK processing on an existing entry.
   ACK processing checks, in order: the ACK flag and the acknowledgment number in SYN_RCVD, TSopt and PAWS, the upper bound of the acknowledgment number, and old pure ACKs.
   Except in TIME_WAIT, the acknowledgment number is processed first, and then processing branches on whether there is an unacknowledged response.
   An ACK that acknowledges only part of a response does not advance `snd_una`; the whole response stays unacknowledged.
   When data and a FIN arrive together, the handling depends on whether the FIN directly follows the end of the accepted data.
   The TCP header of the SYN-ACK is 28 bytes including MSS and the WS slot (NOPs if WS was not offered), and 40 bytes with TS as well.
   Once SYN processing starts, an increment of `syn_rcvd` is reserved. trylock contention happens before that point, and `BPF_NOEXIST` contention after it.
   In the normal retransmission decision, if the peer's receive window is less than R, `resp_wnd_suppressed` is incremented by 1 each time a retransmission is held back. This check does not apply to the first transmission or to replies on error paths.

   | Received | Entry | Processing | Reply |
   |---|---|---|---|
   | RST | Present, trylock failed, made pending | `rst_rcvd++`, `XDP_DROP`. On release, delete if `seq == rcv_nxt`. If an ESTABLISHED / LAST_ACK / FIN_WAIT entry is deleted, `reset_est++` | None (no challenge ACK even if the number differs) |
   | Anything but RST, or an RST that arrives while another RST is pending | Present, trylock failed | `busy_drops++`, `XDP_DROP` | None |
   | RST | Absent | Only `rst_rcvd++`, `XDP_DROP` | None |
   | RST, `seq == rcv_nxt` | Present | Delete, `rst_rcvd++` (also `reset_est++` for ESTABLISHED / LAST_ACK / FIN_WAIT; not for TIME_WAIT, which was already counted in `closed`) | None |
   | RST, `seq != rcv_nxt` | Present | `rst_rcvd++`. RFC 5961 3.2. Discard in SYN_RCVD. Otherwise `challenge_acks++` | None in SYN_RCVD. Otherwise, if there is an unacknowledged response, that response with `ack = rcv_nxt` (`+FIN` if `fin_sent`, `resp_retransmits++`, `acks_sent++`); if only our FIN is unacknowledged, `FIN+ACK` (`seq = snd_nxt-1`); if neither, a bare challenge ACK |
   | SYN (no ACK) | Present, ESTABLISHED | RFC 5961 4.2. A late duplicate SYN must not break a live transfer (`challenge_acks++`). A peer that has restarted answers the reply carrying `ack = rcv_nxt` with an RST at `rcv_nxt` and then retransmits its SYN | If there is an unacknowledged response, that response with `ack = rcv_nxt` (`resp_retransmits++`, `acks_sent++`); otherwise a bare challenge ACK |
   | SYN (no ACK), with `--tcp-tunnel`, and the MTU minus the headers is less than 64 bytes | Anything but ESTABLISHED (including no entry) | `mtu_drops++`, `XDP_DROP` without creating or reusing an entry | None |
   | SYN (no ACK) | Absent | Create (`BPF_NOEXIST`): SYN_RCVD, `iss = prandom`, `snd_una = snd_nxt = iss+1`, `rcv_nxt = seq+1`; record MSS (536 / 1220 when not offered), WS and TS. `-EEXIST` gives `busy_drops++`; any other failure gives `table_full++` | SYN-ACK only on success (MSS, plus WS and TS if offered) |
   | SYN (no ACK) | Present, SYN_RCVD, `rcv_nxt == seq+1` | A retransmission of the same SYN. Update MSS, WS, `ts_ok`, `ts_recent` and `last_ns` | Retransmit the SYN-ACK with the same ISN. With TS, TSval is computed from the clock at send time, and the received TSval is echoed |
   | SYN (no ACK) | Present, any other state (SYN_RCVD with a different ISN, LAST_ACK, FIN_WAIT, TIME_WAIT) | dperf's fast recycle. Reinitialize in place while holding the lock, `recycled++` (also `recycled_est++` for LAST_ACK or FIN_WAIT; TIME_WAIT does not add to it) | SYN-ACK (MSS, plus WS and TS if offered) |
   | Everything except RST and SYN without ACK | Absent | `stray++` | RST (`seq = SEG.ACK` if the segment has ACK; otherwise `RST\|ACK`) |
   | No RST, no SYN and no ACK | Present | `unexpected++`, `XDP_DROP` | None |
   | ACK, `ack != snd_nxt` | SYN_RCVD | `unexpected++` | RST (`seq = SEG.ACK`) |
   | ACK, TSopt missing although `ts_ok` | Present | RFC 7323 3.2. `ts_missing++` | None |
   | ACK, `ts_ok` and `TSval < ts_recent` (PAWS) | Present | RFC 7323 5.2 (exempt after 24 days or more of idle time). `paws_drops++` | If there is an unacknowledged response, that response with `ack = rcv_nxt` (`+FIN` if `fin_sent`, `resp_retransmits++`, `acks_sent++`); if only our FIN is unacknowledged, `FIN+ACK` (`seq = snd_nxt-1`); if neither, a bare ACK (`acks_sent++`, with TSopt) |
   | ACK, `ack == snd_nxt` | SYN_RCVD | ESTABLISHED, `accepted++`. Data or a FIN carried along is processed next. The connection is established even when out of order, and then the "hole" row below applies | Depends on the data and FIN |
   | ACK, `ack > snd_nxt` | ESTABLISHED / LAST_ACK / FIN_WAIT / TIME_WAIT | An ACK of a seq not yet sent (RFC 9293 3.10.7.4). Discard data and FIN, `unexpected++` | If there is an unacknowledged response, that response with `ack = rcv_nxt` (`+FIN` if `fin_sent`, `resp_retransmits++`, `acks_sent++`); if only our FIN is unacknowledged, `FIN+ACK` (`seq = snd_nxt-1`); if neither, a bare ACK (`acks_sent++`) |
   | Pure ACK (no data, no FIN), `ack < snd_una` | ESTABLISHED / LAST_ACK / FIN_WAIT / TIME_WAIT | An old duplicate pure ACK (RFC 9293 3.10.7.4). Ignored and dropped | None |
   | Data, `seq <= rcv_nxt < seq+len` (has new data) | ESTABLISHED / FIN_WAIT / LAST_ACK (`resp_in_flight > 0`, `snd_una` not advanced) | While the response is still unacknowledged after `ack` is processed first, the next request is not accepted: discard without advancing `rcv_nxt`, `bytes_rcvd` or `req_bytes` (or the FIN carried along); if `(win << peer_wscale) >= R`, `resp_wnd_blocked = 0`, `resp_retransmits++`, `acks_sent++`; if `< R`, `resp_wnd_blocked = 1` | If `(win << peer_wscale) >= R`, retransmit the unacknowledged response `[snd_una, snd_una + resp_in_flight)` with `ack = rcv_nxt` (`PSH\|ACK`, `+FIN` if `fin_sent`); otherwise none |
   | Data, `seq <= rcv_nxt < seq+len` (in order, or partly duplicate) | ESTABLISHED (`resp_in_flight == 0`, `resp_bytes == 0` or `req_bytes + n < Q`) | Accept `n = seq+len - rcv_nxt` (`rcv_nxt += n`, `bytes_rcvd += n`, `data_segs++`, `unacked_segs++`, `req_bytes += n` if `resp_bytes > 0`) | With a FIN carried along, FIN+ACK (`seq = snd_nxt`) and move to LAST_ACK. Otherwise, a bare ACK on `unacked_segs >= ack_every`, PSH, or partial duplication |
   | Data, `seq <= rcv_nxt < seq+len`, `req_bytes + n >= Q` (reaches or passes the next Q boundary) | ESTABLISHED (`resp_in_flight == 0`, `resp_bytes > 0`) | If `R + tcp_opt_len <= peer_mss` and the reply frame length fits in `cfg->mtu` (`tcp_srv_resp_fits`), accept only the `need = Q - req_bytes` bytes up to the next Q boundary (`rcv_nxt += need`, `bytes_rcvd += need`, `data_segs++`, `req_bytes = 0`), leave the excess `n - need` and any FIN carried at its end unaccepted, and set `snd_nxt += R`, `resp_in_flight = R`, `resp_wnd_blocked = ((win << peer_wscale) < R)`, `resps_sent++`, `responses_sent++`, `bytes_sent += R` (LAST_ACK if `n == need` and a FIN is carried along; otherwise FIN_WAIT if `close_after > 0` and `resps_sent >= close_after`). If `peer_mss` or `cfg->mtu` is exceeded, accept the whole segment `n` without cutting it at the Q boundary (`rcv_nxt += n`, `bytes_rcvd += n`, `data_segs++`, `req_bytes = 0`, `resp_too_large++`) | If it fits, R bytes of `PSH\|ACK` with `seq = snd_nxt` (before the addition) and `ack = rcv_nxt` (up to the Q boundary, plus 1 if a carried FIN was accepted) (`+FIN` for a carried FIN with `n == need` or when `close_after` is reached). When the size is exceeded, FIN+ACK (to LAST_ACK) if a FIN is carried along, otherwise a bare ACK with `ack = rcv_nxt` |
   | Data, `seq <= rcv_nxt < seq+len` | FIN_WAIT (`resp_in_flight == 0`) | Accept `n = seq+len - rcv_nxt` (`rcv_nxt += n`, `bytes_rcvd += n`, `data_segs++`). Our FIN has already been sent, so no new response is triggered | With a FIN carried along, the FIN_WAIT + FIN row below applies. Without one, while our FIN is unacknowledged (`snd_una != snd_nxt`), retransmit FIN+ACK carrying the current `ack` (`seq = snd_nxt-1`); once the FIN is acknowledged (`snd_una == snd_nxt`), a bare ACK |
   | ACK, `ack == snd_nxt` (except a FIN with no out-of-order hole) | LAST_ACK | Delete without accepting data carried along, `closed++`. Also `out_of_order++` if the data is out of order | None |
   | Data, `seq <= rcv_nxt < seq+len` | LAST_ACK (`resp_in_flight == 0`, our FIN unacknowledged) | Data after the peer's FIN is ignored | Retransmit FIN+ACK (`seq = snd_nxt-1`, the current `rcv_nxt`) |
   | Duplicate data / keepalive / pure ACK / retransmitted FIN (except the in-order FIN below) | ESTABLISHED / LAST_ACK / FIN_WAIT, `resp_in_flight > 0` | If the window is less than R, set `resp_wnd_blocked = 1` and hold back the retransmission. Even with a window of R or more, a pure ACK with `seq >= rcv_nxt` in ESTABLISHED causes a retransmission only once, the first time while the mark is set | On retransmission, clear the mark and return the unacknowledged response (with FIN if `fin_sent`). `resp_retransmits++`, `acks_sent++` |
   | Data, `seq+len <= rcv_nxt` (duplicate, `resp_in_flight == 0`; except an in-order FIN or the final ACK in LAST_ACK) | ESTABLISHED / FIN_WAIT / LAST_ACK | Discard the duplicate part | FIN+ACK (`seq = snd_nxt-1`) if our FIN is unacknowledged, otherwise a bare ACK (`dup_acks_sent++`) |
   | Data or FIN, `seq > rcv_nxt` (out-of-order hole) | ESTABLISHED / FIN_WAIT / LAST_ACK | Discard (`out_of_order++` if there is data; a FIN carried along is discarded too. An in-window pure ACK with `len == 0` and no FIN is dropped in `ESTABLISHED`, and in `FIN_WAIT` / `LAST_ACK` when `resp_in_flight == 0` and the unacknowledged-FIN retransmission condition below does not apply) | A pure duplicate ACK without payload, to prompt fast retransmit (`seq = snd_nxt`, `ack = rcv_nxt`, `dup_acks_sent++`; except in `FIN_WAIT` when `resp_in_flight == 0` and the unacknowledged-FIN retransmission condition `ack == snd_nxt - 1` applies) |
   | FIN, in order (`seq+len == rcv_nxt`, carrying duplicate data `len > 0`) | ESTABLISHED / FIN_WAIT (`resp_in_flight > 0`) | The tail of a request retransmitted as a collapsed segment + FIN. If `(win << peer_wscale) < R`, set `resp_wnd_blocked = 1` and DROP. If `>= R`, accept the FIN (`rcv_nxt += 1`, LAST_ACK, `fin_rcvd++`; in ESTABLISHED, `fin_sent = 1`, `snd_nxt += 1`, `fin_sent++`), then `resp_retransmits++`, `acks_sent++` | If `(win << peer_wscale) >= R`, the unacknowledged response + our FIN (`seq = snd_una`, `ack = rcv_nxt`, `FIN\|PSH\|ACK`); otherwise none |
   | FIN, in order (`len == 0`, or carrying duplicate data with no unacknowledged response) | ESTABLISHED | `rcv_nxt += 1`, LAST_ACK, `fin_rcvd++`, `fin_sent = 1` (a response in flight is not sent again) | FIN+ACK (`seq = snd_nxt`, `snd_nxt += 1`, `fin_sent++`) |
   | FIN, in order (`len == 0`, or an in-order FIN with `resp_in_flight == 0`) | FIN_WAIT | `rcv_nxt += 1`, `fin_rcvd++`. If `ack == snd_nxt`, move to TIME_WAIT and `closed++`; if `ack < snd_nxt` (simultaneous close), move to LAST_ACK | ACK if `ack == snd_nxt`; if `ack < snd_nxt` (our FIN unacknowledged), retransmit FIN+ACK with an `ack` that covers the peer's FIN (`seq = snd_nxt-1`) |
   | ACK (no FIN), `ack == snd_nxt - 1` and `snd_una != snd_nxt` | FIN_WAIT (`resp_in_flight == 0`) | The peer ACKed only the response data, and our FIN is unacknowledged | Retransmit FIN+ACK (`seq = snd_nxt-1`) |
   | Pure ACK, `ack == snd_nxt` | FIN_WAIT | Our FIN was acknowledged (equivalent to FIN_WAIT_2). Keep waiting for the peer's FIN | ACK for a keepalive with `seq < rcv_nxt`; otherwise none |
   | FIN (except with an out-of-order hole) | LAST_ACK | Our FIN+ACK was lost (the peer retransmitted its FIN; with `resp_in_flight > 0` and `snd_una` not advanced, the duplicate row above retransmits the response + FIN) | Retransmit FIN+ACK (`seq = snd_nxt-1`) |
   | Empty ACK, `ack == snd_nxt - 1` | LAST_ACK | A FIN_WAIT_2 probe from the peer (our FIN unacknowledged) | Retransmit FIN+ACK (`seq = snd_nxt-1`) |
   | FIN | TIME_WAIT | The peer retransmitted its FIN (`closed` is not incremented) | ACK (the current `snd_nxt` / `rcv_nxt`, `acks_sent++`) |
   | ACK without FIN | TIME_WAIT | Already closed | None |

   Handling of a segment that crosses the next `Q` boundary with `--tcp-respond Q:R` (`req_bytes + n > Q`, including collapsed retransmissions of `2*Q` or more): the XDP receive path can `XDP_TX` at most one frame per received frame, and Linux collapses small unacknowledged segments into one segment when it retransmits (`tcp_retrans_collapse`, enabled by default). If a `2*Q` segment were `ack`ed in full and answered with only one response, the response to the following request would be lost. So in `ESTABLISHED`, when the response fits in the peer's MSS and the MTU (`tcp_srv_resp_fits`), only the `Q - req_bytes` bytes up to the next `Q` boundary are accepted and `req_bytes = 0` is set; a response carrying `ack = boundary` is returned, and the remaining bytes (and a `FIN` carried at their end) are left unaccepted (a `resp_too_large` flow, which fails `tcp_srv_resp_fits`, sends no response, so it does not cut at the Q boundary and accepts the whole segment, as when `--tcp-respond` is disabled). The following bytes, which remain unacknowledged on the peer side, are retransmitted by loss recovery or RTO, and every request (`Q` bytes) gets its response, one at a time, with none missed (even when `Q` is smaller than one request segment, the bytes beyond the `Q` boundary are accepted only after the peer retransmits them, so set `Q` to match the request size). Also, the number of bytes left to the boundary is compared using the subtraction `Q - req_bytes`, so no 32bit wraparound occurs even when `Q` is near `UINT32_MAX`.

   Processing one request at a time, and the retransmission rules: the responder has no retransmission timer of its own, so a lost response can only be retransmitted when a segment arrives from the peer. If it returned a bare ACK that acknowledges everything the peer sent while its own response or FIN was still unacknowledged, the peer would have no unacknowledged data left and would stop retransmitting, and the connection would stall. So the following rules apply. (1) Only one request is handled at a time, and while a response is unacknowledged (`resp_in_flight > 0`) the bytes of the next request are not accepted (after the response is acknowledged, a segment is also accepted only up to the next `Q` boundary, as long as `tcp_srv_resp_fits` holds). The `ack` of the received segment is processed first, and if that acknowledges the outstanding response, data is accepted up to the next `Q` boundary. If the response is still unacknowledged and the segment carries new data, `rcv_nxt`, `bytes_rcvd` and `req_bytes` are not advanced; the unacknowledged response (`+FIN` if a FIN was already piggybacked) is retransmitted with `ack = rcv_nxt` and counted in `resp_retransmits`. Additional pipelined requests that arrive before the previous response is acknowledged are not accepted and are handled one at a time as the peer retransmits them, so each additional single-segment request waits about one peer RTO (with back-to-back multi-segment sends, where three or more duplicate ACKs trigger fast retransmit, SACK is not negotiated, so progress is one request `Q` per NewReno loss recovery episode). Clients that wait for each response before sending the next request (`tcpflow.go` with `response_bytes`, `xdperf-sink`-style request/response exchanges, `curl --http1.0`) are not affected. (2) While our FIN or a response is unacknowledged, no bare ACK that acknowledges everything the peer sent is returned: when an in-order FIN that carries duplicate data (the tail of a request retransmitted as a collapsed segment + FIN, `seq+len == rcv_nxt` and `len > 0`) arrives while a response is unacknowledged, the FIN is accepted and the connection recovers at once with the unacknowledged response + our FIN (`seq = snd_una`, `ack = rcv_nxt`); when an in-order FIN without data (`len == 0`) arrives, the FIN is accepted and, to avoid a duplicate response on an ordinary half-close, a `FIN+ACK` that directly follows the response is returned (`seq = snd_nxt` in `ESTABLISHED`, `seq = snd_nxt-1` in `FIN_WAIT`) (if a half-close FIN without data crosses a lost response, the peer immediately returns one duplicate ACK to the out-of-order `FIN+ACK`, which triggers a retransmission of the response, so a single packet loss is recovered; but in a double loss, where that duplicate ACK or the retransmitted response is lost too, neither side has a timer and the connection waits for the sweep. Also, as long-standing behavior, a `LAST_ACK` entered from `FIN_WAIT` through a simultaneous close deletes the entry on `ack == snd_nxt`, so if our `FIN+ACK` that acknowledges the peer's FIN is lost and the peer's `CLOSING` ACK arrives first, later retransmissions of the peer's FIN get an `RST`). A FIN that carries new data while a response is unacknowledged is not accepted, by rule 1. (3) Out-of-order data (`seq > rcv_nxt`) gets a pure duplicate ACK without payload, to prompt fast retransmit (in `FIN_WAIT`, for a segment with `ack == snd_nxt - 1`, where only the response data is acknowledged and our FIN is not, retransmitting `FIN+ACK` takes priority). (4) An old pure ACK (no data, no FIN) with `ack < snd_una` is ignored and dropped, following RFC 9293 3.10.7.4, and a pure ACK that arrives with `seq >= rcv_nxt` in `ESTABLISHED` is also normally dropped without triggering a retransmission (so a delayed ACK for a duplicate response that happened once does not set off a chain of needless retransmissions when it arrives while the next response is in flight). However, when a response was sent while the peer's scaled receive window was less than `R`, or a retransmission was held back by a window less than `R`, the flow is marked (`resp_wnd_blocked = 1`); in `ESTABLISHED`, when the first pure ACK that opens the window to `R` or more arrives while the response is still unacknowledged, the response is retransmitted once and the mark is cleared (if a peer with a zero window or similar accepted only the response's `ack` and discarded its payload, the peer has no unacknowledged data left, so recovery comes from the later window-update pure ACK). Duplicate data, keepalives with `seq < rcv_nxt`, and pure duplicate ACKs in `FIN_WAIT` and `LAST_ACK` after our FIN was sent cause a retransmission when the scaled window is `R` or more. On the error paths too (PAWS rejection, challenge replies to a duplicate SYN after establishment or to an RST with `seq != rcv_nxt`, and replies to `ack > snd_nxt`), while a response or our FIN is unacknowledged, the unacknowledged response (`+FIN`) or our `FIN+ACK` is returned with the same `ack = rcv_nxt` that a bare ACK would carry, so that an old duplicate packet does not leave the request acknowledged and the connection stalled; a bare ACK is returned only when nothing is unacknowledged.

   Checking the response length `R` against the peer MSS and the MTU, and staging and rolling back statistics: any peer may negotiate RFC 7323 Timestamps (+12B of TCP options in the response) in its SYN, so at startup an `R` larger than `min(effective_mss - 12, 2048)`, the effective MSS (the smaller of the advertised MSS and the limit set by the device MTU) minus 12B, is rejected. With `--tcp-tunnel`, a warning at startup names the enabled tunnel kinds for which the worst-case overhead + Timestamps (12B) + `R` exceeds the device MTU, states that this assumes the worst case, and gives the largest `R` that fits for each kind (`max_resp_bytes_by_kind`) (this is not treated as a failure). At run time, `tcp_srv_resp_fits` checks against the peer's MSS from the SYN (`peer_mss`; when the option is not offered, or when an MSS option whose length is not 4 is ignored, IPv4=536 / IPv6=1220 per RFC 9293) and the outer tunnel / QinQ overhead of each packet, and counts `resp_too_large++` when `R + tcp_opt_len > peer_mss` or the reply's L3 length `> cfg->mtu`. When the size check passes and the reply frame is built (`tcp_srv_build_reply` calls `tcp_srv_reply_inner`, `tcp_srv_write_payload`, `tcp_srv_reply_outer` and the outer IPv6 UDP LCO), each counter increment is staged in `rep->d` and added by `tcp_srv_commit_stats` only after the build succeeds. If the build fails, the staged increments are not applied and only `build_errors++` is added (counters are never rolled back to a lower value, and the normal path without `--tcp-respond` does not pay for copying a statistics snapshot); the existing flow's state (`rep->new_flow`, except for a `SYN_RCVD` entry inserted with `BPF_NOEXIST` for a new SYN) is restored to what it was before the packet was received, and the segment is dropped, so the peer's retransmission retries the same segment unchanged.

4. The reply is made by rewriting the received frame in place and returning XDP_TX. The frame length is grown or shrunk with `bpf_xdp_adjust_tail`, so when `R` exceeds the payload length of the segment that completed the request, the receive buffer needs tailroom for the difference. For the tailroom limits on veth and generic XDP, see section 12.8. The reply parameters are written to `tcp_srv_reply_map` (PERCPU_ARRAY 1),
   and the global `__noinline` function `tcp_srv_build_reply` calls `tcp_srv_reply_inner` / `tcp_srv_write_payload` / `tcp_srv_reply_outer` (and `tcp_srv_outer_udp6_lco` for outer IPv6 UDP), which keeps verification to a single pass while keeping the cumulative stack under 512B.
   The reply swaps the MACs / IPs / ports and recomputes the lengths, the IPv4 header checksum and the TCP checksum,
   and the TCP header with its options is written in constant sizes of 20 / 28 / 32 / 40B (`TCP_SRV_OPT_NONE` / `SYN` / `TS` / `SYN_TS`).
   When `resp_len > 0`, `tcp_srv_reply_inner` folds `tcp_srv_resp_map.csum_prefix[resp_len]` into the TCP checksum in O(1), and `tcp_srv_write_payload` writes a payload of `1..2048` bytes with constant 64B chunks and overlapping stores of power-of-two lengths.
   If a configured outer VLAN tag was removed, `tcp_srv_reply_outer` restores it at the end with `bpf_xdp_adjust_head`.
   Only with `--tcp-tunnel` and `infer_qinq` enabled, a single visible C-tag whose VID differs from the configured VID is taken to be the inner tag. The frame offsets stay as received, and the flow key and the MTU check use the restored VLAN pair.

The client sets PSH on the last data segment of a one-way transfer, and on the last segment of each request in a request/response exchange.
It also sets PSH mid-stream when the next 1 MSS would not fit in the window after the send.
As a result, even when the received count has not reached N with `--tcp-ack-every N`, the responder returns an ACK right away at the end of the data and at window boundaries.
In both fast retransmit and retransmission on RTO expiry, the first retransmitted segment always has PSH.
In the go-back-N retransmissions that follow, PSH is set at the end of the retransmitted range, or when the next 1 MSS does not fit.

### 12.5 Go side (pkg/xdperf/tcp_server.go)

| Flag | Default | Meaning |
|---|---|---|
| `--tcp-server` | off | XDP responder. Implies `--recv` and disables `--send`. Cannot be combined with `--swap-resp`, `--rx-device`, `--count` or `--infinite` |
| `--tcp-listen [ip]:<port\|lo-hi>[,<port\|lo-hi>...]` | `:5201` | Listen address (several ports and ranges allowed). In a tunnel, give the inner destination IP and port. No IP means IPv4 any; `[::]:...` means IPv6 any |
| `--tcp-max-conns` | 262144 | Size of the flow table (LRU) |
| `--tcp-ack-every` | 1 | ACK every N segments |
| `--tcp-mss` | 1448 / 1428 (-4 with a VLAN), capped by the MTU | MSS advertised in the SYN-ACK |
| `--tcp-sweep-after` | `max(65 * --tcp-rto, 2s)` | Reclaim `LAST_ACK` / `FIN_WAIT` / `TIME_WAIT` / `SYN_RCVD` entries older than this |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | 0 | The outer VID, and the PCP used when the tag is restored |
| `--tcp-vlan-proto` | `802.1q` | TPID of the restored tag. `802.1q` (0x8100) or `802.1ad` (0x88a8). Case-insensitive |
| `--tcp-tunnel` | off | Answer the inner TCP of symmetric encapsulations (QinQ, VXLAN, GENEVE, GTP-U, GRE v0 (symmetric key optional), IPIP/SIT, single-label MPLS). The outer UDP ports are kept, the outer IPv6 UDP checksum is computed in O(1) with LCO, and the SYN-ACK MSS is clamped dynamically from the MTU |
| `--tcp-respond Q:R` | off | Return a fixed single-segment response of R bytes (`1 <= R <= min(effective_mss - 12, 2048)`, with `k`/`m`/`g` and `K`/`M`/`G` suffixes) for every Q bytes of request. 12B for RFC 7323 Timestamps is reserved at startup, and with `--tcp-tunnel` a startup warning names the kinds that can exceed the MTU with worst-case tunnel overhead and gives the largest `R` that fits for each kind. Requests are processed one at a time (data of a following request that arrives while a response is unacknowledged is not accepted; the unacknowledged response is retransmitted, and the data is accepted when the peer retransmits it), the payload checksum is added in O(1) from `tcp_srv_resp_map.csum_prefix[R]`, and retransmission of unacknowledged responses and FINs (`resp_retransmits`) and the active close with `--tcp-close-after` (`TS_FIN_WAIT` / `TS_TIME_WAIT`) are handled |
| `--tcp-close-after N` / `--tcp-respond-file PATH` | 0 / off | Piggyback a FIN on the Nth response sent (`0..4294967295`), and give the response payload as a file (requires `--tcp-respond`; the file is read only after `os.Stat` confirms that it is a regular file of exactly R bytes) |
| `--duration` | | Stop after the given time. Without it, run until SIGINT / SIGTERM |

Processing: validate the listen address, the response size and the response file (including the MTU warning with `--tcp-tunnel`) → check for conflicts with the host TCP state (`/proc/thread-self/net/tcp{,6}` and `ip_local_port_range`) → write `tcp_srv_cfg_map` (and `tcp_srv_resp_map` when `resp_bytes > 0`) → attach `xdp_rx_tcp_server` to `--device` → every second, show the receive statistics and run
the sweeper (it walks the table with `BatchLookup`, deletes old `LAST_ACK` and `FIN_WAIT` entries as `closed_implicit` and old `SYN_RCVD` entries as `syn_timeouts`, and deletes old `TIME_WAIT` entries without counting them, because they were already counted in `closed`) →
after detach, run a final sweep with no age limit, and output `accepted` / `closed` (`closed + closed_implicit`) / `bytes` / `responses` / `response_bytes` / `resp_too_large` / `resp_retransmits` / `build_errors` and so on in `tcp server final statistics` and in `--summary-json` (`tcp_server`) (`accepted` / `closed` / `bytes` mean the same as in the `xdperf-sink` JSON).
The conflict check before attach (`pkg/xdperf/tcp_listen_guard.go`) looks at active connections (`ESTABLISHED` / `SYN_SENT` / `SYN_RECV` / `CLOSE_WAIT`, and closing states that have an owning process) on the listen address (with a wildcard, it recursively collects the addresses of `--device` itself, its chain of bridge / bond / team masters, and the VLANs of any VID, macvlans, ipvlans and the like stacked on them in the same netns). If the local port of such a connection is in `--tcp-listen`, it exits with an error to avoid sending stray `RST`s to existing connections (the message suggests excluding ports in the list syntax, excluding the ephemeral range, or using a dedicated address). It warns about closing states without an owning process (`FIN_WAIT1` / `FIN_WAIT2` / `CLOSING` / `LAST_ACK`), host `LISTEN` sockets, and overlap with `ip_local_port_range` (and when `/proc` or netlink cannot be read, except when IPv6 is disabled and `/proc/net/tcp6` does not exist). It does not check sockets in other network namespaces (Pods on macvlan, containers behind a bridge and so on), addresses under an Open vSwitch bridge (`ovs-system`), the inner addresses of VXLAN, GENEVE, and GRE/IPIP tunnels without a lower device when `--tcp-tunnel` is used, or forwarded traffic.
With `--tcp-respond`, the per-second line and `tcp_server` in `--summary-json` show the cumulative values of `responses`, `response_bytes`, `resp_retransmits`, `resp_too_large` and `resp_wnd_suppressed`, even when they are 0.
Without it, these five items are omitted.
`mtu_drops` and `ts_missing` appear in the final statistics and the JSON regardless of the response settings.
The per-second line shows the increments of both `busy_drops` and `paws_drops` when either of them grows.

Example output:

```
tcp-server: active 64 accepted 64 closed 0 | 9.401 Gbps rcvd, 811,922 segs/s, 811,922 acks/s, ooo 0/s, rst 0/s
```

### 12.6 Validation (added to examples/tcpstream)

- `v4srv` / `v6srv` / `v4vlansrv` / `v6vlansrv`: run `xdperf run --tcp-server` in the receiving ns and send from the `tcpflow.go` client.
  The pass criteria are `done == F` and `bytes_acked == F*B` on the sender, and `accepted == closed == F` and `bytes_rcvd == F*B` on the server.
- `v4ack2srv`: the same with `--tcp-ack-every 2` (checks the trailing PSH).
- `linux4` / `linux6`: send B bytes of `/dev/zero` from a Linux TCP client (`socat`) in the sending ns, and check `accepted == closed == 1` and `bytes_rcvd == B`
  on the server side. This checks interoperability with a real stack. On veth, the sending veth also needs an
  XDP program (the NAPI issue in section 10), so `xdperf-sink -xdp-pass-dev` is run only to provide the pass program.
- `v4respsrv` / `v6respsrv`: run request/response exchanges over IPv4 and IPv6 from `tcpflow.go` (`response_bytes` / `rounds`) against `--tcp-server --tcp-respond Q:R` (default `128:521`), and check `done == F`, `rounds_done == F*K` and `response_bytes == F*K*R` on the sender, and `accepted == closed == F`, `bytes == F*K*Q`, `responses == F*K`, `response_bytes == F*K*R`, `resp_too_large == 0` and `build_errors == 0` in the server's `--summary-json` (the payload is all zeros and the XDP client does not verify RX checksums, so this checks frame growth, lengths and round-trip accounting).
- `linux4respsrv`: against `--tcp-server --tcp-respond Q:R --tcp-close-after 1 --tcp-respond-file <file>` (default `128:95`), send `Q` bytes over N connections in series with `socat` (`shut-none` + `timeout`), and check that each ends with the server's active close (FIN), that the received bytes match the file exactly under `cmp` (which includes TCP checksum verification by the kernel on RX), that all sockets are reclaimed, and that `accepted == closed == responses == fin_sent == fin_rcvd == N`, `closed_implicit == 0`, `response_bytes == N*R` and `build_errors == 0`. Because of the tailroom limit of the buffer that kernel TCP TX skbs are copied into on veth (section 12.8), `R` must not exceed the payload length of the last segment of the request; for a one-segment request (`Q = 128`), a precheck ensures `R <= Q`.

### 12.7 Lessons from the implementation (veth, 1000 concurrent flows)

| Symptom | Cause | Fix |
|---|---|---|
| `unexpected` appears once per flow, and the run slows down waiting for RTO | The SYN burst overflows the veth ring; after the handshake ACK and the first data are lost, the second and later data segments arrive in SYN_RCVD. Their seq did not match, so they were discarded | As in Linux, the connection is now established when the ack number matches, and a seq gap is treated as an ordinary hole (duplicate ACK → fast retransmit) |
| A few of the 1000 flows stay in LAST_ACK, and `closed` comes up short | The client's final ACK is dropped in the ring. The client is DONE, so it retransmits nothing, and the responder has no timer | The Go sweeper reclaims them as `closed_implicit` after a threshold (initially `4 * rto`, changed in section 13). With `xdperf-sink` (kernel TCP), the FIN is retransmitted and the client ACKs again, so this does not happen |
| socat gets Connection refused (tests only) | Loading BPF takes about 2 seconds, and the client sent its SYN before attach, so the kernel answered with RST | The tests wait for `TCP responder started` in the log before starting the client. Note that in real use too, an RST is returned before attach |

### 12.8 Limitations

- With `--tcp-tunnel` and a nonzero VID, `infer_qinq` is enabled on veth regardless of the outer TPID. Elsewhere, it is enabled only if the receive offload matching `--tcp-vlan-proto` is on at startup: `rx-vlan-hw-parse` (`rx-vlan-offload` in `ethtool -k`) is checked for `802.1q`, and `rx-vlan-stag-hw-parse` for `802.1ad`. The reason for the decision is recorded in `infer_qinq_reason`, including when reading the features fails.
- When inference is off, when two tags are visible, or when only an S-tag is visible, a frame whose outer VID differs from the configured one gets `XDP_PASS` and is counted in `vlan_mismatch`. When inference is on, a single C-tag of another VLAN cannot be told apart from QinQ where only the inner tag is left. If the outer and inner tags have the same VID, both tags are kept in the frame. A tag that matches the configured VID keeps its TPID and PCP even in normal mode.
- GRE v0 is supported without options or with a key only (`ikey == okey`). The 32-bit key is returned unchanged. For ip6gre / ip6tnl, a single [Linux encap limit](https://github.com/torvalds/linux/blob/master/net/ipv6/ip6_tunnel.c#L965-L976) right after the outer IPv6 header (8 bytes of Destination Options: option type 4, length 1, and padding) is kept.
- GRE checksum (C), routing (R) and sequence (S), outer IPv4 options and fragments, and outer IPv6 extension headers other than the above get `XDP_PASS`. `tunnel_unsupported` is incremented when the packet can be identified by the protocol number of GRE, IPIP or IPv6 encapsulation, or by a target UDP port. For this diagnosis, at most 4 IPv6 extension headers are followed, and the UDP ports of non-first fragments are not guessed. Both counters are counted before the inner TCP is matched, and appear in the final statistics and in `tcp_server` of `--summary-json`.
- Tunnel parsing goes only one level deep; VXLAN inside GRE and nested GTP-U get `XDP_PASS`. ARP and IPv6 ND inside L2 tunnels are also passed to the kernel. Inner neighbor resolution needs a tunnel interface on the kernel side or static neighbor entries on the peer.
- SRv6, GTP-U extension headers, multi-label MPLS, and inner IPv6 extension headers also get `XDP_PASS`.
- There is no retransmission timer of its own, so the SYN-ACK / FIN+ACK is not retransmitted unless the peer retransmits. Linux clients
  retransmit SYN / FIN, so this is not a problem in practice.
- With `--tcp-listen`, one process can listen on several ports given as a comma-separated list or as ranges (`listen_ports[2048]`).
- Multi-segment responses (`R > effective_mss - 12` or `R > 2048`) and SACK are not supported. Multi-segment responses are left out to avoid stalls on delayed ACKs or on loss of the second segment, because one RX frame can produce at most one XDP_TX. For multi-segment responses, use `xdperf-sink -respond`. For packets whose response does not fit in the peer's SYN MSS (`peer_mss - tcp_opt_len`) or in the device MTU including tunnel overhead, no response is sent; this is counted in `resp_too_large`, and only an ACK for the received data is returned.
- With the active close of `--tcp-close-after`, `TIME_WAIT` entries stay in the table until `--tcp-sweep-after` (default 13 seconds, sweep period 1 second), so the connection rate that can be sustained without LRU evictions is capped at roughly `tcp-max-conns / sweep-after` (by default `262144 / 13s ≈ 20,165 CPS`).
- `--tcp-respond Q:R` grows or shrinks the frame of the received segment that triggered the response in place with `bpf_xdp_adjust_tail`, so the receive buffer needs tailroom of "`R` minus the payload length of the segment that completed the request", not `R - Q` (a retransmission triggered by a window-opening pure ACK or by a FIN without data grows a frame with a 0B payload to `R`). The RX buffers of native XDP on real NICs and `BPF_PROG_RUN` live frames (`tcpflow.go`) have between 2 KiB and a page of room, but with generic XDP the tailroom depends on the driver (skbs that are cloned, nonlinear, or have less than 256B of headroom are reallocated to fit the packet length), and even with native XDP on veth, cloned skbs sent by the kernel TCP stack (`socat`, `curl` and so on) are copied by `skb_pp_cow_data` into `page_pool` fragments sized to the packet (`SKB_HEAD_ALIGN(len)` + 256B of headroom), so the tailroom is usually less than 64B, unless the fragment at the end of a page happens to be allocated. When the required growth exceeds this tailroom, the result is `build_errors` and no response can be sent, so a request split into several segments can fail even with `R <= Q` (for example, `2k:1k` on veth with a last segment of 600B at MSS 1448 needs +424B. In measurements with single-segment sends as well, `128:160` [+32B] succeeded, `128:256` [+128B] completed after a first `build_errors` because the RTO retransmission happened to land in an end-of-page fragment, and `128:521` [+393B] and generic XDP `82:521` [+439B] stalled). When combining with kernel clients on veth, or with generic XDP, keep `R` at or below the payload length of the last request segment (`R <= Q` for a one-segment request), use native XDP on a real NIC, or use `xdperf-sink -respond`.
  On veth or generic XDP, when `R` exceeds 64B, a warning is printed once right after XDP is attached, including when `--xdp-mode auto` ended up in generic mode.
- The checksums of received TCP / IPv4 headers are not verified (the client RX does the same). Summing the whole payload in XDP
  would make the responder several times more expensive at 100G. If a corrupted segment is ACKed, the peer does not retransmit it, so the byte count is
  "the amount claimed to have arrived". Once the NIC's RX checksum offload result can be read from XDP
  (once a checksum is added to `bpf_xdp_metadata_rx_*`), such segments will be dropped there.
- When packets of the same flow arrive on several CPUs at once, the atomic trylock on `busy` serializes them, and the later contending packets are
  dropped as `busy_drops`, except for pending RSTs (section 12.3). Standalone ACKs are not retransmitted. On real NICs, RSS steers by 4-tuple to the same queue, so
  `busy_drops` is normally 0. If `busy_drops` grows where RSS does not apply, or where veth spreads a flow over several queues, review the placement of the TX queues.
- Eviction by the LRU (table full) cannot be detected, so evicted flows remain in the displayed active count. If `table_full` is not 0,
  increase `--tcp-max-conns`.

## 13. Fixes for the code review (OCR round 1)

Two blockers and ten must-fix items were fixed. The fix plan was reviewed by another model (Fable), and its findings ("plan review" in the table below) were also included.

| Finding | Fix |
|---|---|
| FIN is never reached with `--tcp-bytes` >= 4GiB (the bytes sent were computed from a 32bit seq difference) | Compute the remainder from the 64bit `bytes_acked` |
| Reconnecting fails when a connection aborted in an earlier run is still on the peer | When an ACK that does not acknowledge our SYN (a challenge ACK) arrives in SYN_SENT, return `<SEQ=SEG.ACK><CTL=RST>` and retransmit the SYN at once, only once (`syn_rst`). From the second time on, retransmissions use the normal backoff and consume the retry count (plan review: prevents an infinite loop). In SYN_SENT, only an RST that ACKs our SYN is accepted (RFC 9293 3.10.7.3). ACKs addressed to FAILED/CLOSED/SKIPPED flows also get an RST. On abort (`cfg.abort`), open flows are sent `RST\|ACK seq=snd_max` (plan review: after a rewind, snd_nxt can be smaller than the peer's RCV.NXT) |
| The responder silently discards segments for which it has no state | Return RST as RFC 9293 3.10.7.1 specifies. Also RST when the ack does not match in SYN_RCVD |
| Race between the sweeper's snapshot and delete, and double counting | Look the entry up again right before deleting, delete only when state/iss/last_ns are unchanged, and count only on a successful delete. Wait for the periodic sweeper to finish before the final sweep. Update `last_ns` on a retransmitted SYN |
| The sweeper threshold `4 * rto` is shorter than the peer's FIN retransmission interval (plan review) | Added `--tcp-sweep-after`, default `max(65 * rto, 2s)`. At exit, entries are reclaimed regardless of age |
| After an RTO rewind, ACKs beyond `snd_nxt` are discarded | Added `snd_max`. ACKs are accepted in `(snd_una, snd_max]`, and `snd_nxt` follows when an ACK passes it. Sends in the rewound range are counted in `rtx_segs`. The rewound range is sent even during drain (plan review: otherwise FIN is never reached). `snd_max` is also updated when the FIN is sent |
| The drain timeout is shorter than the FIN backoff, and retransmissions have no limit | The drain timeout is now `127 * rto + 1s`. RTO retransmission of data gets exponential backoff and a limit (RST after 8 in a row). In FIN_WAIT_2, a pure ACK every `rto << n` prompts the peer to retransmit its FIN+ACK (the responder retransmits FIN+ACK when it receives, in LAST_ACK, an ACK that does not cover its FIN), with RST after 6. Flows not yet connected when drain/abort starts are treated as closed, as SKIPPED. A second SIGINT or the drain timeout triggers abort, and the run ends within 500ms at most |
| `stray` is not summed | Statistics are summed with reflect over all uint64 fields (`sumPerCPU`), with a unit test that checks every field |
| `est` in the per-second display underflows as a uint64 | Added `failed_est` (failures after establishment) in BPF, and use `established - done - failed_est` |
| The peer's MSS is ignored | Read the MSS option of the SYN-ACK and use `min(our MSS, peer's MSS)` per flow. Without the option, use our own MSS |
| Stall with `--tcp-ack-every N` and a client window < N | Besides the end of the flow, the client also sets PSH when the next segment does not fit in the window (plan review: an `==` check fails when the MSS changes) |
| The documentation says it interoperates with iperf3 / curl | Corrected to say that this is limited to clients that send in one direction and close (socat, nc) |
| The default source port 40000 overlaps the ephemeral range | Changed the default to 10000, with a warning on overlap with `ip_local_port_range` |
| No unit tests for the data plane | Added `pkg/coreelf/xdp_tcp_test.go` (non-live BPF_PROG_RUN, 20 tests) and `pkg/xdperf/tcp_server_test.go`. Added lossy cases (`v4loss`, `linux4loss`) and a retransmission rate limit against the responder to the examples |

After the implementation, Fable reviewed it again and found "nothing that must be fixed". Of its suggested improvements, these were applied: do not scale the SYN-ACK window (RFC 7323), ACK a retransmitted SYN-ACK in ESTABLISHED, extend the abort grace period to match `--pps`, and decrease the responder's active count only on RSTs to established flows (`reset_est`). Zero window probes, seq checks on RST/SYN in the responder (RFC 5961), and drain on ctx cancellation other than by signal were deferred.

Other changes: window updates are excluded from duplicate ACK detection (RFC 5681), the peer's FIN is accepted only when its seq position matches, the fast retransmit flag is also cleared when the ACK advances, a self-assignment in the VLAN push-back was removed, and the upper limit of `--tcp-window` is now 65535.

A note on loss injection: XDP_TX and live frames bypass the qdisc, so netem on the XDP-side veth drops nothing. Inject loss on the kernel's send side (egress netem) and receive side (gact random drop on tc ingress after XDP_PASS).

Deferred: shifting the source ports on every run (for middleboxes that drop RSTs), and the findings in the Suggestions category (sharing the parsing code, always loading the TCP maps, OTLP support and so on).

## 14. Fixes for the Copilot review (PR #114)

| Finding | Fix |
|---|---|
| With a `-read-buf` of 0, xdperf-sink spins the CPU on empty reads, and with a negative value it panics | Check `> 0` at startup and exit with an error |
| xdperf-sink has no `-v`, so `make test-runnable` (CI) fails | `-v` prints the version and exits |
| The unit tests assume `LastSendNs = 0` and an RTO of 1e15ns (about 11.6 days), so the RTO fires on hosts with a long uptime | The default RTO is now `1 << 56` ns (about 2.3 years; it still fits in 64bit after `<< 6`) |
| The responder's active count does not reflect established flows replaced by a new SYN | Added `recycled_est`, which is subtracted from active. LRU eviction cannot be detected, so this is stated in the limitations |
| The responder key has no destination IP, so with a wildcard listener, connections from the same source (IP, port) to different destination IPs collide | Added our own IP (`local`) to the key |
| The lengths declared by IP / TCP are not checked against the frame length | Both the responder and the client RX check them before updating state, and DROP on failure |
| Received checksums are not verified | Deferred. The cost reason is given in 12.8 |
| The new part of a partly duplicate segment (one whose boundaries changed on retransmission) is discarded | Accept only the part beyond `rcv_nxt`. The client RX does the same |

Adding the length checks exposed a bug on the client send side. When sending to the responder on veth, some full-size data segments
went out as "an IP header claiming 1488 bytes in a 54-byte frame". Until then, the responder had counted these as 1448 bytes received.
So the byte counts in the examples only appeared to match; some segments actually carried nothing but headers.

The cause was how live frames handles the frame length. The kernel (`xdp_test_run_batch`) updates the length of the `xdp_frame` only when the program
changes `data_end`. Recycled pages are also reinitialized (`reset_ctx`) only when `data` or `flags` changed.
When the template is exactly the maximum segment length, a full-size segment needs no size adjustment, so `data_end` does not change.
As a result, the length left by whoever used the page last remains. On veth, the peer's XDP program shrinks the same page in place into a 54-byte ACK and sends it back.
The fix makes the frame passed to live frames the maximum segment length + 1 byte, so that `bpf_xdp_adjust_tail` runs every time.
The stream transfer and request/response tests of `tcpstream` also check that `bad_length`, `unexpected`, `ts_missing` and `mtu_drops` are all 0 in the responder's final statistics.

Second review:

| Finding | Fix |
|---|---|
| The example teardown can send a signal as root to an unrelated process that has reused the PID | Check `/proc/<pid>/comm` every time before sending a signal (`pid_is`) |
| The active calculation in xdperf-sink can underflow when it reads Accepted before Closed | Read Closed first |
| With MSS 7, the maximum segment length + 1 equals the SYN length, so the frame length is not updated for a SYN | Make the live frame length max(data, SYN) + 1 |
| With a small `--pps`, the abort grace period is shorter than the worker's run interval, so RSTs cannot be sent | Make the grace period twice the interval for the required number of runs + 1, assuming the worst case in which one worker owns all flows |
| The sweeper test underflows an unsigned subtraction on a freshly booted host (less than 1 minute) | Skip when less than 2 minutes have passed since boot |
| The first IPv4 fragment (MF=1, offset 0) is treated as a complete segment | All fragments get XDP_PASS (responder and client RX) |
| Out-of-order segments without payload (Linux keepalives, a FIN that overtook data) get no ACK, and keepalives end up dropping the connection | Return an ACK with the current `rcv_nxt`. In-order pure ACKs still get no reply |

Third review:

| Finding | Fix |
|---|---|
| With MSS 1 to 5, gopacket pads to 60 bytes, and the template length check fails | The minimum of `--tcp-mss` is now 64 (0 means the default). Data frames are then always at least 60 bytes and longer than the SYN options |
| When `--pps` is smaller than the number of workers, each worker gets 1 pps and the total exceeds the limit | Keep the per-worker rate as a fraction, and below 1 pps extend the run interval beyond 1 second |
| The responder is still attached during the final sweep and the statistics collection | Detach first, then run the final sweep and the aggregation (the defer stays for early returns) |

Fourth review:

| Finding | Fix |
|---|---|
| The replay Count computed from `--duration` and `--pps` is also applied in TCP mode, and startup is refused when `--pps` < `--parallelism` | In TCP mode (`--tcp` / `--tcp-server`), Count is neither computed nor checked |
| In the examples, logs are truncated in the child process, so the readiness check may read the log of the previous case | Empty the responder and sink logs in the parent shell before starting them |

## 15. Fixes for the codex review, and verifier rejection in CI

The PR's CI (`test` and `examples`) had been failing since the first commit. The kernel of GitHub's ubuntu-24.04 runner
rejected `xdp_tx_tcp` with "invalid read from stack R1 var_off (0x0; 0x1f)+16 size 1".
The cause was editing the IP header through `hdr + l3_off` (a stack pointer with a variable offset).
The UDP programs in the same object could not be loaded either, so every scenario failed.
Kernel 7.0 on the local machine and 6.1 to 7.2 under vimto had accepted it.

The IP header is now copied into a dedicated buffer at a constant offset (l3_off is 14 or 18) and edited there.
Counting the frame pointers with a variable offset (`fp(off=...,var_off...)`) in the verifier log of `bpftool -d prog loadall` gives
282 instructions before the fix and 0 after. socat was added to the CI examples, so the kernel TCP client cases (linux4, linux6, linux4loss)
also run instead of being skipped. The TCP data plane tests (`-run TestTcp`) were added to the vimto runs of the BPF load test.

Review by codex (with the diff passed on standard input, because the sandbox does not start in this environment):

| Finding | Fix |
|---|---|
| When the peer's window is smaller than the MSS, the first segment cannot be sent, and with nothing in flight the RTO never fires either, so the flow stops. If a window update is lost with a zero window, it stops forever | With nothing in flight, shrink the segment to fit the window and send it. If the window is closed and nothing is in flight, send a pure ACK with an old seq (`snd_una - 1`) on every RTO so that the peer returns its current window (persist; it never gives up). Counted in `window_probes` |
| In the responder, a late duplicate SYN for an established flow recreates the flow and breaks the transfer | A SYN to an ESTABLISHED flow gets a challenge ACK (RFC 5961 4.2). LAST_ACK and SYN_RCVD with a different ISN are recreated as before |
| After establishment, RSTs are accepted regardless of seq (in both the client and the responder) | Accept only `seq == rcv_nxt`; otherwise send a challenge ACK (RFC 5961 3.2). The responder in SYN_RCVD discards it. Counted in `challenge_acks` |
| Old ACKs and ACKs beyond `snd_max` overwrite the send window | Update the window only on ACKs with `snd_una <= ack <= snd_max` |
| When several CPUs process the same flow at once, the responder's state updates race | At first this was documented as a limitation (12.8); later it was serialized with an atomic trylock on each entry's `busy` and measured with `busy_drops` (12.3) |
| The exit code is 0 even when all flows fail | Return an error when `failed > 0` (with a breakdown into aborts, retransmission give-ups and FIN_WAIT_2 timeouts) |
| The statistics display goroutine is not waited for | Wait for it to finish before printing the final statistics (both client and responder) |
| The TCP data plane tests are not run on the oldest supported kernel | Run `-run TestTcp` on all vimto kernels |

## 16. Mixed transmission of packets and TCP

A TCP flow kind is added to the plugin's PacketVariantSet.
For the JSON, the weights of send opportunities and the dispatch of received packets, see the [mixed variants design](design_mixed_variants.md).

Per-TCP-group base_packet, encapsulation, Timestamps, payload patterns and per-flow variable_params are implemented.
For details, see the [TCP flow template design](design_tcp_flow_template.md).

## 17. Removal of the standalone `--tcp` and merge into the mixed path

TCP transmission was merged into the plugin settings and the mixed engine, which removed the duplicated implementation between the standalone client and the mixed client.
`tcpflow.go` returns the destination and flow settings, and the host generates the template from the route.
`xdp_tx_tcp`, `xdp_rx_tcp` and the dedicated `tcp_tx_build` were removed.
`tcp_tx_run`, `tcp_rx_update` and `tcp_parse_syn_opts` remain in `xdp_tcp.h`, and the responder's `tcp_srv_reply_inner` / `tcp_srv_reply_outer` are in `xdp_tcp_server.h`.
The shared count budget and leases, the matching of completed flows, and drain on duration and on signals are kept in the mixed path.
`--tcp-flow-report` still writes the per-flow CSV.

The TCP settings moved to `window_segs`, `mss`, `rto_ms`, `ip_id` and the per-set `tcp_port_base`.
Their defaults are, in order, 32, automatic from the MTU, 200 ms, `flow` and 10000.
For the setting names and examples in `tcpflow.go`, see the [plugin README](../../plugins/tcpflow.go/README.md).
`--tcp-mss`, `--tcp-rto`, `--tcp-vlan-id`, `--tcp-vlan-pcp`, `--tcp-vlan-proto`, `--tcp-tunnel`, `--tcp-respond`, `--tcp-close-after` and `--tcp-respond-file` are only for `--tcp-server`; setting them explicitly on the client is rejected, including through environment variables.
The VLAN on the send side is determined automatically from the 802.1Q VLAN child device of the route.
802.1ad and the like are rejected by automatic generation; to pin such details, specify them in `base_packet`.

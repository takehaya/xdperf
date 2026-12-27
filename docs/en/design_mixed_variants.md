# Mixed variants of packets and TCP flows

> The standalone `--tcp` and `xdp_tx_tcp` / `xdp_rx_tcp` have been removed. Plugins such as `tcpflow.go` now use the mixed path, and a TCP setting of 0 means the default. What follows about the standalone entry point and the CLI settings is a record from design time.

This document describes the design of the mixed distribution.
For current SDK usage, see the [mixed transmission guide](mixed_variants.md); for the details of templates and tunnels, see [TCP flow templates](design_tcp_flow_template.md).
Templates, multiple destinations, Timestamps, payload patterns and per-flow variable_params are implemented.

## JSON and compatibility

A kind is added to `PacketVariantSet` with `template_type: "variable"`.
Omitting `kind`, or giving `packet`, uses the existing base_packet / variable_params / checksums.
`kind: "tcp_flow"` has `tcp_flow: {"destination":"192.0.2.2:5201","flows":[{"bytes":"65536"},{"bytes":"67108864"}]}`.
bytes is a uint64 written as a decimal string; 0 means an unlimited flow, for use with count, duration or infinite.
The order of the flows array corresponds to the flow numbers in the send records.
With several TCP variants, their flows are concatenated in variant order.

weight is a positive integer that distributes the TX iterations of the send workers.
TCP consumes its opportunities even while waiting; they are not handed over to the packet side.
A mixed set that includes TCP requires pattern=mixed, and the choice among the TCP variants and the packet side as a whole uses an integer weighted random draw.
The choice within the packet side uses the existing weighted diff pool, so the finite pool introduces rounding.
The existing packet-only JSON and raw templates still work, and unknown fields are still tolerated there as before.
A response that includes TCP flows rejects unknown fields and duplicate keys, and the 32 MiB response limit and the number of elements in the flows array are checked before decoding into the SDK types.
Running the new TCP variants on an old host is not supported.
Separate TCP scenario templates and dedicated requests cannot be used.
Combining --tcp with a plugin is not accepted either.

## Current coverage

Mixed transmission is selected by --plugin alone, and --tcp remains as the TCP-only transmission configured through the CLI as before.
Each group can give its TCP destination as an IP literal and a port.
For a group without base_packet, Go resolves the route and the neighbor information and builds the headers.
A group with base_packet uses the plugin's bytes from Ethernet through the fixed TCP header, and destination can be omitted.
The template structure, the MTU of the send device, the MSS, the fixed options and the encapsulation patch table are validated.
variable_params only allows per-flow changes of the inner source IP, and checksums is not accepted.
The engine owns seq, ack, flags, window, the source port, the lengths and the checksums, and the IPv4 ID follows the group's `ip_id`.

There must be at least one TCP variant; packet variants can be omitted.
There can be at most 16 variants, and the sum of the weights must fit in a uint32.
Source ports from `tcp_port_base` to 65535 are assigned so that groups do not overlap.
A two-dimensional group with K source IPs and P ports can hold K×P flow states. The limit across all groups is 2,097,152 entries.
An explicit `--count` without `--infinite` caps the total number of frames sent by the TX workers, packet and TCP combined.
With `--infinite`, `--count` is required only when packets are included, and it sets the length of the Diff pool.
With repeated connections, the count computed from `--duration` and `--pps` is not used as a frame cap either.
If all TCP flows complete first, the run ends below count.

The shared send budget is borrowed in small leases per CPU, and in TCP-only sets a worker whose flows have all closed returns what it has left.
When TCP-only repeated connections are capped with `--count`, idle workers also return the rest of their leases once the shared budget runs out.
This lets the other workers send up to the cap without waiting out the port reuse quarantine.
When there are fewer flows than workers, a Warn is logged, and workers with no flows do not borrow budget.
The maximum mixed `--count` is 9223372036854775807.
Frames that close connections during drain / abort on timeout or on a signal do not count toward the `--count` limit.

When the cap is reached, the run enters a 2×RTO linger. A signal during the linger switches to drain with FIN, and another signal during drain sends RSTs.
If the only problem is unfinished flows, a warning is printed and the run exits successfully.
Flow failures, short responses, disconnects before the final round trip, and lost records during streaming output of `--tcp-flow-report` (`tcp.ringbuf_drops`) cause a nonzero exit.
ACK/RST from the RX side, idle iterations and build failures do not count toward the budget.
`--rx-device` and `--swap-resp` are rejected.
With --recv, replies to the packet side are also included in the statistics.

## BPF send layout

The send workers run xdp_tx_mixed on every call.
It picks a packet or TCP variant from a small distribution table and tail calls either the existing xdp_tx or xdp_tx_tcp_mixed, which uses the shared TCP code.
TCP-only sets also use this mixed entry point.
The mixed entry point examines up to 8 owned flows of the selected group and sends at most 1 frame from the first flow that can send.
During drain, the TCP entry point uses a cursor over the whole worker and likewise examines up to 8 flows.
When request/response exchanges are used, a dedicated TX entry point, `xdp_tx_tcp_mixed_xchg` (the extended entry point plus the exchange handling), is loaded. Entry points without exchanges do not contain the exchange handling, so the verifier load on older kernels does not change.
The tail calls for packet checksums are kept.
Putting the branch in a separate program keeps the verifier state spaces of the existing checksum code and of TCP from being combined.

For each TCP variant, a CPU examines the flows it owns round robin and skips flows that are waiting or completed.
So that no flow is driven by several TX workers, slot numbers (with repeated connections) or flow numbers (otherwise) are divided among the workers.
TCP opportunities on a CPU with no owned flows become idle.
Retransmissions and FINs use the same distribution.
During shutdown, packet sending stops and TCP drain / abort takes priority.
When all TCP flows have closed, packet sending also stops, and only the receive wait continues, to answer the peer's FIN retransmissions.
With a PPS limit, the drain deadline adds the time for each worker to scan all of its flows, once for each FIN and ACK probe retry.
This keeps the deadline from expiring before the remaining flows are revisited, even when many flows have completed.
These opportunities are counted separately in drain_opportunities and are not part of the denominator of the normal weight distribution.

The live frame is allocated larger than the maximum size of both the packet and the TCP frames.
The packet side reuses frames that TCP rewrote, so in mixed transmission the packet side's skipping of the base copy is disabled.
The TCP side shrinks the frame to the fixed header and then grows it again, zeroing it so that no packet content remains in the TCP payload.

## Stage 2 scanning and measurements

`selected_flow` was replaced with `selected_group`; the TCP entry point advances the group cursor for normal sends and the worker-wide cursor for drain.
Both use `cs->stride`, and the template is selected from each flow's `template_id`.
Budget handling keeps the order drain, lease return by completed workers, lease acquisition, normal distribution, and the budget is decremented only on a successful build.
The lease is acquired before the TCP state transition.
For TCP-only repeated connections whose send count is capped with `--count`, when the TCP entry point decides it is idle and the shared budget is 0 or below, it returns the unused part of its lease.
The extended entry point with the 8-flow scan inlined exceeded the verifier's total stack limit (544 bytes).
Splitting the mixed-only decision function out as `__noinline` fixed this, and the 8-flow scan was kept in both the normal and the extended entry points.
However, a static function is verified again for each caller state. On 6.1, the verification of 8 scan iterations piled up, and the exchange entry point with all extensions enabled reached 954k verified instructions (the limit is 1 million).
So one scan iteration (flow lookup, slot resolution, template lookup, decision) was moved into the global functions `tcp_tx_step*`, and slot resolution also became the global function `tcp_slot_resolve`. A global function is verified only once, so even 6.1 stays under 40,000 instructions.
On 6.1, global functions can only take scalars and pointers to fixed-size memory that may be NULL as arguments. So the flow is passed by number rather than by pointer, and is looked up again from the number before the frame is built.
Calling a static function from the scan loop loses this effect. `TestBpfMixedSpecializations` fails when a TX entry point exceeds 80,000 instructions.

RX had grown in verified instructions for the same reason.
`tcp_geneve_options`, which walks GENEVE options, and `tcp_encap_patch`, which patches the outer headers, were static functions verified again for each decap layer and each caller state, so the RX entry points on 6.1 took 220k to 278k instructions.
Making these two global functions brought 6.1 down to 73k to 108k instructions.
Most of the reduction comes from the change to `tcp_geneve_options`; the change to `tcp_encap_patch` saves 15k to 37k instructions only with nested outer headers.
`tcp_encap_patch` is also called from the TX entry points, so on 6.1 TX grows by 1k to 5k instructions, but the TX budget has plenty of room.
`tcp_encap_patch` takes a pointer to the template, so it checks for NULL at the top of the function.
`TestBpfMixedSpecializations` also fails when an RX entry point exceeds 125,000 instructions.
Turning either one back into a static function exceeds the budget on 6.1.

On 2026-10-22, on veth and netns with Linux 7.0.0-38-generic, B on main, A on PR2 and B on PR2 were each run once, one after another.
The peer was `xdperf-sink -listen 192.168.110.2:5201 -interval 0 -xdp-pass-dev tcp-rx` in the RX netns.
A was the standalone `--tcp` and B was `tcpflow.go`, both set to 16 flows of 67108864 bytes each, window 32, parallelism 1, worker CPU 4, MTU 1500, one active RX queue and one active TX queue, MSS 1460 and RTO 200 ms.
The time is the transfer + shutdown time from `TCP stream started` to `tcp final statistics`, and does not include startup or plugin processing.
A/B were measured with the monotonic clock at the time each log line was received.

| Metric | A (standalone TCP) | B (tcpflow.go) |
|---|---:|---:|
| Transfer + shutdown time | 4.337 s | 4.519 s |
| done / failed | 16 / 0 | 16 / 0 |
| bytes_acked | 1073741824 | 1073741824 |
| sink accepted / closed | 16 / 16 | 16 / 16 |
| sink received bytes | 1073741824 | 1073741824 |
| Retransmissions | 0 | 0 |
| window_stalls | 29 | 27037 |
| sys / softirq on CPU 4 | 11.84% / 77.07% | 17.70% / 61.92% |

B/A was 1.042, which meets the D8 threshold of 1.10.
The CPU breakdown averages the CPU 4 samples of `mpstat -P ALL 1` from the same run, from after the start second through the second of the final statistics (the boundary samples partly fall outside the measured interval).
The softirq share is higher than sys, and veth receive processing also runs on the send CPU, so this is treated as a regression check in a setup where receive processing has a large effect.
This result alone does not establish that the TX engines themselves are equivalent, or where the bottleneck is.
B on main (5ceb456) had a log time difference of 5 s (second precision) and B on PR2 had 4.519 s, an apparent difference of −0.481 s, but given the precision of the baseline, no judgment is made on whether this is an improvement or on the exact improvement ratio.

## Receive layout

The mixed RX entry point tail calls the mixed TCP RX for TCP and for known tunnel candidates, and the mixed TCP RX parses and matches the inner TCP.
It handles replies in VXLAN, GENEVE, SRv6, GTP-U, GRE, IPIP and MPLS, and replies without encapsulation.
ACK/RST are rebuilt from the send template, so a symmetric outer path or encapsulation is not required.
TCP flow matching and ACK processing take priority, and TCP that does not match is passed to the kernel as before.
The existing ARP and ND handling is not disturbed.
Measurement of packet replies is enabled only with --recv.
Outer UDP that did not match TCP goes to the packet RX when --recv is set.
ARP/ND inside tunnels is passed to the host and excluded from UDP measurement.
The reasons RX did not match and malformed TCP are classified into [diagnostic counters](tcp_stream.md#rx-diagnostics-in-mixed-mode).
The existing RX of packet-only mode is unchanged.

## Statistics and send records

Packet-side send counts and bytes go in the existing tx_stats_map.
TCP uses the existing tcp_stats_map and the flow ledger.
The mixed statistics show the send opportunities of each side, the actual number of packets sent, the number of TCP TX frames, the number of ACKs returned by TCP RX, and the actual ratio of TCP TX frames.
The denominator of the ratio is packet TX plus TCP worker TX; ACKs that RX returns immediately are shown separately.
These count XDP_TX returns; what the NIC or the peer actually received is checked separately in E2E tests.
--tcp-flow-report remains a TCP-only CSV, and UDP is not turned into pseudo flows.

## Implementation order and validation

1. Remove the separate scenario API and replace it with variant JSON and input validation.
2. Implement the BPF distribution, the RX dispatch, and the hookup to the existing TCP lifecycle.
3. Add a sample that mixes DNS-like UDP with large and small TCP flows.
4. Validate JSON boundary values, distribution ratios, map initialization, and TCP completion and UDP receive counts on veth.
5. Pass all existing tests, OCR, the Copilot review and CI.

These were the steps of the initial implementation.
base_packet, multiple destinations, fixed options, tunnel RX, Timestamps, payload patterns and per-flow variable_params are implemented.
Detailed per-variant statistics are not implemented; the current send statistics use the packet/TCP totals and the TCP flow records.

## Example run

```bash
(cd plugins/mixed.go && GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o ../../out/bin/mixed.go.wasm .)
sudo out/bin/xdperf run --send --recv --device eth0 --plugin mixed.go --plugin-path out/bin \
  --plugin-config '{"src_ip":"192.0.2.1","dst_ip":"192.0.2.2","dst_mac":"02:00:00:00:00:02"}' \
  --count 100000 --pps 2000 --parallelism 1 --tcp-flow-report flows.csv
sudo examples/mixed/setup.sh
sudo examples/mixed/test.sh
sudo examples/mixed/teardown.sh
```

The sample returns DNS-format UDP queries and 4 TCP flows.
By default, 3 flows send 65,536 bytes each and 1 flow sends 67,108,864 bytes.
To keep the run time down, the E2E test sets the last flow to 262,144 bytes, and checks what was received with a TCP sink and a UDP echo server on the peer.
Even with send opportunities split 3 for packets and 1 for TCP, the actual TCP frame ratio can be below 25%, because TCP waits for ACKs or picks completed flows.
`--count` in this example is the send cap, and the length of the packet Diff pool is also derived from it.
A finite TCP-only set can omit count and duration, and for TCP only, duration does not need pps.
For a set that includes packets, use --duration by omitting --count and giving --pps.
